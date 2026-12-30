// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//! Concurrency: the relying party and the Shared Signals receiver serving
//! several users at once, as a web application does (issue #49).
//!
//! Every test starts its threads at a `Barrier` and repeats enough rounds to
//! catch the race it guards, within a few seconds. The provider here is its
//! own: it answers each connection on a thread of its own, signs in whoever
//! the authorization request's `login_hint` names, lets a code be redeemed
//! again (so the relying party's own once-only check is what is tested), and
//! can hold a refresh, a client-credentials grant or the JWKS for a while, so
//! two calls really overlap.

use std::collections::{HashMap, HashSet};
use std::net::TcpListener;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use rsa::pkcs1v15::SigningKey;
use rsa::signature::{RandomizedSigner, SignatureEncoding};
use rsa::traits::PublicKeyParts;
use rsa::RsaPrivateKey;
use serde_json::{json, Value};
use sha2::Sha256;

use crate::b64::b64url_encode;
use crate::idtoken::hash_claim;
use crate::suite::{deliver, deliver_at, form, json_res, keys, manual, query_of, read_req, ssf_keys, start_transmitter, write_res, Req, Transmitter};
use crate::value::JsonMap;
use crate::{AuthorizeOptions, Login, MemorySessionStore, ReceiverOptions, RelyingParty, SessionStore, SignalsReceiver};

const CLIENT: &str = "oidc-caep-risc-rust-demo";
const SECRET: &str = "test-secret-at-least-sixty-four-octets-long-for-hs256-hs384-hs512";
const USERS: usize = 8;

fn now() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs_f64()
}

// ---- a provider that answers concurrently -----------------------------------------

struct Provider {
    url: String,
    /// code -> (subject, nonce)
    codes: Mutex<HashMap<String, (String, String)>>,
    /// refresh token -> subject
    refresh: Mutex<HashMap<String, String>>,
    /// subject -> how long its refresh is held
    refresh_delay: Mutex<HashMap<String, u64>>,
    /// How long every refresh is held (ms), unless `refresh_delay` names the subject.
    refresh_delay_all: AtomicU64,
    cc_delay: AtomicU64,
    jwks_delay: AtomicU64,
    refreshes: AtomicUsize,
    cc_calls: AtomicUsize,
    jwks_calls: AtomicUsize,
    /// Sign ID tokens with the second key (`op2`), published in the JWKS once set.
    rotated: Mutex<bool>,
    seq: AtomicU64,
    /// A refresh token answers once (it is removed when it is presented).
    one_time_refresh: std::sync::atomic::AtomicBool,
}

fn second_key() -> &'static RsaPrivateKey {
    // The SET stub's spare key: already made by `ssf_keys`, so no request waits on RSA.
    &ssf_keys().other
}

fn start_provider() -> &'static Provider {
    keys();
    ssf_keys();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let op: &'static Provider = Box::leak(Box::new(Provider {
        url: format!("http://127.0.0.1:{port}"),
        codes: Mutex::default(),
        refresh: Mutex::default(),
        refresh_delay: Mutex::default(),
        refresh_delay_all: AtomicU64::new(0),
        cc_delay: AtomicU64::new(0),
        jwks_delay: AtomicU64::new(0),
        refreshes: AtomicUsize::new(0),
        cc_calls: AtomicUsize::new(0),
        jwks_calls: AtomicUsize::new(0),
        rotated: Mutex::new(false),
        seq: AtomicU64::new(0),
        one_time_refresh: std::sync::atomic::AtomicBool::new(false),
    }));
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            thread::spawn(move || {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                if let Some(req) = read_req(&mut stream) {
                    let (status, headers, body) = op_handle(op, &req);
                    let _ = write_res(&mut stream, status, &headers, &body);
                }
            });
        }
    });
    op
}

fn sign(payload: &Value, rotated: bool) -> String {
    let (key, kid) = if rotated { (second_key().clone(), "op2") } else { (keys().provider.clone(), "op") };
    let header = json!({"alg": "RS256", "kid": kid, "typ": "JWT"});
    let signing = format!("{}.{}", b64url_encode(&serde_json::to_vec(&header).unwrap()), b64url_encode(&serde_json::to_vec(payload).unwrap()));
    let sig = SigningKey::<Sha256>::new(key).sign_with_rng(&mut rand::rng(), signing.as_bytes()).to_vec();
    format!("{signing}.{}", URL_SAFE_NO_PAD.encode(sig))
}

fn mint(op: &Provider, subject: &str, nonce: &str) -> Value {
    let n = op.seq.fetch_add(1, Ordering::SeqCst);
    let access = format!("at-{subject}-{n}");
    let refresh = format!("rt-{subject}-{n}");
    let t = now() as i64;
    let mut claims = json!({
        "iss": op.url, "sub": subject, "aud": CLIENT, "exp": t + 300, "iat": t,
        "email": format!("{subject}@example.com"), "email_verified": if subject.starts_with("stringverified") { json!("true") } else { json!(!subject.starts_with("unverified")) }, "preferred_username": subject, "sid": format!("sid-{subject}"),
        "at_hash": hash_claim(&access, "RS256"),
    });
    if !nonce.is_empty() {
        claims["nonce"] = json!(nonce);
    }
    let rotated = *op.rotated.lock().unwrap();
    op.refresh.lock().unwrap().insert(refresh.clone(), subject.to_string());
    json!({"access_token": access, "token_type": "Bearer", "expires_in": 300, "refresh_token": refresh, "id_token": sign(&claims, rotated)})
}

fn client_ok(req: &Req) -> bool {
    req.headers.get("authorization").and_then(|h| h.strip_prefix("Basic ")).and_then(|t| STANDARD.decode(t).ok()).is_some_and(|raw| String::from_utf8_lossy(&raw) == format!("{CLIENT}:{SECRET}"))
}

fn op_handle(op: &Provider, req: &Req) -> (u16, Vec<(String, String)>, Vec<u8>) {
    match req.path.as_str() {
        "/.well-known/openid-configuration" => json_res(200, json!({
            "issuer": op.url,
            "authorization_endpoint": format!("{}/authorize", op.url),
            "token_endpoint": format!("{}/token", op.url),
            "jwks_uri": format!("{}/jwks", op.url),
            "response_types_supported": ["code"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["RS256"],
            "token_endpoint_auth_methods_supported": ["client_secret_basic"],
            "code_challenge_methods_supported": ["S256"],
            "authorization_response_iss_parameter_supported": true
        })),
        "/jwks" => {
            op.jwks_calls.fetch_add(1, Ordering::SeqCst);
            thread::sleep(Duration::from_millis(op.jwks_delay.load(Ordering::SeqCst)));
            let mut list = vec![keys().provider_jwk.clone()];
            if *op.rotated.lock().unwrap() {
                let k = second_key();
                list.push(json!({"kty": "RSA", "n": b64url_encode(&k.n().to_be_bytes_trimmed_vartime()), "e": b64url_encode(&k.e().to_be_bytes_trimmed_vartime()), "kid": "op2", "alg": "RS256", "use": "sig"}));
            }
            json_res(200, json!({"keys": list}))
        }
        "/authorize" => {
            let q = &req.query;
            let code = format!("code-{}", op.seq.fetch_add(1, Ordering::SeqCst));
            let subject = q.get("login_hint").cloned().filter(|s| !s.is_empty()).unwrap_or_else(|| "user-1".into());
            op.codes.lock().unwrap().insert(code.clone(), (subject, q.get("nonce").cloned().unwrap_or_default()));
            let location = format!("{}?code={code}&state={}&iss={}", q.get("redirect_uri").cloned().unwrap_or_default(), q.get("state").cloned().unwrap_or_default(), op.url);
            (302, vec![("Location".into(), location)], Vec::new())
        }
        "/token" if req.method == "POST" => {
            if !client_ok(req) {
                return json_res(401, json!({"error": "invalid_client"}));
            }
            let params = form(&req.body);
            match params.get("grant_type").map(String::as_str) {
                Some("client_credentials") => {
                    op.cc_calls.fetch_add(1, Ordering::SeqCst);
                    thread::sleep(Duration::from_millis(op.cc_delay.load(Ordering::SeqCst)));
                    json_res(200, json!({"access_token": "app-token", "token_type": "Bearer", "expires_in": 300}))
                }
                Some("refresh_token") => {
                    let presented = params.get("refresh_token").map(String::as_str).unwrap_or("");
                    let found = if op.one_time_refresh.load(Ordering::SeqCst) { op.refresh.lock().unwrap().remove(presented) } else { op.refresh.lock().unwrap().get(presented).cloned() };
                    let Some(subject) = found else {
                        return json_res(400, json!({"error": "invalid_grant"}));
                    };
                    op.refreshes.fetch_add(1, Ordering::SeqCst);
                    let delay = op.refresh_delay.lock().unwrap().get(&subject).copied().unwrap_or_else(|| op.refresh_delay_all.load(Ordering::SeqCst));
                    thread::sleep(Duration::from_millis(delay));
                    json_res(200, mint(op, &subject, ""))
                }
                Some("authorization_code") => {
                    // Not removed: the relying party must refuse a second redemption itself.
                    let Some((subject, nonce)) = op.codes.lock().unwrap().get(params.get("code").map(String::as_str).unwrap_or("")).cloned() else {
                        return json_res(400, json!({"error": "invalid_grant"}));
                    };
                    json_res(200, mint(op, &subject, &nonce))
                }
                _ => json_res(400, json!({"error": "unsupported_grant_type"})),
            }
        }
        _ => json_res(404, json!({"error": "not_found"})),
    }
}

fn relying_party(op: &Provider) -> Arc<RelyingParty> {
    let config = json!({
        "metadataUrl": format!("{}/.well-known/openid-configuration", op.url),
        "clientId": CLIENT,
        "clientSecret": SECRET,
        "tokenEndpointAuthMethod": "client_secret_basic",
        "redirectUri": "http://127.0.0.1/callback",
        "signals": false,
        "allowInsecure": true
    });
    Arc::new(RelyingParty::create(config.as_object().cloned().unwrap()).unwrap())
}

/// The browser's half of a sign-in for `user`: the transaction and the query it comes back with.
fn browse(rp: &RelyingParty, user: &str) -> (crate::Transaction, HashMap<String, String>) {
    let txn = rp.authorize_options(AuthorizeOptions { login_hint: user.to_string(), ..AuthorizeOptions::default() }).unwrap();
    let (_, location) = manual(&txn.url);
    (txn, query_of(&location))
}

/// Marks a cached sign-in as due for a refresh.
fn expire(rp: &RelyingParty, sid: &str) {
    let mut login = rp.session(sid).expect("a cached sign-in");
    login.expires_at = Some(now() - 1.0);
    rp.update_session(sid, login);
}

// ---- multiple users ----------------------------------------------------------------

#[test]
fn concurrency_eight_users_sign_in_at_once_and_each_keeps_their_own_session() {
    let op = start_provider();
    let rp = relying_party(op);
    for round in 0..5 {
        let barrier = Arc::new(Barrier::new(USERS));
        let handles: Vec<_> = (0..USERS)
            .map(|i| {
                let (rp, barrier) = (Arc::clone(&rp), Arc::clone(&barrier));
                thread::spawn(move || {
                    let user = format!("user-{round}-{i}");
                    let (txn, query) = browse(&rp, &user);
                    barrier.wait();
                    let login = rp.complete_session(&query, &txn, &format!("sid-{round}-{i}")).unwrap();
                    (user, login)
                })
            })
            .collect();
        let logins: Vec<(String, Login)> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let mut tokens = HashSet::new();
        for (i, (user, login)) in logins.iter().enumerate() {
            assert_eq!(&login.subject, user, "each sign-in is its own person's");
            let cached = rp.session(&format!("sid-{round}-{i}")).expect("no session is lost");
            assert_eq!(&cached.subject, user, "no session is crossed");
            assert_eq!(cached.access_token, login.access_token);
            assert!(tokens.insert(cached.access_token.clone()), "no two users share a token");
        }
        // One user's sign-out leaves the others signed in.
        rp.remove_session(&format!("sid-{round}-0"));
        assert!(rp.session(&format!("sid-{round}-0")).is_none());
        for i in 1..USERS {
            assert_eq!(rp.session(&format!("sid-{round}-{i}")).map(|l| l.subject), Some(format!("user-{round}-{i}")));
        }
        // Their tokens answer concurrently too, each their own.
        let barrier = Arc::new(Barrier::new(USERS - 1));
        let handles: Vec<_> = (1..USERS)
            .map(|i| {
                let (rp, barrier) = (Arc::clone(&rp), Arc::clone(&barrier));
                thread::spawn(move || {
                    barrier.wait();
                    (i, rp.session_access_token(&format!("sid-{round}-{i}")).unwrap())
                })
            })
            .collect();
        for h in handles {
            let (i, access) = h.join().unwrap();
            assert!(access.access_token.starts_with(&format!("at-user-{round}-{i}-")), "{} is user {i}'s", access.access_token);
        }
    }
}

// ---- one-time values -----------------------------------------------------------------

#[test]
fn concurrency_an_authorization_code_is_redeemed_exactly_once() {
    let op = start_provider();
    let rp = relying_party(op);
    for round in 0..30 {
        let (txn, query) = browse(&rp, &format!("code-user-{round}"));
        let barrier = Arc::new(Barrier::new(USERS));
        let handles: Vec<_> = (0..USERS)
            .map(|_| {
                let (rp, barrier, txn, query) = (Arc::clone(&rp), Arc::clone(&barrier), txn.clone(), query.clone());
                thread::spawn(move || {
                    barrier.wait();
                    rp.complete(&query, &txn).is_ok()
                })
            })
            .collect();
        let won = handles.into_iter().map(|h| h.join().unwrap()).filter(|ok| *ok).count();
        assert_eq!(won, 1, "round {round}: exactly one redemption of a code succeeds");
    }
}

// ---- sign-out against refresh (finding: a refresh resurrected a removed session) ----

#[test]
fn concurrency_a_refresh_in_flight_never_resurrects_a_removed_session() {
    let op = start_provider();
    op.refresh_delay_all.store(2, Ordering::SeqCst);
    let rp = relying_party(op);
    let rounds = 200;
    let mut resurrected = 0;
    for i in 0..rounds {
        let sid = format!("r{i}");
        let (txn, query) = browse(&rp, &format!("refresh-user-{i}"));
        rp.complete_session(&query, &txn, &sid).unwrap();
        expire(&rp, &sid);
        let barrier = Arc::new(Barrier::new(2));
        let refresher = {
            let (rp, sid, barrier) = (Arc::clone(&rp), sid.clone(), Arc::clone(&barrier));
            thread::spawn(move || {
                barrier.wait();
                let _ = rp.session_access_token(&sid);
            })
        };
        let remover = {
            let (rp, sid, barrier) = (Arc::clone(&rp), sid.clone(), Arc::clone(&barrier));
            let delay = (i % 10) as u64 * 300;
            thread::spawn(move || {
                barrier.wait();
                thread::sleep(Duration::from_micros(delay));
                rp.remove_session(&sid);
            })
        };
        refresher.join().unwrap();
        remover.join().unwrap();
        if rp.session(&sid).is_some() {
            resurrected += 1;
        }
    }
    assert_eq!(resurrected, 0, "a signed-out (or CAEP-revoked) session stayed removed in every one of {rounds} rounds");
}

#[test]
fn concurrency_a_forced_refresh_never_resurrects_a_removed_session() {
    let op = start_provider();
    op.refresh_delay_all.store(20, Ordering::SeqCst);
    let rp = relying_party(op);
    let (txn, query) = browse(&rp, "forced-user");
    rp.complete_session(&query, &txn, "forced").unwrap();
    let refresher = {
        let rp = Arc::clone(&rp);
        thread::spawn(move || rp.refresh_session("forced"))
    };
    thread::sleep(Duration::from_millis(5));
    rp.remove_session("forced");
    assert!(refresher.join().unwrap().is_err(), "the refresh reports that the session ended");
    assert!(rp.session("forced").is_none());
}

// ---- refresh concurrency (finding: one global refresh lock) -----------------------------

#[test]
fn concurrency_one_users_refresh_does_not_wait_for_anothers() {
    let op = start_provider();
    let rp = relying_party(op);
    for (sid, user) in [("slow", "slow-user"), ("quick", "quick-user")] {
        let (txn, query) = browse(&rp, user);
        rp.complete_session(&query, &txn, sid).unwrap();
        expire(&rp, sid);
    }
    op.refresh_delay.lock().unwrap().insert("slow-user".into(), 2000);
    let slow = {
        let rp = Arc::clone(&rp);
        thread::spawn(move || rp.session_access_token("slow"))
    };
    thread::sleep(Duration::from_millis(200));
    let started = Instant::now();
    rp.session_access_token("quick").unwrap();
    let took = started.elapsed();
    assert!(took < Duration::from_millis(1200), "the quick user's refresh took {took:?}: it waited on the slow user's");
    assert!(slow.join().unwrap().is_ok());
}

#[test]
fn concurrency_concurrent_calls_for_one_session_refresh_once() {
    let op = start_provider();
    op.refresh_delay_all.store(100, Ordering::SeqCst);
    let rp = relying_party(op);
    for round in 0..5 {
        let sid = format!("once-{round}");
        let (txn, query) = browse(&rp, &format!("once-user-{round}"));
        rp.complete_session(&query, &txn, &sid).unwrap();
        expire(&rp, &sid);
        let before = op.refreshes.load(Ordering::SeqCst);
        let barrier = Arc::new(Barrier::new(USERS));
        let handles: Vec<_> = (0..USERS)
            .map(|_| {
                let (rp, barrier, sid) = (Arc::clone(&rp), Arc::clone(&barrier), sid.clone());
                thread::spawn(move || {
                    barrier.wait();
                    rp.session_access_token(&sid).unwrap().access_token
                })
            })
            .collect();
        let tokens: HashSet<String> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert_eq!(op.refreshes.load(Ordering::SeqCst) - before, 1, "one refresh for {USERS} callers");
        assert_eq!(tokens.len(), 1, "every caller gets the refreshed token");
    }
}

// ---- single-flight (finding: client credentials and the JWKS refetch) -----------------

#[test]
fn concurrency_client_credentials_are_fetched_once_for_concurrent_callers() {
    let op = start_provider();
    op.cc_delay.store(300, Ordering::SeqCst);
    let rp = relying_party(op);
    let barrier = Arc::new(Barrier::new(USERS));
    let handles: Vec<_> = (0..USERS)
        .map(|_| {
            let (rp, barrier) = (Arc::clone(&rp), Arc::clone(&barrier));
            thread::spawn(move || {
                barrier.wait();
                rp.client_credentials("ssf.manage").unwrap().access_token
            })
        })
        .collect();
    for h in handles {
        assert_eq!(h.join().unwrap(), "app-token");
    }
    assert_eq!(op.cc_calls.load(Ordering::SeqCst), 1, "one token request for {USERS} concurrent callers");
}

#[test]
fn concurrency_the_jwks_is_refetched_once_after_a_key_rotation() {
    let op = start_provider();
    let rp = relying_party(op);
    // The first sign-in caches the provider's first key.
    let (txn, query) = browse(&rp, "jwks-first");
    rp.complete(&query, &txn).unwrap();
    assert_eq!(op.jwks_calls.load(Ordering::SeqCst), 1);
    // The provider rotates: every new ID token is signed by a key not yet cached.
    *op.rotated.lock().unwrap() = true;
    op.jwks_delay.store(300, Ordering::SeqCst);
    let pending: Vec<_> = (0..USERS).map(|i| browse(&rp, &format!("jwks-{i}"))).collect();
    let barrier = Arc::new(Barrier::new(USERS));
    let handles: Vec<_> = pending
        .into_iter()
        .map(|(txn, query)| {
            let (rp, barrier) = (Arc::clone(&rp), Arc::clone(&barrier));
            thread::spawn(move || {
                barrier.wait();
                rp.complete(&query, &txn).map(|l| l.subject)
            })
        })
        .collect();
    for h in handles {
        assert!(h.join().unwrap().is_ok(), "every sign-in verifies with the new key");
    }
    assert_eq!(op.jwks_calls.load(Ordering::SeqCst), 2, "one refetch for {USERS} concurrent signature failures");
}

// ---- shared stores ---------------------------------------------------------------------

fn login_for(user: &str) -> Login {
    Login { subject: user.to_string(), access_token: format!("at-{user}"), ..Login::default() }
}

#[test]
fn concurrency_the_session_store_loses_nothing_under_concurrent_add_remove_find() {
    let store = Arc::new(MemorySessionStore::new(100_000, 0));
    let barrier = Arc::new(Barrier::new(USERS + 1));
    let writers: Vec<_> = (0..USERS)
        .map(|t| {
            let (store, barrier) = (Arc::clone(&store), Arc::clone(&barrier));
            thread::spawn(move || {
                barrier.wait();
                for i in 0..400 {
                    let id = format!("t{t}-{i}");
                    store.set(&id, login_for(&id));
                    assert_eq!(store.get(&id).map(|l| l.subject), Some(id.clone()), "a session reads back as written");
                    if i % 2 == 1 {
                        store.remove(&id);
                        assert!(store.get(&id).is_none());
                    }
                }
            })
        })
        .collect();
    let reader = {
        let (store, barrier) = (Arc::clone(&store), Arc::clone(&barrier));
        thread::spawn(move || {
            barrier.wait();
            for _ in 0..2000 {
                let stats = store.stats();
                assert!(stats.entries <= USERS * 400);
                let _ = store.purge_expired();
            }
        })
    };
    for w in writers {
        w.join().unwrap();
    }
    reader.join().unwrap();
    assert_eq!(store.len(), USERS * 200, "every kept session is there, every removed one gone");
    assert_eq!(store.stats().evicted, 0);
}

#[test]
fn concurrency_sign_ins_and_sign_outs_through_the_relying_party_lose_nothing() {
    let op = start_provider();
    let rp = relying_party(op);
    let barrier = Arc::new(Barrier::new(USERS));
    let handles: Vec<_> = (0..USERS)
        .map(|t| {
            let (rp, barrier) = (Arc::clone(&rp), Arc::clone(&barrier));
            thread::spawn(move || {
                barrier.wait();
                for i in 0..6 {
                    let sid = format!("rp-{t}-{i}");
                    let (txn, query) = browse(&rp, &format!("person-{t}"));
                    rp.complete_session(&query, &txn, &sid).unwrap();
                    if i % 2 == 0 {
                        rp.remove_session(&sid);
                    }
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    for t in 0..USERS {
        for i in 0..6 {
            let held = rp.session(&format!("rp-{t}-{i}"));
            if i % 2 == 0 {
                assert!(held.is_none());
            } else {
                assert_eq!(held.map(|l| l.subject), Some(format!("person-{t}")));
            }
        }
    }
}

// ---- Shared Signals ---------------------------------------------------------------------

fn session(local_id: &str, person: &str, idp: &str) -> JsonMap {
    let mut out = JsonMap::new();
    out.insert("local_id".into(), json!(local_id));
    out.insert("person".into(), json!(person));
    if !idp.is_empty() {
        out.insert("idp_session".into(), json!(idp));
    }
    out
}

fn receiver_on(tx: &Transmitter, ended: Arc<Mutex<Vec<String>>>) -> SignalsReceiver {
    let receiver = SignalsReceiver::new(
        &tx.url,
        Arc::new(move |ids, _| ended.lock().unwrap().extend(ids)),
        ReceiverOptions {
            headers: Some(Arc::new(|| vec![("authorization".into(), "Bearer app-token".into())])),
            poll_interval_ms: 60_000,
            on_error: Some(Arc::new(|_| {})),
            ..ReceiverOptions::default()
        },
    )
    .unwrap();
    receiver.start().unwrap();
    receiver
}

#[test]
fn an_account_wide_event_naming_only_a_session_ends_every_session_of_its_owners() {
    let tx = start_transmitter();
    let ended = Arc::new(Mutex::new(Vec::new()));
    let receiver = receiver_on(tx, Arc::clone(&ended));
    receiver.track(session("W1", "wendy", "sid-w"));
    receiver.track(session("W2", "wendy", ""));
    receiver.track(session("X1", "xavier", "sid-x"));
    receiver.track(session("N1", "", "sid-n"));
    deliver(tx, &format!("{RISC}account-disabled"), json!({"format": "complex", "session": {"format": "opaque", "id": "sid-w"}}), json!({}), None);
    receiver.poll_once().unwrap();
    let mut got = ended.lock().unwrap().clone();
    got.sort();
    assert_eq!(got, vec!["W1".to_string(), "W2".to_string()], "every session of the person who owns the provider session");
    ended.lock().unwrap().clear();
    deliver(tx, &format!("{RISC}account-disabled"), json!({"format": "complex", "session": {"format": "opaque", "id": "sid-n"}}), json!({}), None);
    receiver.poll_once().unwrap();
    assert_eq!(*ended.lock().unwrap(), vec!["N1".to_string()], "nobody owns it: that session alone");
    ended.lock().unwrap().clear();
    deliver(tx, "https://schemas.openid.net/secevent/caep/event-type/session-revoked", json!({"format": "complex", "session": {"format": "opaque", "id": "sid-x"}}), json!({}), None);
    receiver.track(session("X2", "xavier", ""));
    receiver.poll_once().unwrap();
    assert_eq!(*ended.lock().unwrap(), vec!["X1".to_string()], "session-revoked narrows to the session");
    receiver.stop();
}

#[test]
fn a_sign_in_tracked_again_while_the_callback_runs_stays_followed() {
    let tx = start_transmitter();
    let ended = Arc::new(Mutex::new(Vec::<String>::new()));
    let slot: Arc<Mutex<Option<std::sync::Weak<SignalsReceiver>>>> = Arc::new(Mutex::new(None));
    let (ended_cb, slot_cb) = (Arc::clone(&ended), Arc::clone(&slot));
    let receiver = Arc::new(SignalsReceiver::new(
        &tx.url,
        Arc::new(move |ids, _| {
            let first = ended_cb.lock().unwrap().is_empty();
            ended_cb.lock().unwrap().extend(ids);
            // The person signs in again under the same local id meanwhile.
            if first {
                if let Some(receiver) = slot_cb.lock().unwrap().as_ref().and_then(|weak| weak.upgrade()) {
                    receiver.track(session("Z1", "zed", ""));
                }
            }
        }),
        ReceiverOptions { headers: Some(Arc::new(|| vec![("authorization".into(), "Bearer app-token".into())])), poll_interval_ms: 60_000, on_error: Some(Arc::new(|_| {})), ..ReceiverOptions::default() },
    )
    .unwrap());
    receiver.start().unwrap();
    *slot.lock().unwrap() = Some(Arc::downgrade(&receiver));
    receiver.track(session("Z1", "zed", ""));
    receiver.track(session("Z2", "zed", ""));
    let subject = json!({"format": "iss_sub", "iss": tx.url, "sub": "zed"});
    deliver(tx, &format!("{RISC}account-disabled"), subject.clone(), json!({}), None);
    receiver.poll_once().unwrap();
    ended.lock().unwrap().clear();
    deliver(tx, &format!("{RISC}account-disabled"), subject, json!({}), None);
    receiver.poll_once().unwrap();
    assert_eq!(*ended.lock().unwrap(), vec!["Z1".to_string()], "the re-tracked sign-in is still followed; the other was forgotten");
    receiver.stop();
}

#[test]
fn a_late_set_ends_only_sessions_signed_in_by_its_iat_plus_a_minute() {
    let tx = start_transmitter();
    let ended = Arc::new(Mutex::new(Vec::new()));
    let receiver = receiver_on(tx, Arc::clone(&ended));
    receiver.track(session("Y1", "yara", ""));
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    deliver_at(tx, &format!("{RISC}account-disabled"), json!({"format": "iss_sub", "iss": tx.url, "sub": "yara"}), json!({}), None, now - 120);
    receiver.poll_once().unwrap();
    assert!(ended.lock().unwrap().is_empty(), "signed in 120 s after the iat: a new sign-in, kept");
    deliver_at(tx, &format!("{RISC}account-disabled"), json!({"format": "iss_sub", "iss": tx.url, "sub": "yara"}), json!({}), None, now - 30);
    receiver.poll_once().unwrap();
    assert_eq!(*ended.lock().unwrap(), vec!["Y1".to_string()], "30 s after the iat: ended");
    receiver.stop();
}

#[test]
fn concurrency_a_session_revoked_for_one_person_ends_only_their_sessions() {
    let tx = start_transmitter();
    let ended = Arc::new(Mutex::new(Vec::new()));
    let receiver = receiver_on(tx, Arc::clone(&ended));
    // Two people, signed in at the same provider session id (a stub would do
    // that): the event names alice and that session.
    receiver.track(session("A1", "alice", "shared-sid"));
    receiver.track(session("A2", "alice", ""));
    receiver.track(session("B1", "bob", "shared-sid"));
    deliver(tx, "https://schemas.openid.net/secevent/caep/event-type/session-revoked",
        json!({"format": "complex", "user": {"format": "iss_sub", "iss": tx.url, "sub": "alice"}, "session": {"format": "opaque", "id": "shared-sid"}}), json!({}), None);
    receiver.poll_once().unwrap();
    assert_eq!(*ended.lock().unwrap(), vec!["A1".to_string()], "alice's session at that provider session, and not bob's");
    ended.lock().unwrap().clear();
    deliver(tx, "https://schemas.openid.net/secevent/caep/event-type/session-revoked", json!({"format": "iss_sub", "iss": tx.url, "sub": "alice"}), json!({}), None);
    receiver.poll_once().unwrap();
    assert_eq!(*ended.lock().unwrap(), vec!["A2".to_string()], "every remaining session of alice's, none of bob's");
    receiver.stop();
}

#[test]
fn concurrency_track_and_untrack_of_one_person_keep_the_subscription_right() {
    let tx = start_transmitter();
    *tx.subject_endpoints.lock().unwrap() = true;
    let receiver = Arc::new(receiver_on(tx, Arc::default()));
    let rounds = 150;
    let mut wrong = 0;
    for round in 0..rounds {
        let person = format!("p{round}");
        receiver.track(session(&format!("{person}-1"), &person, ""));
        let barrier = Arc::new(Barrier::new(2));
        let out = {
            let (r, b, p) = (Arc::clone(&receiver), Arc::clone(&barrier), person.clone());
            thread::spawn(move || {
                b.wait();
                r.untrack(&format!("{p}-1"));
            })
        };
        let back = {
            let (r, b, p) = (Arc::clone(&receiver), Arc::clone(&barrier), person.clone());
            thread::spawn(move || {
                b.wait();
                r.track(session(&format!("{p}-2"), &p, ""));
            })
        };
        out.join().unwrap();
        back.join().unwrap();
        // Signed in (the second sign-in): the transmitter's last word on this person is Add.
        let last = tx.subject_calls.lock().unwrap().iter().rev().find(|(_, body)| body["subject"]["sub"] == json!(person)).map(|(kind, _)| kind.clone());
        if last.as_deref() != Some("add") {
            wrong += 1;
        }
        receiver.untrack(&format!("{person}-2"));
        let last = tx.subject_calls.lock().unwrap().iter().rev().find(|(_, body)| body["subject"]["sub"] == json!(person)).map(|(kind, _)| kind.clone());
        assert_eq!(last.as_deref(), Some("remove"), "round {round}: signed out everywhere, the person is removed");
    }
    assert_eq!(wrong, 0, "a signed-in person left unsubscribed in {wrong} of {rounds} rounds");
    receiver.stop();
}

#[test]
fn concurrency_many_people_tracked_at_once_are_each_added_once() {
    let tx = start_transmitter();
    *tx.subject_endpoints.lock().unwrap() = true;
    let receiver = Arc::new(receiver_on(tx, Arc::default()));
    let barrier = Arc::new(Barrier::new(USERS));
    let handles: Vec<_> = (0..USERS)
        .map(|t| {
            let (r, b) = (Arc::clone(&receiver), Arc::clone(&barrier));
            thread::spawn(move || {
                b.wait();
                for i in 0..4 {
                    r.track(session(&format!("m{t}-{i}"), &format!("many-{}", t % 4), ""));
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    let adds: Vec<String> = tx.subject_calls.lock().unwrap().iter().filter(|(kind, _)| kind == "add").map(|(_, b)| b["subject"]["sub"].as_str().unwrap_or("").to_string()).collect();
    let unique: HashSet<&String> = adds.iter().collect();
    assert_eq!(unique.len(), 4, "four people");
    assert_eq!(adds.len(), 4, "each added once, whatever the interleaving: {adds:?}");
    receiver.stop();
}

#[test]
fn concurrency_polls_racing_stop_end_promptly() {
    let tx = start_transmitter();
    for round in 0..5 {
        let receiver = Arc::new(receiver_on(tx, Arc::default()));
        let barrier = Arc::new(Barrier::new(USERS + 1));
        let pollers: Vec<_> = (0..USERS)
            .map(|_| {
                let (r, b) = (Arc::clone(&receiver), Arc::clone(&barrier));
                thread::spawn(move || {
                    b.wait();
                    for _ in 0..5 {
                        let _ = r.poll_once();
                    }
                })
            })
            .collect();
        barrier.wait();
        let started = Instant::now();
        receiver.stop();
        assert!(started.elapsed() < Duration::from_secs(10), "round {round}: stop returned");
        for p in pollers {
            p.join().unwrap();
        }
        assert!(!receiver.health().running, "round {round}: stopped");
    }
}

#[test]
fn concurrency_concurrent_starts_make_one_stream_and_one_poll_thread() {
    let tx = start_transmitter();
    let receiver = Arc::new(
        SignalsReceiver::new(&tx.url, Arc::new(|_, _| {}), ReceiverOptions {
            headers: Some(Arc::new(|| vec![("authorization".into(), "Bearer app-token".into())])),
            poll_interval_ms: 60_000,
            on_error: Some(Arc::new(|_| {})),
            ..ReceiverOptions::default()
        })
        .unwrap(),
    );
    let barrier = Arc::new(Barrier::new(4));
    let handles: Vec<_> = (0..4)
        .map(|_| {
            let (r, b) = (Arc::clone(&receiver), Arc::clone(&barrier));
            thread::spawn(move || {
                b.wait();
                r.start()
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap().unwrap();
    }
    assert!(receiver.health().running);
    assert_eq!(*tx.created.lock().unwrap(), 1, "one stream for four concurrent starts");
    receiver.stop();
    assert!(!receiver.health().running);
}

// ---- the token cache (#93): sealed entries, hashed slots, shared stores ----------------

use crate::token_cache::{MemoryBackend, StaticKeyProvider};
use crate::{EncryptedSessionStore, Lifetimes};

const CAEP: &str = "https://schemas.openid.net/secevent/caep/event-type/";
const RISC: &str = "https://schemas.openid.net/secevent/risc/event-type/";

fn shared_keys() -> Arc<StaticKeyProvider> {
    Arc::new(StaticKeyProvider::new(&[0x11; 32], &[("k1", &[0x22; 32])]).unwrap())
}

/// Two relying parties ("processes") over one backing store with one key.
fn two_processes(op: &Provider) -> (Arc<RelyingParty>, Arc<RelyingParty>, Arc<MemoryBackend>) {
    let backend = Arc::new(MemoryBackend::new(10_000, 0));
    let keys = shared_keys();
    let one = relying_party(op);
    let two = relying_party(op);
    for rp in [&one, &two] {
        rp.set_session_store(Arc::new(EncryptedSessionStore::new(backend.clone(), keys.clone(), Lifetimes::default())));
    }
    (one, two, backend)
}

fn sign_in(rp: &RelyingParty, user: &str, sid: &str) -> Login {
    let (txn, query) = browse(rp, user);
    rp.complete_session(&query, &txn, sid).unwrap()
}

#[test]
fn the_default_store_seals_every_entry_and_never_keys_by_the_session_id() {
    let op = start_provider();
    let rp = relying_party(op);
    let store = Arc::new(MemorySessionStore::default());
    rp.set_session_store(store.clone());
    let login = sign_in(&rp, "sealed-user", "session-handle-1");
    let raw = store.raw_entries();
    assert!(!raw.is_empty());
    for (slot, envelope) in &raw {
        assert!(!slot.contains("session-handle-1"), "a slot is never the session id");
        for secret in [&login.access_token, &login.refresh_token, &login.id_token, &"sealed-user".to_string()] {
            assert!(!envelope.contains(secret.as_str()), "nothing of the sign-in is stored in the clear");
        }
        let parsed: Value = serde_json::from_str(envelope).unwrap();
        assert_eq!(parsed["v"], 1);
    }
    assert_eq!(rp.session("session-handle-1").unwrap().access_token, login.access_token);
}

#[test]
fn the_default_relying_party_works_with_every_opt_in_off() {
    // No key provider, no shared store, no receiver: sign in, read, refresh, sign out.
    let op = start_provider();
    let rp = relying_party(op);
    let login = sign_in(&rp, "plain-default", "d1");
    expire(&rp, "d1");
    let access = rp.session_access_token("d1").unwrap();
    assert_ne!(access.access_token, login.access_token);
    rp.remove_session("d1");
    assert!(rp.session("d1").is_none());
}

#[derive(Default)]
struct PlainStore {
    keys: Mutex<Vec<String>>,
    map: Mutex<HashMap<String, Login>>,
}

impl SessionStore for PlainStore {
    fn get(&self, id: &str) -> Option<Login> {
        self.map.lock().unwrap().get(id).cloned()
    }
    fn set(&self, id: &str, login: Login) {
        self.keys.lock().unwrap().push(id.to_string());
        self.map.lock().unwrap().insert(id.to_string(), login);
    }
    fn remove(&self, id: &str) {
        self.map.lock().unwrap().remove(id);
    }
}

#[test]
fn an_application_store_without_a_key_keeps_working_under_hashed_slots() {
    let op = start_provider();
    let rp = relying_party(op);
    let store = Arc::new(PlainStore::default());
    rp.set_session_store(store.clone());
    sign_in(&rp, "app-store-user", "app-session");
    let key = rp.session_store_key("app-session");
    assert_ne!(key, "app-session");
    assert!(store.keys.lock().unwrap().iter().all(|k| k == &key), "the store only ever sees the slot");
    assert!(rp.session("app-session").is_some());
    expire(&rp, "app-session");
    assert!(rp.session_access_token("app-session").is_ok(), "get, check, set without compare-and-set");
    rp.remove_session("app-session");
    assert!(rp.session("app-session").is_none());
}

#[test]
fn two_processes_share_an_encrypted_store() {
    let op = start_provider();
    let (one, two, backend) = two_processes(op);
    let login = sign_in(&one, "shared-user", "shared-1");
    assert_eq!(two.session("shared-1").map(|l| l.access_token), Some(login.access_token.clone()));
    for slot in backend.slots() {
        assert!(!backend.raw(&slot).unwrap().contains(&login.access_token));
    }
    two.remove_session("shared-1");
    assert!(one.session("shared-1").is_none(), "a sign-out in one process is seen by the other");
    // A process with another key (a rolling rotation not yet reached) reads
    // nothing and deletes nothing.
    sign_in(&one, "shared-user", "shared-2");
    let stranger = relying_party(op);
    let other = Arc::new(StaticKeyProvider::new(&[0x11; 32], &[("k9", &[0x99; 32])]).unwrap());
    let theirs = EncryptedSessionStore::new(backend.clone(), other, Lifetimes::default());
    let their_slot = theirs.slot("shared-2");
    stranger.set_session_store(Arc::new(theirs));
    let ours = EncryptedSessionStore::new(backend.clone(), shared_keys(), Lifetimes::default()).slot("shared-2");
    crate::token_cache::CacheBackend::put(&*backend, &their_slot, backend.raw(&ours).unwrap());
    assert!(stranger.session("shared-2").is_none());
    assert!(backend.raw(&their_slot).is_some(), "an entry under an unknown kid is kept");
    assert!(one.session("shared-2").is_some(), "and the process with the key still reads its own");
}

#[test]
fn two_clients_sharing_one_memory_store_read_each_others_sessions() {
    let op = start_provider();
    let store = Arc::new(MemorySessionStore::new(100, 0));
    let one = relying_party(op);
    let two = relying_party(op);
    one.set_session_store(store.clone());
    two.set_session_store(store.clone());
    let login = sign_in(&one, "memory-user", "memory-1");
    assert_eq!(two.session("memory-1").map(|l| l.access_token), Some(login.access_token), "the store's key belongs to the store");
    two.remove_session("memory-1");
    assert!(one.session("memory-1").is_none());
}

#[test]
fn an_entry_past_its_idle_timeout_is_no_session() {
    let op = start_provider();
    let rp = relying_party(op);
    let now = Arc::new(AtomicU64::new(SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64));
    let clock = {
        let now = now.clone();
        Arc::new(move || now.load(Ordering::SeqCst))
    };
    let store = EncryptedSessionStore::new(Arc::new(MemoryBackend::default()), shared_keys(), Lifetimes { idle_sec: 60, absolute_sec: 600 }).with_clock(clock);
    rp.set_session_store(Arc::new(store));
    sign_in(&rp, "idle-user", "idle-1");
    now.fetch_add(59_000, Ordering::SeqCst);
    assert!(rp.session("idle-1").is_some());
    now.fetch_add(61_000, Ordering::SeqCst);
    assert!(rp.session("idle-1").is_none(), "idle for more than the timeout");
    assert!(rp.session_access_token("idle-1").is_err());
}

#[test]
fn concurrency_a_rotation_by_another_process_is_adopted_not_signed_out() {
    let op = start_provider();
    op.one_time_refresh.store(true, Ordering::SeqCst);
    op.refresh_delay_all.store(30, Ordering::SeqCst);
    let (one, two, _) = two_processes(op);
    let mut adopted = 0;
    for round in 0..20 {
        let sid = format!("rot-{round}");
        sign_in(&one, &format!("rot-user-{round}"), &sid);
        expire(&one, &sid);
        let barrier = Arc::new(Barrier::new(2));
        let handles: Vec<_> = [Arc::clone(&one), Arc::clone(&two)]
            .into_iter()
            .map(|rp| {
                let (barrier, sid) = (Arc::clone(&barrier), sid.clone());
                thread::spawn(move || {
                    barrier.wait();
                    rp.session_access_token(&sid).map(|a| a.access_token)
                })
            })
            .collect();
        let answers: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let tokens: Vec<&String> = answers.iter().filter_map(|a| a.as_ref().ok()).collect();
        assert_eq!(tokens.len(), 2, "round {round}: both processes get a token: {answers:?}");
        if tokens[0] == tokens[1] {
            adopted += 1;
        }
        let stored = one.session(&sid).expect("the session survives the race");
        assert_eq!(&stored.access_token, tokens[0]);
    }
    assert!(adopted > 0, "the race was exercised");
}

#[test]
fn concurrency_revocation_in_another_process_wins_over_a_refresh() {
    let op = start_provider();
    op.refresh_delay_all.store(5, Ordering::SeqCst);
    let (one, two, _) = two_processes(op);
    for round in 0..60 {
        let sid = format!("rev-{round}");
        let user = format!("rev-user-{round}");
        sign_in(&one, &user, &sid);
        expire(&one, &sid);
        let barrier = Arc::new(Barrier::new(2));
        let refresher = {
            let (rp, sid, barrier) = (Arc::clone(&one), sid.clone(), Arc::clone(&barrier));
            thread::spawn(move || {
                barrier.wait();
                let _ = rp.session_access_token(&sid);
            })
        };
        let revoker = {
            let (rp, user, barrier) = (Arc::clone(&two), user.clone(), Arc::clone(&barrier));
            let delay = (round % 6) as u64 * 2;
            thread::spawn(move || {
                barrier.wait();
                thread::sleep(Duration::from_millis(delay));
                rp.remove_sessions_of_subject(&user)
            })
        };
        refresher.join().unwrap();
        let removed = revoker.join().unwrap().unwrap();
        if removed > 0 {
            assert!(one.session(&sid).is_none(), "round {round}: a revoked session is never written back");
        }
    }
}

fn signals_receiver(tx: &Transmitter, rp: &Arc<RelyingParty>) -> SignalsReceiver {
    let receiver = SignalsReceiver::new(
        &tx.url,
        Arc::new(|_, _| {}),
        ReceiverOptions { relying_party: Some(Arc::clone(rp)), poll_interval_ms: 60_000, on_error: Some(Arc::new(|_| {})), ..ReceiverOptions::default() },
    )
    .unwrap();
    receiver.start().unwrap();
    receiver
}

#[test]
fn shared_signals_remove_exactly_the_affected_sessions_in_every_process() {
    let op = start_provider();
    let tx = start_transmitter();
    let (one, two, _) = two_processes(op);
    let receiver = signals_receiver(tx, &one);
    let alice = |n: u32| json!({"format": "iss_sub", "iss": tx.url, "sub": format!("alice-{n}")});
    let revoking = [
        format!("{CAEP}session-revoked"),
        format!("{CAEP}credential-change"),
        format!("{CAEP}token-claims-change"),
        format!("{RISC}sessions-revoked"),
        format!("{RISC}account-disabled"),
        format!("{RISC}account-purged"),
        format!("{RISC}credential-compromise"),
        format!("{RISC}identifier-changed"),
    ];
    for (n, event) in revoking.iter().enumerate() {
        let n = n as u32;
        let person = format!("alice-{n}");
        sign_in(&one, &person, &format!("a{n}-one"));
        sign_in(&two, &person, &format!("a{n}-two"));
        sign_in(&one, &format!("bob-{n}"), &format!("b{n}"));
        deliver(tx, event, alice(n), json!({}), None);
        receiver.poll_once().unwrap();
        assert!(one.session(&format!("a{n}-one")).is_none(), "{event}: the session signed in here");
        assert!(one.session(&format!("a{n}-two")).is_none(), "{event}: the session signed in by the other process");
        assert!(two.session(&format!("b{n}")).is_some(), "{event}: nobody else's");
    }
    // An event that revokes nothing leaves everyone signed in.
    sign_in(&one, "carol", "c1");
    deliver(tx, &format!("{CAEP}assurance-level-change"), json!({"format": "iss_sub", "iss": tx.url, "sub": "carol"}), json!({}), None);
    receiver.poll_once().unwrap();
    assert!(two.session("c1").is_some());
    // session-revoked naming a provider session removes that one only.
    sign_in(&one, "dave", "d-one");
    sign_in(&two, "erin", "e-one");
    deliver(tx, &format!("{CAEP}session-revoked"), json!({"format": "complex", "user": {"format": "iss_sub", "iss": tx.url, "sub": "dave"}, "session": {"format": "opaque", "id": "sid-erin"}}), json!({}), None);
    receiver.poll_once().unwrap();
    assert!(two.session("e-one").is_some(), "erin's provider session, named for dave, is not dave's: nothing ends");
    assert!(one.session("d-one").is_some());
    deliver(tx, &format!("{CAEP}session-revoked"), json!({"format": "complex", "session": {"format": "opaque", "id": "sid-erin"}}), json!({}), None);
    receiver.poll_once().unwrap();
    assert!(one.session("e-one").is_none(), "the provider session alone names erin's");
    assert!(two.session("d-one").is_some());
    receiver.stop();
}

/// A session store whose index removals fail while `down` is set (a store
/// or key outage), delegating everything else.
struct FlakyIndexStore {
    inner: EncryptedSessionStore,
    down: std::sync::atomic::AtomicBool,
}

impl SessionStore for FlakyIndexStore {
    fn get(&self, id: &str) -> Option<Login> {
        self.inner.get(id)
    }

    fn set(&self, id: &str, login: Login) {
        self.inner.set(id, login)
    }

    fn remove(&self, id: &str) {
        self.inner.remove(id)
    }

    fn protects_keys(&self) -> bool {
        true
    }

    fn get_versioned(&self, id: &str) -> Option<(u64, Login)> {
        self.inner.get_versioned(id)
    }

    fn compare_and_set(&self, id: &str, expected: u64, next: Option<Login>) -> Option<bool> {
        self.inner.compare_and_set(id, expected, next)
    }

    fn index_session(&self, kind: &str, value: &str, id: &str) -> Result<(), String> {
        self.inner.index_session(kind, value, id)
    }

    fn remove_indexed(&self, kind: &str, value: &str) -> Result<usize, String> {
        if self.down.load(Ordering::SeqCst) {
            return Err("the store is down".into());
        }
        self.inner.remove_indexed(kind, value)
    }

    fn remove_indexed_created_by(&self, kind: &str, value: &str, cutoff_ms: u64) -> Result<usize, String> {
        if self.down.load(Ordering::SeqCst) {
            return Err("the store is down".into());
        }
        self.inner.remove_indexed_created_by(kind, value, cutoff_ms)
    }

    fn created_at_ms(&self, id: &str) -> Option<u64> {
        self.inner.created_at_ms(id)
    }
}

/// Keys that can be switched and forgotten (a rotation that went wrong).
struct SwitchKeys {
    current: Mutex<String>,
    known: Mutex<HashMap<String, [u8; 32]>>,
}

impl crate::token_cache::CacheKeyProvider for SwitchKeys {
    fn current(&self) -> (String, crate::token_cache::CacheKey) {
        let kid = self.current.lock().unwrap().clone();
        let key = self.known.lock().unwrap()[&kid];
        (kid, zeroize::Zeroizing::new(key))
    }

    fn by_id(&self, kid: &str) -> Result<Option<crate::token_cache::CacheKey>, String> {
        Ok(self.known.lock().unwrap().get(kid).map(|key| zeroize::Zeroizing::new(*key)))
    }

    fn index_key(&self) -> crate::token_cache::CacheKey {
        zeroize::Zeroizing::new([0x5a; 32])
    }
}

#[test]
fn a_partly_failed_removal_tells_the_application_what_went_and_the_pass_goes_on_past_an_unreadable_entry() {
    let op = start_provider();
    let tx = start_transmitter();
    let backend = Arc::new(MemoryBackend::new(10_000, 0));
    let keys = Arc::new(SwitchKeys { current: Mutex::new("a".into()), known: Mutex::new(HashMap::from([("a".to_string(), [0x01; 32]), ("b".to_string(), [0x02; 32])])) });
    let one = relying_party(op);
    let two = relying_party(op);
    let flaky = Arc::new(FlakyIndexStore { inner: EncryptedSessionStore::new(backend.clone(), keys.clone(), Lifetimes::default()), down: std::sync::atomic::AtomicBool::new(true) });
    one.set_session_store(flaky.clone());
    two.set_session_store(Arc::new(EncryptedSessionStore::new(backend.clone(), keys.clone(), Lifetimes::default())));
    let ended = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen = Arc::clone(&ended);
    let receiver = SignalsReceiver::new(
        &tx.url,
        Arc::new(move |ids, _| seen.lock().unwrap().extend(ids)),
        ReceiverOptions { relying_party: Some(Arc::clone(&one)), poll_interval_ms: 60_000, on_error: Some(Arc::new(|_| {})), ..ReceiverOptions::default() },
    )
    .unwrap();
    receiver.start().unwrap();
    sign_in(&one, "pat", "p-here");
    receiver.track(session("p-here", "pat", ""));
    sign_in(&two, "pat", "p-a");
    *keys.current.lock().unwrap() = "b".into();
    sign_in(&two, "pat", "p-b");
    let jti = deliver(tx, &format!("{RISC}account-disabled"), json!({"format": "iss_sub", "iss": tx.url, "sub": "pat"}), json!({}), None);
    // The store's removal fails after this process's own session went: the
    // application hears of that one now, and the SET waits for redelivery.
    receiver.poll_once().unwrap();
    assert_eq!(*ended.lock().unwrap(), vec!["p-here".to_string()]);
    assert!(one.session("p-here").is_none());
    assert!(!tx.acked.lock().unwrap().contains(&jti));
    // Redelivered with the store back but p-a's key forgotten: the pass
    // removes p-b past the unreadable p-a, and still does not acknowledge.
    flaky.down.store(false, Ordering::SeqCst);
    keys.known.lock().unwrap().remove("a");
    receiver.poll_once().unwrap();
    receiver.poll_once().unwrap();
    assert!(two.session("p-b").is_none(), "the pass went on past the unreadable entry");
    assert!(!tx.acked.lock().unwrap().contains(&jti), "and reported its error");
    assert_eq!(*ended.lock().unwrap(), vec!["p-here".to_string()], "nobody is announced twice");
    keys.known.lock().unwrap().insert("a".into(), [0x01; 32]);
    receiver.poll_once().unwrap();
    receiver.poll_once().unwrap();
    assert!(two.session("p-a").is_none(), "with its key back, the last one goes");
    assert!(tx.acked.lock().unwrap().contains(&jti));
    receiver.stop();
}

#[test]
fn a_set_whose_removal_failed_is_not_acknowledged_and_is_handled_on_redelivery() {
    let op = start_provider();
    let tx = start_transmitter();
    let rp = relying_party(op);
    let store = Arc::new(FlakyIndexStore { inner: EncryptedSessionStore::new(Arc::new(MemoryBackend::default()), shared_keys(), Lifetimes::default()), down: std::sync::atomic::AtomicBool::new(true) });
    rp.set_session_store(store.clone());
    let receiver = signals_receiver(tx, &rp);
    sign_in(&rp, "gail", "g1");
    let jti = deliver(tx, &format!("{RISC}account-disabled"), json!({"format": "iss_sub", "iss": tx.url, "sub": "gail"}), json!({}), None);
    receiver.poll_once().unwrap();
    receiver.poll_once().unwrap();
    assert!(!tx.acked.lock().unwrap().contains(&jti), "not acknowledged while the removal failed");
    assert!(!tx.errs.lock().unwrap().contains_key(&jti), "and not refused either");
    assert!(rp.session("g1").is_some());
    store.down.store(false, Ordering::SeqCst);
    receiver.poll_once().unwrap();
    receiver.poll_once().unwrap();
    assert!(rp.session("g1").is_none(), "the redelivered SET removed it");
    assert!(tx.acked.lock().unwrap().contains(&jti));
    receiver.stop();
}

#[test]
fn a_removal_failing_past_the_redelivery_bound_is_refused_and_retried_locally() {
    let op = start_provider();
    let tx = start_transmitter();
    let rp = relying_party(op);
    let store = Arc::new(FlakyIndexStore { inner: EncryptedSessionStore::new(Arc::new(MemoryBackend::default()), shared_keys(), Lifetimes::default()), down: std::sync::atomic::AtomicBool::new(true) });
    rp.set_session_store(store.clone());
    let receiver = signals_receiver(tx, &rp);
    // Longer than the SET's age at its first failure (its iat is in whole
    // seconds), so that failure is left for redelivery.
    receiver.set_redelivery_bound_ms(2_000);
    sign_in(&rp, "kim", "k1");
    let jti = deliver(tx, &format!("{RISC}account-disabled"), json!({"format": "iss_sub", "iss": tx.url, "sub": "kim"}), json!({}), None);
    receiver.poll_once().unwrap();
    assert!(!tx.acked.lock().unwrap().contains(&jti) && !tx.errs.lock().unwrap().contains_key(&jti), "first failure: left for redelivery");
    thread::sleep(Duration::from_millis(2_100));
    receiver.poll_once().unwrap();
    receiver.poll_once().unwrap();
    assert!(tx.errs.lock().unwrap().contains_key(&jti), "past the bound: refused");
    assert_eq!(receiver.retry_list_len(), 1, "and its removal kept locally");
    assert!(rp.session("k1").is_some());
    receiver.poll_once().unwrap();
    assert_eq!(receiver.retry_list_len(), 1, "a retry that fails again stays on the list");
    store.down.store(false, Ordering::SeqCst);
    receiver.poll_once().unwrap();
    assert_eq!(receiver.retry_list_len(), 0);
    assert!(rp.session("k1").is_none(), "the local retry removed it");
    receiver.stop();
}

fn flaky_receiver(tx: &Transmitter, rp: &Arc<RelyingParty>, lines: Arc<Mutex<Vec<String>>>) -> SignalsReceiver {
    let receiver = SignalsReceiver::new(
        &tx.url,
        Arc::new(|_, _| {}),
        ReceiverOptions { relying_party: Some(Arc::clone(rp)), poll_interval_ms: 60_000, on_error: Some(Arc::new(move |line| lines.lock().unwrap().push(line.to_string()))), ..ReceiverOptions::default() },
    )
    .unwrap();
    receiver.start().unwrap();
    receiver
}

fn flaky_rp(op: &Provider) -> (Arc<RelyingParty>, Arc<FlakyIndexStore>) {
    let rp = relying_party(op);
    let store = Arc::new(FlakyIndexStore { inner: EncryptedSessionStore::new(Arc::new(MemoryBackend::default()), shared_keys(), Lifetimes::default()), down: std::sync::atomic::AtomicBool::new(true) });
    rp.set_session_store(store.clone());
    (rp, store)
}

#[test]
fn a_set_evicted_from_the_first_failure_map_is_past_the_bound_at_once() {
    let op = start_provider();
    let tx = start_transmitter();
    let (rp, _store) = flaky_rp(op);
    let receiver = flaky_receiver(tx, &rp, Arc::new(Mutex::new(Vec::new())));
    receiver.set_retry_cap(1);
    sign_in(&rp, "olga", "o1");
    sign_in(&rp, "pia", "q1");
    let first = deliver(tx, &format!("{RISC}account-disabled"), json!({"format": "iss_sub", "iss": tx.url, "sub": "olga"}), json!({}), None);
    receiver.poll_once().unwrap();
    let second = deliver(tx, &format!("{RISC}account-disabled"), json!({"format": "iss_sub", "iss": tx.url, "sub": "pia"}), json!({}), None);
    // Both redelivered: the second's first failure evicts the first's.
    for _ in 0..3 {
        receiver.poll_once().unwrap();
    }
    let errs = tx.errs.lock().unwrap().clone();
    assert!(errs.contains_key(&first), "evicted, so past the 15-minute bound without waiting for it");
    assert!(!errs.contains_key(&second), "the second is still inside its window");
    assert_eq!(receiver.retry_list_len(), 1);
    receiver.stop();
}

#[test]
fn a_set_issued_more_than_the_bound_ago_is_past_it_on_its_first_failure() {
    let op = start_provider();
    let tx = start_transmitter();
    let (rp, _store) = flaky_rp(op);
    let receiver = flaky_receiver(tx, &rp, Arc::new(Mutex::new(Vec::new())));
    sign_in(&rp, "uma", "u1");
    sign_in(&rp, "val", "v1");
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    let old = deliver_at(tx, &format!("{RISC}account-disabled"), json!({"format": "iss_sub", "iss": tx.url, "sub": "uma"}), json!({}), None, now - 16 * 60);
    let recent = deliver_at(tx, &format!("{RISC}account-disabled"), json!({"format": "iss_sub", "iss": tx.url, "sub": "val"}), json!({}), None, now - 14 * 60);
    receiver.poll_once().unwrap();
    receiver.poll_once().unwrap();
    let errs = tx.errs.lock().unwrap().clone();
    assert!(errs.contains_key(&old), "now - iat > 15 min: refused at once and retried locally");
    assert!(!errs.contains_key(&recent), "14 min old: still inside its window");
    assert_eq!(receiver.retry_list_len(), 1);
    receiver.stop();
}

#[test]
fn the_retry_list_is_retried_within_a_budget_in_rotation_and_logs_once() {
    let op = start_provider();
    let tx = start_transmitter();
    let (rp, store) = flaky_rp(op);
    let lines = Arc::new(Mutex::new(Vec::new()));
    let receiver = flaky_receiver(tx, &rp, Arc::clone(&lines));
    receiver.set_redelivery_bound_ms(0);
    receiver.set_retry_budget(1);
    for (who, sid) in [("quinn", "r1"), ("ruth", "r2"), ("sam", "r3")] {
        sign_in(&rp, who, sid);
        deliver(tx, &format!("{RISC}account-disabled"), json!({"format": "iss_sub", "iss": tx.url, "sub": who}), json!({}), None);
    }
    for _ in 0..4 {
        receiver.poll_once().unwrap();
    }
    assert_eq!(receiver.retry_list_len(), 3, "every one refused and listed; a failed retry stays listed");
    store.down.store(false, Ordering::SeqCst);
    let mut left = Vec::new();
    for _ in 0..3 {
        receiver.poll_once().unwrap();
        left.push(receiver.retry_list_len());
    }
    assert_eq!(left, vec![2, 1, 0], "one entry a poll, each in turn");
    for sid in ["r1", "r2", "r3"] {
        assert!(rp.session(sid).is_none(), "{sid}");
    }
    let budget_lines = lines.lock().unwrap().iter().filter(|line| line.contains("retry budget")).count();
    assert_eq!(budget_lines, 1, "the budget running out is logged once");
    receiver.stop();
}

#[test]
fn an_unreadable_entry_is_kept_within_the_bound_and_past_it_only_the_same_sign_in_goes() {
    let op = start_provider();
    let tx = start_transmitter();
    let backend = Arc::new(MemoryBackend::new(10_000, 0));
    let keys = Arc::new(SwitchKeys { current: Mutex::new("a".into()), known: Mutex::new(HashMap::from([("a".to_string(), [0x01; 32]), ("b".to_string(), [0x02; 32])])) });
    // Another process that still holds key a.
    let theirs_keys = Arc::new(SwitchKeys { current: Mutex::new("a".into()), known: Mutex::new(HashMap::from([("a".to_string(), [0x01; 32]), ("b".to_string(), [0x02; 32])])) });
    let theirs = EncryptedSessionStore::new(backend.clone(), theirs_keys, Lifetimes::default());
    let rp = relying_party(op);
    rp.set_session_store(Arc::new(EncryptedSessionStore::new(backend.clone(), keys.clone(), Lifetimes::default())));
    let lines = Arc::new(Mutex::new(Vec::new()));
    let receiver = flaky_receiver(tx, &rp, Arc::clone(&lines));
    receiver.set_redelivery_bound_ms(2_000);
    sign_in(&rp, "zed", "z1");
    sign_in(&rp, "zed", "z2");
    // A rotation: the index list is re-sealed under b, and key a is lost here.
    *keys.current.lock().unwrap() = "b".into();
    sign_in(&rp, "zed", "z0");
    keys.known.lock().unwrap().remove("a");
    let jti = deliver(tx, &format!("{RISC}account-disabled"), json!({"format": "iss_sub", "iss": tx.url, "sub": "zed"}), json!({}), None);
    receiver.poll_once().unwrap();
    assert!(rp.session("z0").is_none(), "what this process can open goes");
    assert!(theirs.get("z1").is_some() && theirs.get("z2").is_some(), "within the bound, what it cannot open is kept");
    assert!(!tx.acked.lock().unwrap().contains(&jti) && !tx.errs.lock().unwrap().contains_key(&jti), "and the SET is redelivered");
    // Meanwhile z1 is signed in again in the other process: a newer sign-in.
    let login = theirs.get("z1").unwrap();
    theirs.set("z1", login);
    thread::sleep(Duration::from_millis(2_100));
    receiver.poll_once().unwrap();
    receiver.poll_once().unwrap();
    assert!(tx.errs.lock().unwrap().contains_key(&jti), "past the bound: refused");
    assert_eq!(receiver.retry_list_len(), 0);
    assert!(theirs.get("z2").is_none(), "the sign-in captured at the first failure goes");
    assert!(theirs.get("z1").is_some(), "the newer sign-in is kept");
    receiver.stop();
}

#[test]
fn past_the_bound_an_unreadable_list_waits_and_its_first_readable_listing_is_the_capture() {
    let op = start_provider();
    let tx = start_transmitter();
    let backend = Arc::new(MemoryBackend::new(10_000, 0));
    let keys = Arc::new(SwitchKeys { current: Mutex::new("a".into()), known: Mutex::new(HashMap::from([("a".to_string(), [0x01; 32]), ("c".to_string(), [0x03; 32])])) });
    let theirs_keys = Arc::new(SwitchKeys { current: Mutex::new("a".into()), known: Mutex::new(HashMap::from([("a".to_string(), [0x01; 32]), ("c".to_string(), [0x03; 32])])) });
    let theirs = EncryptedSessionStore::new(backend.clone(), theirs_keys, Lifetimes::default());
    let rp = relying_party(op);
    rp.set_session_store(Arc::new(EncryptedSessionStore::new(backend.clone(), keys.clone(), Lifetimes::default())));
    let lines = Arc::new(Mutex::new(Vec::new()));
    let receiver = flaky_receiver(tx, &rp, Arc::clone(&lines));
    receiver.set_redelivery_bound_ms(2_000);
    sign_in(&rp, "amy", "a1");
    *keys.current.lock().unwrap() = "c".into();
    sign_in(&rp, "amy", "a0");
    // The list (under c) and a1 (under a) are both unreadable here.
    keys.known.lock().unwrap().clear();
    keys.known.lock().unwrap().insert("b".into(), [0x02; 32]);
    *keys.current.lock().unwrap() = "b".into();
    let jti = deliver(tx, &format!("{RISC}account-disabled"), json!({"format": "iss_sub", "iss": tx.url, "sub": "amy"}), json!({}), None);
    receiver.poll_once().unwrap();
    thread::sleep(Duration::from_millis(2_100));
    receiver.poll_once().unwrap();
    receiver.poll_once().unwrap();
    assert!(tx.errs.lock().unwrap().contains_key(&jti), "past the bound: refused");
    assert_eq!(receiver.retry_list_len(), 1, "nothing was captured, so the retry waits");
    assert!(theirs.get("a1").is_some() && theirs.get("a0").is_some());
    // The list can be read again; a1 still cannot. That listing is the capture.
    keys.known.lock().unwrap().insert("c".into(), [0x03; 32]);
    receiver.poll_once().unwrap();
    assert_eq!(receiver.retry_list_len(), 0);
    assert!(theirs.get("a0").is_none() && theirs.get("a1").is_none(), "both go: a1 by its captured marker");
    receiver.stop();
}

#[test]
fn a_removal_past_its_retry_deadline_is_dropped_and_logged_once() {
    let op = start_provider();
    let tx = start_transmitter();
    let (rp, _store) = flaky_rp(op);
    let lines = Arc::new(Mutex::new(Vec::new()));
    let receiver = flaky_receiver(tx, &rp, Arc::clone(&lines));
    receiver.set_redelivery_bound_ms(0);
    receiver.set_retry_deadline_ms(0);
    for who in ["bea", "cal"] {
        sign_in(&rp, who, &format!("{who}-1"));
        deliver(tx, &format!("{RISC}account-disabled"), json!({"format": "iss_sub", "iss": tx.url, "sub": who}), json!({}), None);
    }
    receiver.poll_once().unwrap();
    assert_eq!(receiver.retry_list_len(), 2);
    thread::sleep(Duration::from_millis(5));
    receiver.poll_once().unwrap();
    assert_eq!(receiver.retry_list_len(), 0, "dropped at the deadline");
    assert_eq!(lines.lock().unwrap().iter().filter(|line| line.contains("retry deadline")).count(), 1, "logged once");
    receiver.stop();
}

#[test]
fn an_email_is_taken_only_when_verified() {
    let op = start_provider();
    let rp = relying_party(op);
    assert_eq!(sign_in(&rp, "verified-ann", "e1").email, "verified-ann@example.com");
    assert_eq!(sign_in(&rp, "unverified-bo", "e2").email, "", "an unverified email is not the person's");
    assert_eq!(sign_in(&rp, "stringverified-cy", "e3").email, "", "only the boolean true verifies");
}

#[test]
fn a_sign_out_never_fails_on_a_key_problem() {
    let op = start_provider();
    let rp = relying_party(op);
    let keys = Arc::new(SwitchKeys { current: Mutex::new("a".into()), known: Mutex::new(HashMap::from([("a".to_string(), [0x01; 32])])) });
    let backend = Arc::new(MemoryBackend::new(100, 0));
    rp.set_session_store(Arc::new(EncryptedSessionStore::new(backend.clone(), keys.clone(), Lifetimes::default())));
    sign_in(&rp, "tess", "t1");
    let before = backend.slots().len();
    keys.known.lock().unwrap().remove("a");
    rp.remove_session("t1");
    assert_eq!(backend.slots().len(), before - 1, "the slot is deleted without being opened");
    keys.known.lock().unwrap().insert("a".into(), [0x01; 32]);
    assert!(rp.session("t1").is_none());
}

#[test]
fn a_retried_removal_ends_only_sessions_signed_in_by_the_sets_iat_plus_a_minute() {
    let op = start_provider();
    let rp = relying_party(op);
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64;
    let event = format!("{RISC}account-disabled");
    let subject = |sub: &str| HashMap::from([("person".to_string(), sub.to_string())]);
    // Signed in 30 s after the SET's iat: covered, ended.
    sign_in(&rp, "lou", "l1");
    crate::ssf::revoke_in_store(&rp, &event, &subject("lou"), &[], Some(now - 30_000 + 60_000)).unwrap();
    assert!(rp.session("l1").is_none(), "30 s after the iat is ended");
    // Signed in 120 s after it: a new sign-in, kept.
    sign_in(&rp, "max", "m1");
    crate::ssf::revoke_in_store(&rp, &event, &subject("max"), &[], Some(now - 120_000 + 60_000)).unwrap();
    assert!(rp.session("m1").is_some(), "120 s after the iat is kept");
    // A store that cannot tell when a session was signed in: covered.
    let plain = Arc::new(PlainStore { keys: Mutex::new(Vec::new()), map: Mutex::new(HashMap::new()) });
    rp.set_session_store(plain.clone());
    sign_in(&rp, "ned", "n1");
    rp.remove_session_created_by("n1", Some(now - 120_000 + 60_000));
    assert!(rp.session("n1").is_none(), "an unknown sign-in time is removed");
}

#[test]
fn an_account_wide_event_naming_a_session_ends_every_session_of_the_person() {
    let op = start_provider();
    let tx = start_transmitter();
    let (one, two, _) = two_processes(op);
    let receiver = signals_receiver(tx, &one);
    sign_in(&one, "hank", "h1");
    sign_in(&two, "hank", "h2");
    sign_in(&one, "ivy", "i1");
    deliver(tx, &format!("{RISC}account-disabled"), json!({"format": "complex", "user": {"format": "iss_sub", "iss": tx.url, "sub": "hank"}, "session": {"format": "opaque", "id": "sid-nobody"}}), json!({}), None);
    receiver.poll_once().unwrap();
    assert!(one.session("h1").is_none() && one.session("h2").is_none(), "every session of the account, not the one named");
    assert!(two.session("i1").is_some());
    receiver.stop();
}

#[test]
fn an_event_naming_only_a_session_reaches_owners_another_process_signed_in() {
    let op = start_provider();
    let tx = start_transmitter();
    let backend = Arc::new(MemoryBackend::new(10_000, 0));
    let store = Arc::new(EncryptedSessionStore::new(backend.clone(), shared_keys(), Lifetimes::default()));
    let here = relying_party(op);
    let there = relying_party(op);
    here.set_session_store(Arc::new(EncryptedSessionStore::new(backend, shared_keys(), Lifetimes::default())));
    there.set_session_store(store.clone());
    let receiver = signals_receiver(tx, &here);
    // Signed in by the other process only, so nothing here tracks them:
    // olga at sid-olga, and olga again at another provider session.
    let at_sid = sign_in(&there, "olga", "o1");
    let mut elsewhere = at_sid.clone();
    elsewhere.sid = "sid-elsewhere".into();
    elsewhere.session_id = "o2".into();
    for (kind, value) in [("sub", "olga"), ("sid", "sid-elsewhere")] {
        store.index_session(kind, value, "o2").unwrap();
    }
    store.set("o2", elsewhere);
    sign_in(&there, "pete", "p1");
    assert_eq!(store.subjects_indexed("sid", "sid-olga"), vec!["olga".to_string()]);
    deliver(tx, &format!("{RISC}account-disabled"), json!({"format": "complex", "session": {"format": "opaque", "id": "sid-olga"}}), json!({}), None);
    receiver.poll_once().unwrap();
    assert!(there.session("o1").is_none(), "the provider session's own");
    assert!(there.session("o2").is_none(), "every session of its owner, found in the store");
    assert!(there.session("p1").is_some(), "nobody else's");
    receiver.stop();
}

#[test]
fn a_revocation_of_one_person_leaves_anothers_sign_in_under_their_old_session_id() {
    let op = start_provider();
    let rp = relying_party(op);
    let store = Arc::new(EncryptedSessionStore::new(Arc::new(MemoryBackend::new(100, 0)), shared_keys(), Lifetimes::default()));
    rp.set_session_store(store.clone());
    sign_in(&rp, "amy", "reused");
    let first = store.created_at_ms("reused").unwrap();
    thread::sleep(Duration::from_millis(5));
    sign_in(&rp, "ben", "reused");
    assert!(store.created_at_ms("reused").unwrap() > first, "a new sign-in under a used session id has a fresh sign-in time");
    let event = format!("{RISC}account-disabled");
    crate::ssf::revoke_in_store(&rp, &event, &HashMap::from([("person".to_string(), "amy".to_string())]), &[], None).unwrap();
    crate::ssf::revoke_in_store(&rp, &format!("{CAEP}session-revoked"), &HashMap::from([("idpSession".to_string(), "sid-amy".to_string())]), &[], None).unwrap();
    assert_eq!(rp.session("reused").map(|login| login.subject), Some("ben".to_string()), "amy's old rows do not reach ben's sign-in");
    crate::ssf::revoke_in_store(&rp, &event, &HashMap::from([("person".to_string(), "ben".to_string())]), &[], None).unwrap();
    assert!(rp.session("reused").is_none(), "ben's own row does");
}

#[test]
fn with_the_absolute_lifetime_off_a_retry_is_kept_for_the_default_lifetime() {
    let op = start_provider();
    let tx = start_transmitter();
    let mut config = json!({
        "metadataUrl": format!("{}/.well-known/openid-configuration", op.url),
        "clientId": CLIENT, "clientSecret": SECRET, "tokenEndpointAuthMethod": "client_secret_basic",
        "redirectUri": "http://127.0.0.1/callback", "signals": false, "allowInsecure": true,
    });
    config["sessionAbsoluteLifetimeSec"] = json!(0);
    let rp = Arc::new(RelyingParty::create(config.as_object().cloned().unwrap()).unwrap());
    let store = Arc::new(FlakyIndexStore { inner: EncryptedSessionStore::new(Arc::new(MemoryBackend::default()), shared_keys(), Lifetimes::default()), down: std::sync::atomic::AtomicBool::new(true) });
    rp.set_session_store(store);
    let receiver = flaky_receiver(tx, &rp, Arc::new(Mutex::new(Vec::new())));
    receiver.set_redelivery_bound_ms(0);
    sign_in(&rp, "rex", "r1");
    deliver(tx, &format!("{RISC}account-disabled"), json!({"format": "iss_sub", "iss": tx.url, "sub": "rex"}), json!({}), None);
    let before = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64;
    receiver.poll_once().unwrap();
    let after = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64;
    let expected = crate::token_cache::DEFAULT_ABSOLUTE_LIFETIME_SEC * 1000 + 60_000;
    let deadlines = receiver.retry_deadlines_ms();
    assert_eq!(deadlines.len(), 1);
    assert!(deadlines[0] >= before + expected - 1_000 && deadlines[0] <= after + expected, "30 days + the bound + 60 s, not minutes: {} vs {}", deadlines[0] - before, expected);
    receiver.stop();
}

#[test]
fn a_signal_event_never_prints_the_sessions_it_ended() {
    let event = crate::SignalEvent { event_type: "e".into(), payload: JsonMap::new(), subject: HashMap::from([("person".to_string(), "secret-sub".to_string())]), jti: "j1".into(), sessions: vec!["local-session-1".into()], ended: true, iat: None, txn: String::new() };
    let printed = format!("{event:?}");
    assert!(!printed.contains("local-session-1") && !printed.contains("secret-sub"), "{printed}");
    assert!(printed.contains("1 redacted") && printed.contains("person"), "{printed}");
}

#[test]
fn tokens_keys_and_secrets_are_never_printed() {
    let op = start_provider();
    let rp = relying_party(op);
    let login = sign_in(&rp, "printed-user", "p1");
    let txn = rp.authorize().unwrap();
    let printed = format!("{login:?} {:?} {txn:?} {:?}", login.access(), crate::EndSessionOptions { id_token: login.id_token.clone(), ..Default::default() });
    for secret in [&login.access_token, &login.refresh_token, &login.id_token, &txn.code_verifier, &txn.nonce, &"p1".to_string()] {
        assert!(!printed.contains(secret.as_str()), "{printed}");
    }
    assert!(printed.contains("[redacted]"));
    let keys = shared_keys();
    assert!(!format!("{keys:?}").contains("34, 34"));
    let store = MemorySessionStore::default();
    assert!(!format!("{store:?}").contains("key"));
}
