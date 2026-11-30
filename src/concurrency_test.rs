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
use crate::suite::{deliver, form, json_res, keys, manual, query_of, read_req, ssf_keys, start_transmitter, write_res, Req, Transmitter};
use crate::value::JsonMap;
use crate::{AuthorizeOptions, Login, MemorySessionStore, ReceiverOptions, RelyingParty, SessionStore, SignalsReceiver};

const CLIENT: &str = "oidc-caep-risc-demo";
const SECRET: &str = "test-secret";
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
    let sig = SigningKey::<Sha256>::new(key).sign_with_rng(&mut rand::thread_rng(), signing.as_bytes()).to_vec();
    format!("{signing}.{}", URL_SAFE_NO_PAD.encode(sig))
}

fn mint(op: &Provider, subject: &str, nonce: &str) -> Value {
    let n = op.seq.fetch_add(1, Ordering::SeqCst);
    let access = format!("at-{subject}-{n}");
    let refresh = format!("rt-{subject}-{n}");
    let t = now() as i64;
    let mut claims = json!({
        "iss": op.url, "sub": subject, "aud": CLIENT, "exp": t + 300, "iat": t,
        "email": format!("{subject}@example.com"), "preferred_username": subject, "sid": format!("sid-{subject}"),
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
                list.push(json!({"kty": "RSA", "n": b64url_encode(&k.n().to_bytes_be()), "e": b64url_encode(&k.e().to_bytes_be()), "kid": "op2", "alg": "RS256", "use": "sig"}));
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
                    let Some(subject) = op.refresh.lock().unwrap().get(params.get("refresh_token").map(String::as_str).unwrap_or("")).cloned() else {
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
    assert_eq!(rp.session_slots_held(), 0, "no per-session lock outlives its refresh");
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
    assert_eq!(rp.jwks_fetches(), 2);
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
