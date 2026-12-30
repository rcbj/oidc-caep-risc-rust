// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//! Issue #106: an agent's tokens, against a stub provider and a stub resource
//! authorization server that hold the rules Iya-STS holds: an assertion is
//! bound to a key and good once, a waiting one is presented again, and an
//! approval is for one transaction and is spent once.

use std::collections::{HashMap, HashSet};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};

use super::*;
use crate::b64::b64url_decode;
use crate::profile_test::{browse, dpop_cfg, rp_for, sign_jwt, start_op, Op, OpCfg};
use crate::suite::{form, json_res, read_proof, read_req, write_res};
use crate::{AuthorizeOptions, MemoryBackend, MemoryKeyProvider};

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64
}

fn claims_of(jwt: &str) -> Value {
    serde_json::from_slice(&b64url_decode(jwt.split('.').nth(1).unwrap(), "claims").unwrap()).unwrap()
}

/// The values of a form field, in order, repeats included.
fn values(body: &str, name: &str) -> Vec<String> {
    url::form_urlencoded::parse(body.as_bytes()).filter(|(key, _)| key == name).map(|(_, value)| value.into_owned()).collect()
}

#[derive(Default)]
struct State {
    /// Token requests: the server ("op" or "ras") and the raw form.
    asked: Vec<(&'static str, String)>,
    /// The `Authorization` of each request to the resource server.
    clients: Vec<String>,
    spent: HashSet<String>,
    /// What a person said about each transaction id.
    said: HashMap<String, &'static str>,
    people_asked: Vec<String>,
    revoked: HashSet<String>,
    /// One-time answers, taken before anything else.
    op_next: Vec<(u16, Value)>,
    ras_next: Vec<(u16, Value)>,
    expires_in: i64,
    /// Changes the claims or the header `typ` of the next assertions.
    assertion: Value,
    typ: &'static str,
    issued: u32,
    slow: Duration,
}

struct World {
    op: &'static Op,
    ras: String,
    state: Arc<Mutex<State>>,
    rp: Arc<RelyingParty>,
    agent: Arc<Agent>,
}

const RESOURCE: &str = "https://records.example.com/";

/// Whether the request may have its token now, by what the person said.
fn approval(state: &mut State, details: Option<&Value>) -> Option<(u16, Value)> {
    let transaction = details?.get(0)?;
    assert_eq!(transaction["type"], AGENT_TRANSACTION);
    let id = transaction["transaction_id"].as_str()?.to_string();
    let refuse = |error: &str| Some((400, json!({"error": error, "interval": 0})));
    match state.said.get(&id).copied() {
        None => {
            state.people_asked.push(id.clone());
            state.said.insert(id, "waiting");
            refuse("authorization_pending")
        }
        Some("waiting") => refuse("authorization_pending"),
        Some("approved") => {
            state.said.insert(id, "spent");
            None
        }
        Some("spent") => refuse("invalid_grant"),
        Some(other) => refuse(other),
    }
}

fn token(state: &mut State, jkt: &str, scope: &str) -> (u16, Value) {
    state.issued += 1;
    let name = format!("svc-{}", state.issued);
    (200, json!({"access_token": name, "token_type": if jkt.is_empty() { "Bearer" } else { "DPoP" }, "expires_in": state.expires_in, "scope": scope}))
}

fn world_of(cfg: OpCfg, over: Value, options: AgentOptions) -> World {
    let op = start_op(cfg);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let ras = format!("http://127.0.0.1:{}/ras", listener.local_addr().unwrap().port());
    let state = Arc::new(Mutex::new(State { expires_in: 300, typ: "oauth-id-jag+jwt", assertion: json!({}), ..State::default() }));

    // The provider: identity assertions, and plain exchanges.
    let (held, issuer) = (state.clone(), op.url.clone());
    *op.hook.lock().unwrap() = Some(Arc::new(move |req, jkt| {
        let mut state = held.lock().unwrap();
        state.asked.push(("op", req.body.clone()));
        if !state.op_next.is_empty() {
            return state.op_next.remove(0);
        }
        let asked = form(&req.body);
        let field = |name: &str| asked.get(name).cloned().unwrap_or_default();
        assert_eq!(field("grant_type"), TOKEN_EXCHANGE_GRANT);
        if state.revoked.contains(&field("subject_token")) {
            return (400, json!({"error": "invalid_grant", "error_description": "revoked"}));
        }
        let details: Option<Value> = asked.get("authorization_details").map(|text| serde_json::from_str(text).unwrap());
        if field("requested_token_type") != ID_JAG {
            assert_eq!(field("subject_token_type"), ACCESS_TOKEN);
            if let Some(refusal) = approval(&mut state, details.as_ref()) {
                return refusal;
            }
            let (status, mut answer) = token(&mut state, jkt, &field("scope"));
            answer["issued_token_type"] = json!(ACCESS_TOKEN);
            return (status, answer);
        }
        let mut claims = json!({"iss": issuer, "sub": "user-1", "aud": field("audience"), "jti": format!("j-{}", rand::random::<u64>()), "exp": now() + 300,
            "resource": field("resource"), "scope": field("scope")});
        if !jkt.is_empty() {
            claims["cnf"] = json!({"jkt": jkt});
        }
        if let Some(details) = details {
            claims["authorization_details"] = details;
        }
        for (name, value) in state.assertion.as_object().unwrap() {
            claims[name] = value.clone();
        }
        (200, json!({"access_token": sign_jwt("ES256", Some(state.typ), &claims), "issued_token_type": ID_JAG, "token_type": "N_A", "expires_in": 300}))
    }));

    // The service's own authorization server.
    let (held, issuer) = (state.clone(), ras.clone());
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let Some(req) = read_req(&mut stream) else { continue };
            let (status, headers, body) = match req.path.as_str() {
                "/.well-known/oauth-authorization-server/ras" => json_res(200, json!({"issuer": issuer, "token_endpoint": format!("{issuer}/token"),
                    "token_endpoint_auth_methods_supported": ["client_secret_basic", "private_key_jwt"], "dpop_signing_alg_values_supported": ["ES256"]})),
                "/ras/token" => {
                    let mut state = held.lock().unwrap();
                    state.asked.push(("ras", req.body.clone()));
                    state.clients.push(req.headers.get("authorization").cloned().unwrap_or_default());
                    let slow = state.slow;
                    let answer = if state.ras_next.is_empty() {
                        redeemed(&mut state, &req.body, req.headers.get("dpop").and_then(|p| read_proof(p)).map(|p| p.jkt).unwrap_or_default())
                    } else {
                        state.ras_next.remove(0)
                    };
                    drop(state);
                    thread::sleep(slow);
                    json_res(answer.0, answer.1)
                }
                _ => json_res(404, json!({"error": "not_found"})),
            };
            let _ = write_res(&mut stream, status, &headers, &body);
        }
    });

    let rp = Arc::new(rp_for(op, over));
    let agent = Arc::new(Agent::new(rp.clone(), options).unwrap());
    World { op, ras, state, rp, agent }
}

fn redeemed(state: &mut State, body: &str, jkt: String) -> (u16, Value) {
    let asked = form(body);
    let assertion = asked["assertion"].clone();
    let claims = claims_of(&assertion);
    let bound = claims["cnf"]["jkt"].as_str().unwrap_or("").to_string();
    let grant = if bound.is_empty() { JWT_BEARER_GRANT } else { JWT_DPOP_GRANT };
    if asked["grant_type"] != grant || bound != jkt || state.spent.contains(&assertion) {
        return (400, json!({"error": "invalid_grant"}));
    }
    for name in ["scope", "resource", "authorization_details"] {
        assert!(!asked.contains_key(name), "{name} is in the assertion and is not asked for again");
    }
    if let Some(refusal) = approval(state, claims.get("authorization_details")) {
        return refusal;
    }
    state.spent.insert(assertion);
    token(state, &jkt, claims["scope"].as_str().unwrap_or(""))
}

fn world() -> World {
    world_of(dpop_cfg(), json!({}), AgentOptions::default())
}

impl World {
    fn sign_in(&self, session: &str) {
        let (txn, query) = browse(&self.rp, AuthorizeOptions::default());
        self.rp.complete_session(&query, &txn, session).unwrap();
    }

    fn service(&self) -> Service {
        Service::at(&self.ras, RESOURCE, "records.read")
    }

    fn asked(&self, server: &str) -> Vec<String> {
        self.state.lock().unwrap().asked.iter().filter(|(who, _)| *who == server).map(|(_, body)| body.clone()).collect()
    }

    fn say(&self, id: &str, said: &'static str) {
        self.state.lock().unwrap().said.insert(id.into(), said);
    }
}

fn session(id: &str) -> ActingFor<'_> {
    ActingFor::Session(id)
}

fn deletion(id: &str) -> AgentTransaction {
    AgentTransaction::new(id, "delete_record", "https://records.example.com/7").unwrap().detail("reason", "The person asked for it").unwrap()
}

fn quick() -> ApprovalWait {
    ApprovalWait { longest: Duration::from_secs(20), every: Duration::from_millis(5), cancel: CancelWait::default() }
}

// ---- tokens for a service ---------------------------------------------------------

#[test]
fn an_identity_assertion_is_asked_for_and_redeemed_with_one_key() {
    let w = world();
    w.sign_in("s");
    let access = w.agent.access(session("s"), &w.service()).unwrap();
    assert_eq!((access.token_type.as_str(), access.scope.as_str()), ("DPoP", "records.read"));
    let asked = &w.asked("op")[0];
    assert_eq!(values(asked, "subject_token_type"), [ID_TOKEN]);
    assert_eq!(values(asked, "subject_token"), [w.rp.session("s").unwrap().id_token]);
    assert_eq!(values(asked, "audience"), [w.ras.clone()]);
    assert_eq!(values(asked, "resource"), [RESOURCE]);
    assert_eq!(values(asked, "scope"), ["records.read"]);
    // The answer to a second question is the kept token.
    assert_eq!(w.agent.access(session("s"), &w.service()).unwrap().access_token, access.access_token);
    assert_eq!((w.asked("op").len(), w.asked("ras").len()), (1, 1));
    // Scopes are a set, and another set is another token.
    let mut other = w.service();
    other.scope = "records.write records.read".into();
    let both = w.agent.access(session("s"), &other).unwrap().access_token;
    other.scope = "records.read  records.write".into();
    assert_eq!(w.agent.access(session("s"), &other).unwrap().access_token, both);
    assert_ne!(both, access.access_token);
    // A service that refuses the token is asked for with a new one.
    w.agent.forget_access(session("s"), &w.service());
    assert_ne!(w.agent.access(session("s"), &w.service()).unwrap().access_token, access.access_token);
    // A call proves the key, for its own method and address.
    let headers = w.agent.headers("POST", "https://records.example.com/mcp", &access).unwrap();
    assert_eq!(headers[0], ("authorization".to_string(), format!("DPoP {}", access.access_token)));
    let proof = read_proof(&headers.iter().find(|(name, _)| name == "dpop").unwrap().1).unwrap();
    assert_eq!((proof.claims["htm"].as_str(), Some(proof.jkt)), (Some("POST"), w.rp.dpop_jkt()));
}

#[test]
fn the_provider_exchanges_the_session_token_for_its_own_services() {
    let w = world_of(dpop_cfg(), json!({}), AgentOptions { actor_token: Some(Arc::new(|| Ok(TypedToken::jwt("svid")))), ..AgentOptions::default() });
    w.sign_in("s");
    let mut service = Service::new(RESOURCE, "records.read");
    service.parameters = vec![("agent_session".into(), "run-1".into())];
    let access = w.agent.access(session("s"), &service).unwrap();
    let asked = &w.asked("op")[0];
    assert_eq!(values(asked, "subject_token"), [w.rp.session("s").unwrap().access_token]);
    assert_eq!((values(asked, "actor_token"), values(asked, "actor_token_type")), (vec!["svid".to_string()], vec![JWT.to_string()]));
    assert_eq!(values(asked, "agent_session"), ["run-1"]);
    // Naming the provider itself is the same service.
    service.authorization_server = w.op.url.clone();
    assert_eq!(w.agent.access(session("s"), &service).unwrap().access_token, access.access_token);
    // A parameter the library sends itself cannot be smuggled in.
    service.parameters = vec![("subject_token".into(), "x".into())];
    assert_eq!(w.agent.access(session("s"), &service).unwrap_err().kind, AgentErrorKind::Config);
    assert_eq!(w.asked("op").len(), 1);
}

#[test]
fn a_sign_in_names_what_its_token_is_for() {
    let w = world_of(dpop_cfg(), json!({"resource": "https://sts.example.com/resource"}), AgentOptions::default());
    let (txn, _) = browse(&w.rp, AuthorizeOptions::default());
    assert!(txn.url.contains("&resource=https%3A%2F%2Fsts.example.com%2Fresource&"), "{}", txn.url);
    for wrong in ["resource", "https://sts.example.com/#x"] {
        let config = crate::profile_test::base(w.op, json!({"resource": wrong}));
        assert_eq!(RelyingParty::create(config).err().unwrap().code, "config");
    }
}

#[test]
fn an_agent_with_nobody_present_uses_its_own_credential() {
    let w = world();
    let access = w.agent.access(ActingFor::Itself, &Service::new(RESOURCE, "records.read")).unwrap();
    assert_eq!((access.access_token.as_str(), access.token_type.as_str()), ("app-token", "DPoP"));
    assert!(w.asked("op").is_empty(), "no exchange");
}

#[test]
fn an_exchange_sends_every_audience_and_resource() {
    let w = world();
    let request = TokenExchange { subject: TypedToken::access_token("a"), audiences: vec!["one".into(), "two".into()], resources: vec!["https://a.example/".into(), "https://b.example/?x=1&y=2".into()], ..TokenExchange::default() };
    w.agent.exchange(&request, None).unwrap();
    let asked = &w.asked("op")[0];
    assert_eq!(values(asked, "audience"), ["one", "two"]);
    assert_eq!(values(asked, "resource"), ["https://a.example/", "https://b.example/?x=1&y=2"]);
    // Another type than the one asked for is not used.
    w.state.lock().unwrap().op_next.push((200, json!({"access_token": "x", "issued_token_type": ID_TOKEN, "token_type": "DPoP"})));
    let request = TokenExchange { requested_token_type: ACCESS_TOKEN.into(), ..request };
    assert_eq!(w.agent.exchange(&request, None).unwrap_err().kind, AgentErrorKind::Protocol);
    // Nor a Bearer token where a key was proved.
    w.state.lock().unwrap().op_next.push((200, json!({"access_token": "x", "issued_token_type": ACCESS_TOKEN, "token_type": "Bearer"})));
    assert_eq!(w.agent.exchange(&request, None).unwrap_err().kind, AgentErrorKind::Protocol);
}

#[test]
fn a_service_client_redeems_as_itself() {
    let w = world();
    w.sign_in("s");
    let mut service = w.service();
    service.client = Some(ServiceClient::secret_basic("agent-there", "its-own-credential").unwrap());
    w.agent.access(session("s"), &service).unwrap();
    let basic = w.state.lock().unwrap().clients[0].clone();
    use base64::Engine;
    let sent = base64::engine::general_purpose::STANDARD.decode(basic.strip_prefix("Basic ").unwrap()).unwrap();
    assert_eq!(String::from_utf8(sent).unwrap(), "agent-there:its-own-credential");
    // Another client has another token.
    w.agent.access(session("s"), &w.service()).unwrap();
    assert_eq!(w.asked("ras").len(), 2);
    // One the server does not take is found out before anything is sent.
    service.client = Some(ServiceClient::secret_post("another-agent", "its-own-credential").unwrap());
    let err = w.agent.access(session("s"), &service).unwrap_err();
    assert_eq!(err.kind, AgentErrorKind::Config);
    assert!(!format!("{:?} {err}", service).contains("its-own-credential"));
    assert_eq!(w.asked("ras").len(), 2);
}

#[test]
fn an_agent_needs_a_key_unless_it_is_told_otherwise() {
    let op = start_op(OpCfg::default());
    let rp = Arc::new(rp_for(op, json!({})));
    assert_eq!(Agent::new(rp, AgentOptions::default()).unwrap_err().kind, AgentErrorKind::Config);
    let w = world_of(OpCfg::default(), json!({}), AgentOptions { allow_unbound: true, ..AgentOptions::default() });
    w.sign_in("s");
    assert_eq!(w.agent.access(session("s"), &w.service()).unwrap().token_type, "Bearer");
    assert_eq!(values(&w.asked("ras")[0], "grant_type"), [JWT_BEARER_GRANT]);
}

#[test]
fn an_assertion_that_is_not_what_was_asked_for_is_not_presented() {
    let w = world();
    w.sign_in("s");
    for (claims, typ) in [(json!({"aud": "https://elsewhere.example"}), "oauth-id-jag+jwt"), (json!({"aud": [w.ras, "https://elsewhere.example"]}), "oauth-id-jag+jwt"), (json!({"cnf": {"jkt": "another"}}), "oauth-id-jag+jwt"), (json!({"cnf": null}), "oauth-id-jag+jwt"), (json!({"exp": null}), "oauth-id-jag+jwt"), (json!({}), "at+jwt")] {
        {
            let mut state = w.state.lock().unwrap();
            (state.assertion, state.typ) = (claims.clone(), typ);
        }
        assert_eq!(w.agent.access(session("s"), &w.service()).unwrap_err().kind, AgentErrorKind::Protocol, "{claims} {typ}");
    }
    assert!(w.asked("ras").is_empty());
}

#[test]
fn a_server_that_names_another_issuer_is_not_used() {
    let w = world();
    w.sign_in("s");
    let mut service = w.service();
    service.authorization_server = w.ras.replace("/ras", "/other");
    assert_eq!(w.agent.access(session("s"), &service).unwrap_err().kind, AgentErrorKind::Protocol);
    let metadata = json!({"issuer": "https://a.example", "token_endpoint": "http://a.example/token"});
    let read = |issuer: &str, insecure| Server::from_metadata(issuer, metadata.as_object().unwrap(), insecure).is_ok();
    assert!(!read("https://a.example/", true) && !read("https://a.example", false) && read("https://a.example", true));
    for named in ["records", "https://a.example/?x=1", "ftp://a.example"] {
        service.authorization_server = named.into();
        assert_eq!(w.agent.access(session("s"), &service).unwrap_err().kind, AgentErrorKind::Config, "{named}");
    }
}

// ---- the session a token comes from -----------------------------------------------

#[test]
fn an_expired_id_token_gives_way_to_the_refresh_token() {
    let mut cfg = dpop_cfg();
    cfg.id_token_life = 5;
    let w = world_of(cfg, json!({}), AgentOptions::default());
    w.sign_in("s");
    w.agent.access(session("s"), &w.service()).unwrap();
    let sent = w.rp.session("s").unwrap().refresh_token;
    assert_eq!((values(&w.asked("op")[0], "subject_token_type"), values(&w.asked("op")[0], "subject_token")), (vec![REFRESH_TOKEN.to_string()], vec![sent.clone()]));
    // Another request refreshed the session between the read and the question:
    // the new refresh token is used, once.
    w.state.lock().unwrap().revoked.insert(sent);
    let (rp, held) = (w.rp.clone(), w.state.clone());
    let refresher = thread::spawn(move || {
        while held.lock().unwrap().asked.iter().filter(|(who, _)| *who == "op").count() < 2 {
            thread::sleep(Duration::from_millis(2));
        }
        rp.refresh_session("s").unwrap();
    });
    w.agent.forget_access(session("s"), &w.service());
    w.agent.access(session("s"), &w.service()).unwrap();
    refresher.join().unwrap();
    assert_eq!(w.asked("op").len(), 3);
    // One that is refused and was not replaced: the person signs in again.
    let current = w.rp.session("s").unwrap().refresh_token;
    w.state.lock().unwrap().revoked.insert(current);
    w.agent.forget_access(session("s"), &w.service());
    let err = w.agent.access(session("s"), &w.service()).unwrap_err();
    assert_eq!((err.kind, err.oauth_error.as_str()), (AgentErrorKind::SignInRequired, "invalid_grant"));
}

#[test]
fn a_kept_token_ends_with_the_sign_in_it_came_from() {
    let w = world();
    w.sign_in("s");
    let first = w.agent.access(session("s"), &w.service()).unwrap().access_token;
    // A refresh is the same sign-in.
    w.rp.refresh_session("s").unwrap();
    assert_eq!(w.agent.access(session("s"), &w.service()).unwrap().access_token, first);
    // Another sign-in under the same session id is not, even the same person's.
    thread::sleep(Duration::from_millis(5));
    w.sign_in("s");
    let second = w.agent.access(session("s"), &w.service()).unwrap().access_token;
    assert_ne!(second, first);
    w.op.sign_in_as("user-2", None);
    w.sign_in("other");
    assert_ne!(w.agent.access(session("other"), &w.service()).unwrap().access_token, second);
    w.rp.remove_session("s");
    assert_eq!(w.agent.access(session("s"), &w.service()).unwrap_err().kind, AgentErrorKind::SignInRequired);
    assert_eq!(w.agent.access(session("never"), &w.service()).unwrap_err().kind, AgentErrorKind::SignInRequired);
}

#[test]
fn a_sign_out_during_the_request_drops_its_token() {
    let w = world();
    w.sign_in("s");
    w.state.lock().unwrap().slow = Duration::from_millis(300);
    let (agent, service) = (w.agent.clone(), w.service());
    let asking = thread::spawn(move || agent.access(ActingFor::Session("s"), &service));
    while w.asked("ras").is_empty() {
        thread::sleep(Duration::from_millis(2));
    }
    w.rp.remove_session("s");
    assert_eq!(asking.join().unwrap().unwrap_err().kind, AgentErrorKind::SignInRequired);
}

#[test]
fn many_callers_cause_one_request() {
    let w = world();
    w.sign_in("s");
    w.state.lock().unwrap().slow = Duration::from_millis(50);
    let callers: Vec<_> = (0..12).map(|_| {
        let (agent, service) = (w.agent.clone(), w.service());
        thread::spawn(move || agent.access(ActingFor::Session("s"), &service).unwrap().access_token)
    }).collect();
    let tokens: HashSet<String> = callers.into_iter().map(|caller| caller.join().unwrap()).collect();
    assert_eq!((tokens.len(), w.asked("op").len(), w.asked("ras").len()), (1, 1, 1));
    assert_eq!(w.agent.flights.len(), 0, "no lock is left behind");
}

#[test]
fn a_token_near_its_end_is_not_kept() {
    let w = world();
    w.sign_in("s");
    w.state.lock().unwrap().expires_in = 20;
    let first = w.agent.access(session("s"), &w.service()).unwrap().access_token;
    assert_ne!(w.agent.access(session("s"), &w.service()).unwrap().access_token, first);
    let w = world_of(dpop_cfg(), json!({}), AgentOptions { keep_sec: 0, ..AgentOptions::default() });
    w.sign_in("s");
    let first = w.agent.access(session("s"), &w.service()).unwrap().access_token;
    assert_ne!(w.agent.access(session("s"), &w.service()).unwrap().access_token, first);
}

#[test]
fn a_shared_store_is_sealed_and_answers_the_other_process() {
    /// Remembers everything it was given to keep.
    struct Watched(MemoryBackend, Mutex<String>);
    impl crate::CacheBackend for Watched {
        fn get(&self, slot: &str) -> Option<(u64, String)> {
            self.0.get(slot)
        }
        fn put(&self, slot: &str, value: String) {
            self.1.lock().unwrap().push_str(&format!("{slot} {value}\n"));
            self.0.put(slot, value);
        }
        fn delete(&self, slot: &str) {
            self.0.delete(slot);
        }
    }
    let (backend, keys) = (Arc::new(Watched(MemoryBackend::new(100, 900), Mutex::default())), Arc::new(MemoryKeyProvider::new()));
    let options = AgentOptions { store: Some((backend.clone(), keys)), ..AgentOptions::default() };
    let w = world_of(dpop_cfg(), json!({}), options.clone());
    w.sign_in("s");
    let access = w.agent.access(session("s"), &w.service()).unwrap();
    let raw = backend.1.lock().unwrap().clone();
    assert!(!raw.is_empty() && !raw.contains(&access.access_token) && !raw.contains("records"), "{raw}");
    // The same relying party in another process has the same key.
    let other = Agent::new(w.rp.clone(), options).unwrap();
    assert_eq!(other.access(session("s"), &w.service()).unwrap().access_token, access.access_token);
    assert_eq!(w.asked("ras").len(), 1);
}

// ---- approvals --------------------------------------------------------------------

#[test]
fn a_transaction_waits_for_a_person_and_its_token_is_kept_nowhere() {
    let w = world();
    w.sign_in("s");
    let ask = || w.agent.transaction(session("s"), &w.service(), &deletion("t-1"));
    assert!(matches!(ask().unwrap(), Approval::Pending { .. }));
    assert!(matches!(ask().unwrap(), Approval::Pending { .. }));
    // One question to the person, and one assertion, presented twice.
    assert_eq!(w.state.lock().unwrap().people_asked, ["t-1"]);
    assert_eq!((w.asked("op").len(), w.asked("ras").len()), (1, 2));
    assert_eq!(values(&w.asked("ras")[0], "assertion"), values(&w.asked("ras")[1], "assertion"));
    let details: Value = serde_json::from_str(&values(&w.asked("op")[0], "authorization_details")[0]).unwrap();
    assert_eq!(details, json!([{"type": "agent_transaction", "transaction_id": "t-1", "actions": ["delete_record"], "identifier": "https://records.example.com/7", "details": {"reason": "The person asked for it"}}]));
    w.say("t-1", "approved");
    let Approval::Approved(access) = ask().unwrap() else { panic!("approved") };
    // It is no answer to an ordinary question, and it is spent.
    assert_ne!(w.agent.access(session("s"), &w.service()).unwrap().access_token, access.access_token);
    assert_eq!(ask().unwrap_err().kind, AgentErrorKind::Refused);
}

#[test]
fn a_wait_ends_with_the_answer() {
    let w = world();
    w.sign_in("s");
    let (said, state) = (["approved", "access_denied", "expired_token"], w.state.clone());
    for (id, said) in ["yes", "no", "late"].into_iter().zip(said) {
        let state = state.clone();
        let person = thread::spawn(move || {
            while state.lock().unwrap().said.get(id) != Some(&"waiting") {
                thread::sleep(Duration::from_millis(2));
            }
            thread::sleep(Duration::from_millis(20));
            state.lock().unwrap().said.insert(id.into(), said);
        });
        let answer = w.agent.wait_for_approval(session("s"), &w.service(), &deletion(id), &quick());
        person.join().unwrap();
        match id {
            "yes" => assert_eq!(answer.unwrap().token_type, "DPoP"),
            "no" => assert_eq!(answer.unwrap_err().kind, AgentErrorKind::Denied),
            _ => assert_eq!(answer.unwrap_err().kind, AgentErrorKind::Expired),
        }
    }
    assert_eq!(w.state.lock().unwrap().people_asked, ["yes", "no", "late"]);
}

#[test]
fn a_wait_ends_when_told_to_and_with_the_session() {
    let w = world();
    w.sign_in("s");
    let short = ApprovalWait { longest: Duration::from_millis(60), ..quick() };
    assert_eq!(w.agent.wait_for_approval(session("s"), &w.service(), &deletion("a"), &short).unwrap_err().kind, AgentErrorKind::Pending);
    // Cancelled in the middle of a long pause, it does not sit it out.
    let long = ApprovalWait { longest: Duration::from_secs(600), every: Duration::from_secs(300), cancel: CancelWait::default() };
    let cancel = long.cancel.clone();
    let stopper = thread::spawn(move || {
        thread::sleep(Duration::from_millis(50));
        cancel.cancel();
    });
    let started = Instant::now();
    assert_eq!(w.agent.wait_for_approval(session("s"), &w.service(), &deletion("b"), &long).unwrap_err().kind, AgentErrorKind::Cancelled);
    assert!(started.elapsed() < Duration::from_secs(60));
    stopper.join().unwrap();
    let (rp, state) = (w.rp.clone(), w.state.clone());
    let leaver = thread::spawn(move || {
        while !state.lock().unwrap().said.contains_key("c") {
            thread::sleep(Duration::from_millis(2));
        }
        rp.remove_session("s");
    });
    assert_eq!(w.agent.wait_for_approval(session("s"), &w.service(), &deletion("c"), &quick()).unwrap_err().kind, AgentErrorKind::SignInRequired);
    leaver.join().unwrap();
}

#[test]
fn a_wait_outlasts_a_server_that_is_away_for_a_moment() {
    let w = world();
    w.sign_in("s");
    w.say("t", "approved");
    w.state.lock().unwrap().ras_next = vec![(503, json!({"error": "temporarily_unavailable"})), (502, json!({}))];
    w.agent.wait_for_approval(session("s"), &w.service(), &deletion("t"), &quick()).unwrap();
    // The assertion was not spent by an answer that decided nothing.
    assert_eq!((w.asked("op").len(), w.asked("ras").len()), (1, 3));
    w.state.lock().unwrap().ras_next = vec![(503, json!({"error": "temporarily_unavailable"})); 20];
    assert_eq!(w.agent.wait_for_approval(session("s"), &w.service(), &deletion("u"), &quick()).unwrap_err().kind, AgentErrorKind::Unavailable);
}

#[test]
fn two_threads_with_one_transaction_get_one_token() {
    let w = world();
    w.sign_in("s");
    w.say("t", "approved");
    let callers: Vec<_> = (0..6).map(|_| {
        let (agent, service) = (w.agent.clone(), w.service());
        thread::spawn(move || agent.transaction(ActingFor::Session("s"), &service, &deletion("t")).is_ok())
    }).collect();
    assert_eq!(callers.into_iter().map(|c| c.join().unwrap()).filter(|ok| *ok).count(), 1);
}

#[test]
fn the_pause_follows_the_server() {
    let wait = ApprovalWait { every: Duration::from_secs(5), ..ApprovalWait::default() };
    let mut poll = Poll::new(&wait);
    let refused = |error: &str, kind| Err(AgentError { oauth_error: error.into(), ..AgentError::new(kind, error) });
    let pause = |poll: &mut Poll, answer| poll.next(answer).unwrap().unwrap_err().as_secs();
    assert_eq!(pause(&mut poll, Ok(Approval::Pending { retry_after_sec: 12 })), 12);
    assert_eq!(pause(&mut poll, refused("slow_down", AgentErrorKind::Pending)), 10);
    assert_eq!(pause(&mut poll, Ok(Approval::Pending { retry_after_sec: 1 })), 10, "slower from now on");
    assert_eq!(poll.next(refused("access_denied", AgentErrorKind::Denied)).unwrap_err().kind, AgentErrorKind::Denied);
}

#[test]
fn a_refusal_says_what_the_agent_can_do() {
    let w = world();
    w.sign_in("s");
    w.state.lock().unwrap().ras_next.push((400, json!({"error": "insufficient_user_authentication", "acr_values": "urn:example:strong", "max_age": 60})));
    let err = w.agent.access(session("s"), &w.service()).unwrap_err();
    assert_eq!((err.kind, err.acr_values.as_str(), err.max_age), (AgentErrorKind::SignInRequired, "urn:example:strong", Some(60.0)));
    for (status, body, kind) in [
        (400, json!({"error": "invalid_grant"}), AgentErrorKind::Refused),
        (400, json!({"error": "invalid_scope"}), AgentErrorKind::Refused),
        (403, json!({"error": "access_denied"}), AgentErrorKind::Denied),
        (500, json!({"error": "server_error"}), AgentErrorKind::Unavailable),
        (404, json!({}), AgentErrorKind::Protocol),
    ] {
        w.state.lock().unwrap().ras_next.push((status, body.clone()));
        assert_eq!(w.agent.access(session("s"), &w.service()).unwrap_err().kind, kind, "{status} {body}");
    }
}

// ---- what a transaction may say ----------------------------------------------------

#[test]
fn a_call_is_approved_with_every_argument_or_not_at_all() {
    let needed = ApprovalRequired { action: "pay".into(), identifier: "https://pay.example/".into() };
    let args = |value: Value| value.as_object().unwrap().clone();
    let made = AgentTransaction::for_call("t", &needed, &args(json!({"payee": "A", "amount": "12.50", "currency": "EUR", "urgent": true, "count": 2.0}))).unwrap();
    assert_eq!(made.authorization_details(), json!([{"type": "agent_transaction", "transaction_id": "t", "actions": ["pay"], "identifier": "https://pay.example/",
        "details": {"urgent": "true", "count": "2"}, "payee": "A", "amount": "12.50", "currency": "EUR"}]));
    let mut many = args(json!({}));
    for n in 0..11 {
        many.insert(format!("n{n}"), json!("x"));
    }
    for refused in [args(json!({"note": ""})), args(json!({"note": "a\u{200b}b"})), args(json!({"note": "x".repeat(257)})), args(json!({"bad name": "x"})), args(json!({"amount": "1"})), args(json!({"Payee": "x"})), many] {
        assert_eq!(AgentTransaction::for_call("t", &needed, &refused).unwrap_err().kind, AgentErrorKind::Config, "{refused:?}");
    }
    for amount in ["01", "1.", "1e3", "-1", "1.123456789", ""] {
        assert!(deletion("t").payment("A", amount, "EUR").is_err(), "{amount}");
    }
    assert!(deletion("t").payment("A", "0.5", "eur").is_err());
    for id in ["", " x", "x\n", "a\u{202e}b"] {
        assert!(AgentTransaction::new(id, "a", "b").is_err(), "{id:?}");
    }
    // 128 characters as the server counts them: UTF-16 units.
    assert!(AgentTransaction::new(&"😀".repeat(64), "a", "b").is_ok() && AgentTransaction::new(&"😀".repeat(65), "a", "b").is_err());
    assert_ne!(AgentTransaction::new_id(), AgentTransaction::new_id());
    assert!(!format!("{:?}", deletion("t")).contains("The person asked"));
}

#[test]
fn a_demand_is_read_where_a_refusal_carries_it() {
    let body = json!({"error": "approval_required", "message": "Ask", "approval": {"actions": ["pay"], "identifier": "https://pay.example/"}});
    let wanted = Some(Demand::Approval(ApprovalRequired { action: "pay".into(), identifier: "https://pay.example/".into() }));
    for answer in [
        body.clone(),
        json!({"jsonrpc": "2.0", "id": 1, "error": {"code": -32000, "message": "no", "data": body}}),
        json!({"jsonrpc": "2.0", "id": 1, "error": {"code": -32000, "message": format!("403: {body}")}}),
        json!({"jsonrpc": "2.0", "id": 1, "result": {"isError": true, "content": [{"type": "text", "text": "refused"}, {"type": "text", "text": body.to_string()}]}}),
    ] {
        assert_eq!(Demand::read(&answer), wanted, "{answer}");
    }
    let two = json!({"error": "approval_required", "approval": {"actions": ["a", "b"], "identifier": "x"}});
    for answer in [
        json!({"result": {"content": [{"type": "text", "text": body.to_string()}]}}),
        json!({"result": {"isError": "true", "content": [{"type": "text", "text": body.to_string()}]}}),
        json!({"error": {"code": -32000, "message": "denied"}}), two, json!({}), json!([]), json!("approval_required"),
        json!({"result": {"resultType": "input_required", "requestState": ""}}),
        json!({"result": {"resultType": "input_required", "requestState": "s", "inputRequests": {"q": {}}}}),
    ] {
        assert_eq!(Demand::read(&answer), None, "{answer}");
    }
    let waits = Demand::read(&json!({"result": {"resultType": "input_required", "requestState": "opaque-state"}})).unwrap();
    assert_eq!(waits, Demand::SendAgain { request_state: "opaque-state".into() });
    assert!(!format!("{waits:?}").contains("opaque-state"));
}

#[cfg(feature = "tokio")]
#[test]
fn the_async_forms_wait_without_a_thread() {
    fn shared<T: Send + Sync>() {}
    shared::<Agent>();
    let w = world();
    w.sign_in("s");
    let runtime = tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap();
    runtime.block_on(async {
        assert_eq!(w.agent.access_async(session("s"), &w.service()).await.unwrap().token_type, "DPoP");
        let (service, state) = (w.service(), w.state.clone());
        let person = thread::spawn(move || {
            while state.lock().unwrap().said.get("t") != Some(&"waiting") {
                thread::sleep(Duration::from_millis(2));
            }
            state.lock().unwrap().said.insert("t".into(), "approved");
        });
        let transaction = deletion("t");
        w.agent.wait_for_approval_async(session("s"), &service, &transaction, &quick()).await.unwrap();
        person.join().unwrap();
    });
}
