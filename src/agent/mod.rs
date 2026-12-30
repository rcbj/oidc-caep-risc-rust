// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//! An AI agent that works for the person who signed in, or for nobody present:
//! the access token for each service it calls, on the authority it was
//! delegated, and a person's approval where an action needs one.
//!
//! `RelyingParty` signs the person in. An `Agent` over it asks for everything
//! after that. `docs/agents.md` is the user guide.

#[cfg(feature = "tokio")]
mod async_api;
mod cache;
mod demand;
mod error;
mod request;
mod server;
mod transaction;

#[cfg(test)]
mod agent_test;

use std::fmt;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::Value;

pub use cache::AGENT_NAMESPACE;
pub use demand::{ApprovalRequired, Demand};
pub use error::{AgentError, AgentErrorKind};
pub use request::{ActingFor, Approval, IdentityAssertion, IssuedToken, Service, ServiceClient, TokenExchange, TypedToken};
pub use transaction::{AgentTransaction, AGENT_TRANSACTION};

use crate::dpop::resource_wants_nonce;
use crate::rp::{check_token_type, Access, ClientKey, FormClient, Login, RelyingParty, REFRESH_RACE_GRACE_MS};
use crate::token_cache::{CacheBackend, CacheKeyProvider};
use crate::value::{as_f64, map_str, JsonMap};
use cache::{AgentCache, Flights, ASSERTION_MARGIN_SEC};
use server::{Server, Servers};

pub const ACCESS_TOKEN: &str = "urn:ietf:params:oauth:token-type:access_token";
pub const ID_TOKEN: &str = "urn:ietf:params:oauth:token-type:id_token";
pub const REFRESH_TOKEN: &str = "urn:ietf:params:oauth:token-type:refresh_token";
pub const JWT: &str = "urn:ietf:params:oauth:token-type:jwt";
/// An identity assertion (draft-ietf-oauth-identity-assertion-authz-grant).
pub const ID_JAG: &str = "urn:ietf:params:oauth:token-type:id-jag";

const TOKEN_EXCHANGE_GRANT: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
const JWT_BEARER_GRANT: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";
const JWT_DPOP_GRANT: &str = "urn:ietf:params:oauth:grant-type:jwt-dpop";

/// The longest an agent's token is kept, whatever its own lifetime: 15 minutes.
/// A delegation that was narrowed is noticed no later than this.
pub const DEFAULT_KEEP_SEC: u64 = 900;
/// The pause between two questions about one transaction.
pub const DEFAULT_POLL_SEC: u64 = 5;
/// An approval waits an hour at Iya-STS unless its realm says otherwise.
pub const DEFAULT_WAIT_SEC: u64 = 3600;

const RESERVED: [&str; 18] = [
    "grant_type", "client_id", "client_secret", "client_assertion", "client_assertion_type", "assertion", "subject_token", "subject_token_type", "actor_token",
    "actor_token_type", "requested_token_type", "audience", "resource", "scope", "authorization_details", "refresh_token", "code", "code_verifier",
];

pub(crate) fn now_sec() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

/// Where an agent's own proof of who it is comes from, asked for with every
/// exchange because such a proof is short-lived: a JWT-SVID, for example.
pub type ActorTokenSource = Arc<dyn Fn() -> Result<TypedToken, String> + Send + Sync>;

/// How an `Agent` works. `AgentOptions::default()` is right for one process.
#[derive(Clone)]
#[non_exhaustive]
pub struct AgentOptions {
    /// Allows a relying party with no DPoP key. Off: its tokens would be good
    /// for whoever finds one, so `Agent::new` refuses it.
    pub allow_unbound: bool,
    /// Sent as RFC 8693's `actor_token` with each exchange.
    pub actor_token: Option<ActorTokenSource>,
    /// Where tokens are kept, sealed: this process's memory, or a store several
    /// processes share with the keys they share.
    pub store: Option<(Arc<dyn CacheBackend>, Arc<dyn CacheKeyProvider>)>,
    /// The longest a token is kept, in seconds. 0 keeps none.
    pub keep_sec: u64,
}

impl Default for AgentOptions {
    fn default() -> Self {
        Self { allow_unbound: false, actor_token: None, store: None, keep_sec: DEFAULT_KEEP_SEC }
    }
}

impl fmt::Debug for AgentOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentOptions").field("allow_unbound", &self.allow_unbound).field("actor_token", &self.actor_token.is_some()).field("store", &self.store.is_some()).field("keep_sec", &self.keep_sec).finish()
    }
}

/// Stops a wait from another thread. Clones stop together.
#[derive(Clone, Debug, Default)]
pub struct CancelWait(Arc<(Mutex<bool>, Condvar)>);

impl CancelWait {
    pub fn cancel(&self) {
        *self.0 .0.lock().unwrap_or_else(|e| e.into_inner()) = true;
        self.0 .1.notify_all();
    }

    pub fn is_cancelled(&self) -> bool {
        *self.0 .0.lock().unwrap_or_else(|e| e.into_inner())
    }

    // Whether it was cancelled before the pause was over.
    fn pause(&self, pause: Duration) -> bool {
        let held = self.0 .0.lock().unwrap_or_else(|e| e.into_inner());
        *self.0 .1.wait_timeout_while(held, pause, |cancelled| !*cancelled).unwrap_or_else(|e| e.into_inner()).0
    }
}

/// How long to wait for a person, and how often to ask.
#[derive(Clone, Debug)]
pub struct ApprovalWait {
    pub longest: Duration,
    /// The least time between two questions. The server may ask for more.
    pub every: Duration,
    pub cancel: CancelWait,
}

impl Default for ApprovalWait {
    fn default() -> Self {
        Self { longest: Duration::from_secs(DEFAULT_WAIT_SEC), every: Duration::from_secs(DEFAULT_POLL_SEC), cancel: CancelWait::default() }
    }
}

/// What one wait does next. Shared by the blocking and the tokio forms.
pub(crate) struct Poll {
    deadline: Instant,
    every: Duration,
    misses: u32,
}

impl Poll {
    const MOST_MISSES: u32 = 5;
    const LONGEST_PAUSE: Duration = Duration::from_secs(60);

    pub(crate) fn new(wait: &ApprovalWait) -> Self {
        // An hour's wait more than anyone needs is still a time that exists.
        let longest = wait.longest.min(Duration::from_secs(30 * 86_400));
        Self { deadline: Instant::now() + longest, every: wait.every.max(Duration::from_millis(if cfg!(test) { 1 } else { 1000 })), misses: 0 }
    }

    /// The token, or how long to pause before the next question.
    pub(crate) fn next(&mut self, answer: Result<Approval, AgentError>) -> Result<Result<Access, Duration>, AgentError> {
        let pause = match answer {
            Ok(Approval::Approved(access)) => return Ok(Ok(access)),
            Ok(Approval::Pending { retry_after_sec }) => {
                self.misses = 0;
                self.every.max(Duration::from_secs(retry_after_sec))
            }
            // RFC 8628 section 3.5: five seconds more, from now on.
            Err(err) if err.oauth_error == "slow_down" => {
                self.every += Duration::from_secs(5);
                self.every
            }
            Err(err) if err.kind == AgentErrorKind::Unavailable && self.misses < Self::MOST_MISSES => {
                self.misses += 1;
                let backoff = self.every.saturating_mul(1 << self.misses).min(Self::LONGEST_PAUSE.max(self.every));
                backoff.max(Duration::from_secs(err.retry_after_sec.unwrap_or(0)))
            }
            Err(err) => return Err(err),
        };
        if Instant::now() + pause > self.deadline {
            return Err(AgentError::new(AgentErrorKind::Pending, "no person has answered yet; the same transaction can be asked for again"));
        }
        Ok(Err(pause))
    }
}

/// An agent over a relying party. `Send + Sync`: make one and share it.
///
/// Every token it asks for is bound to the relying party's DPoP key, so a call
/// to a service is made with `headers`. Everything it keeps is short-lived and
/// sealed, and is not answered once the session it came from has ended.
pub struct Agent {
    rp: Arc<RelyingParty>,
    options: AgentOptions,
    servers: Servers,
    cache: AgentCache,
    flights: Flights,
}

impl fmt::Debug for Agent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Agent").field("options", &self.options).finish_non_exhaustive()
    }
}

// The sign-in a request is made on, and what identifies it.
struct SignIn {
    login: Login,
    binding: String,
}

impl Agent {
    /// The relying party needs DPoP: `dpop` `auto` (the default) or `always`,
    /// at a provider that takes it. Processes that share `AgentOptions::store`
    /// share a `dpopKey` too, or each keeps tokens the others have no use for.
    pub fn new(rp: Arc<RelyingParty>, options: AgentOptions) -> Result<Self, AgentError> {
        if !rp.uses_dpop() && !options.allow_unbound {
            return Err(AgentError::config("an agent's tokens are bound to a key, and this relying party uses no DPoP: set dpop to auto or always, or set AgentOptions::allow_unbound"));
        }
        let cache = AgentCache::new(options.store.clone(), options.keep_sec);
        Ok(Self { rp, options, servers: Servers::default(), cache, flights: Flights::default() })
    }

    pub fn relying_party(&self) -> &Arc<RelyingParty> {
        &self.rp
    }

    // ---- the usual calls ----------------------------------------------------------

    /// The access token for a service: the one kept while it has more than 30
    /// seconds left, or a new one. Concurrent callers for one token cause one
    /// request.
    ///
    /// For a person, the authority is what they delegated to the agent. Signing
    /// in is not a delegation, so without one the server refuses.
    pub fn access(&self, acting_for: ActingFor<'_>, service: &Service) -> Result<Access, AgentError> {
        let sign_in = self.sign_in(acting_for)?;
        let slot = self.slot("access", sign_in.as_ref(), service, None);
        if let Some(kept) = self.cache.access(&slot) {
            return Ok(kept);
        }
        self.flights.alone(&slot, || {
            if let Some(kept) = self.cache.access(&slot) {
                return Ok(kept);
            }
            let access = self.ask(acting_for, sign_in.as_ref(), service, None)?.into_access();
            self.still_signed_in(acting_for, sign_in.as_ref())?;
            self.cache.keep_access(&slot, &access);
            Ok(access)
        })
    }

    /// Drops the kept token for a service, because the service refused it. The
    /// next `access` asks for a new one, or is refused.
    pub fn forget_access(&self, acting_for: ActingFor<'_>, service: &Service) {
        if let Ok(sign_in) = self.sign_in(acting_for) {
            self.cache.forget(&self.slot("access", sign_in.as_ref(), service, None));
        }
    }

    /// Asks once for the access token of one action a person has to approve.
    /// The first question puts it to them; the same transaction asked again
    /// says where it stands, and nobody is asked twice.
    ///
    /// Refusals are errors: `Denied`, `Expired`, and `Refused` where the
    /// delegation does not cover the action.
    pub fn transaction(&self, acting_for: ActingFor<'_>, service: &Service, transaction: &AgentTransaction) -> Result<Approval, AgentError> {
        let sign_in = self.sign_in(acting_for)?;
        let details = transaction.authorization_details();
        // Two threads with one approved transaction would both spend it.
        let slot = self.slot("assertion", sign_in.as_ref(), service, Some(&details));
        self.flights.alone(&slot, || match self.ask(acting_for, sign_in.as_ref(), service, Some((&details, &slot))) {
            Ok(issued) => {
                self.still_signed_in(acting_for, sign_in.as_ref())?;
                Ok(Approval::Approved(issued.into_access()))
            }
            Err(err) if err.oauth_error == "authorization_pending" => Ok(Approval::Pending { retry_after_sec: err.retry_after_sec.unwrap_or(DEFAULT_POLL_SEC) }),
            Err(err) => Err(err),
        })
    }

    /// `transaction` until a person has answered, the wait is over
    /// (`AgentErrorKind::Pending`; ask again later with the same transaction)
    /// or it is cancelled. It ends too when the person's session does.
    ///
    /// It blocks this thread. On tokio use `wait_for_approval_async`, and with
    /// many waiting at once keep the transactions and call `transaction`.
    pub fn wait_for_approval(&self, acting_for: ActingFor<'_>, service: &Service, transaction: &AgentTransaction, wait: &ApprovalWait) -> Result<Access, AgentError> {
        let mut poll = Poll::new(wait);
        loop {
            if wait.cancel.is_cancelled() {
                return Err(Self::cancelled());
            }
            match poll.next(self.transaction(acting_for, service, transaction))? {
                Ok(access) => return Ok(access),
                Err(pause) => {
                    if wait.cancel.pause(pause) {
                        return Err(Self::cancelled());
                    }
                }
            }
        }
    }

    pub(crate) fn cancelled() -> AgentError {
        AgentError::new(AgentErrorKind::Cancelled, "the wait for an approval was cancelled")
    }

    /// The headers of one call to a service: `Authorization`, and a DPoP proof
    /// for this method and URL where the token is bound to the key. A proof is
    /// good once, so ask for new headers for every call.
    pub fn headers(&self, method: &str, url: &str, access: &Access) -> Result<Vec<(String, String)>, AgentError> {
        Ok(self.rp.resource_headers(method, url, &access.access_token, &access.token_type)?)
    }

    /// Notes the `DPoP-Nonce` of a service's answer for the next proof there.
    /// True: the call was refused for that nonce alone (RFC 9449 section 9),
    /// so send it once more with new `headers`.
    pub fn note_answer(&self, url: &str, status: u16, www_authenticate: &str, dpop_nonce: &str) -> bool {
        let Some(dpop) = self.rp.dpop() else {
            return false;
        };
        dpop.remember_nonce(url, dpop_nonce);
        !dpop_nonce.trim().is_empty() && resource_wants_nonce(status, www_authenticate)
    }

    // ---- the requests they are made of --------------------------------------------

    /// One token exchange at the provider, as the relying party's client or
    /// another. Nothing is kept.
    pub fn exchange(&self, request: &TokenExchange, client: Option<&ServiceClient>) -> Result<IssuedToken, AgentError> {
        if request.subject.token.is_empty() || request.subject.token_type.is_empty() || request.actor.as_ref().is_some_and(|actor| actor.token.is_empty() || actor.token_type.is_empty()) {
            return Err(AgentError::config("a token exchange needs a subject token, and every token its type"));
        }
        let mut fields = vec![("grant_type", TOKEN_EXCHANGE_GRANT), ("subject_token", &request.subject.token), ("subject_token_type", &request.subject.token_type)];
        if let Some(actor) = &request.actor {
            fields.extend([("actor_token", actor.token.as_str()), ("actor_token_type", &actor.token_type)]);
        }
        fields.push(("requested_token_type", &request.requested_token_type));
        fields.extend(request.audiences.iter().map(|one| ("audience", one.as_str())));
        fields.extend(request.resources.iter().map(|one| ("resource", one.as_str())));
        fields.push(("scope", &request.scope));
        let server = self.provider()?;
        let (document, proof_sent) = self.post(&server, client, fields, request.authorization_details.as_ref(), &request.parameters)?;
        read_issued(&document, proof_sent, &request.scope, Some(&request.requested_token_type))
    }

    /// The provider's identity assertion (ID-JAG) about a session's person, for
    /// `service.authorization_server`. `access` asks for one and redeems it.
    pub fn identity_assertion(&self, session_id: &str, service: &Service, authorization_details: Option<&Value>) -> Result<IdentityAssertion, AgentError> {
        let sign_in = self.sign_in(ActingFor::Session(session_id))?.expect("a session has a sign-in");
        self.assert_identity(session_id, &sign_in, service, authorization_details)
    }

    /// Redeems an identity assertion, or another issuer's RFC 7523 grant, at
    /// the authorization server that takes it. `scope` and `resource` are sent
    /// only when given: an identity assertion already says both.
    pub fn redeem(&self, assertion: &str, key_bound: bool, service: &Service) -> Result<IssuedToken, AgentError> {
        let server = self.server_of(service)?;
        self.redeem_at(&server, assertion, key_bound, service)
    }

    fn redeem_at(&self, server: &Server, assertion: &str, key_bound: bool, service: &Service) -> Result<IssuedToken, AgentError> {
        let grant = if key_bound { JWT_DPOP_GRANT } else { JWT_BEARER_GRANT };
        let fields = vec![("grant_type", grant), ("assertion", assertion), ("resource", &service.resource), ("scope", &service.scope)];
        let (document, proof_sent) = self.post(server, service.client.as_deref(), fields, None, &service.parameters)?;
        read_issued(&document, proof_sent, &service.scope, None)
    }

    fn ask(&self, acting_for: ActingFor<'_>, sign_in: Option<&SignIn>, service: &Service, transaction: Option<(&Value, &str)>) -> Result<IssuedToken, AgentError> {
        let server = self.server_of(service)?;
        let details = transaction.map(|(details, _)| details);
        let (ActingFor::Session(session_id), Some(sign_in)) = (acting_for, sign_in) else {
            let fields = vec![("grant_type", "client_credentials"), ("resource", &service.resource), ("scope", &service.scope)];
            let (document, proof_sent) = self.post(&server, service.client.as_deref(), fields, details, &service.parameters)?;
            return read_issued(&document, proof_sent, &service.scope, None);
        };
        if server.issuer == self.provider_issuer() {
            let own = self.rp.session_access_token(session_id).map_err(|err| self.session_failed(session_id, err.into()))?;
            return self.exchange(
                &TokenExchange {
                    subject: TypedToken::access_token(&own.access_token),
                    actor: self.actor()?,
                    resources: vec![service.resource.clone()],
                    scope: service.scope.clone(),
                    authorization_details: details.cloned(),
                    parameters: service.parameters.clone(),
                    ..TokenExchange::default()
                },
                service.client.as_deref(),
            );
        }
        // An assertion whose transaction waits is presented again: the refusal
        // did not spend it.
        let kept = transaction.and_then(|(_, slot)| self.cache.assertion(slot));
        let assertion = match kept {
            Some(kept) => kept,
            None => self.assert_identity(session_id, sign_in, service, details)?,
        };
        // What was signed is what is asked for, so the redemption names neither.
        let bare = Service { resource: String::new(), scope: String::new(), ..service.clone() };
        let outcome = self.redeem_at(&server, &assertion.token, !assertion.key_thumbprint.is_empty(), &bare);
        if let Some((_, slot)) = transaction {
            match &outcome {
                Err(err) if matches!(err.kind, AgentErrorKind::Pending | AgentErrorKind::Unavailable) => self.cache.keep_assertion(slot, &assertion),
                _ => self.cache.forget(slot),
            }
        }
        outcome
    }

    fn assert_identity(&self, session_id: &str, sign_in: &SignIn, service: &Service, details: Option<&Value>) -> Result<IdentityAssertion, AgentError> {
        if service.authorization_server.is_empty() || service.authorization_server == self.provider_issuer() {
            return Err(AgentError::config("an identity assertion is for another authorization server than the provider"));
        }
        let mut request = TokenExchange {
            actor: self.actor()?,
            requested_token_type: ID_JAG.into(),
            audiences: vec![service.authorization_server.clone()],
            resources: vec![service.resource.clone()],
            scope: service.scope.clone(),
            authorization_details: details.cloned(),
            ..TokenExchange::default()
        };
        request.subject = self.subject_of(&sign_in.login)?;
        // The person signed in to the relying party's own client, so that is
        // who asks, whoever redeems it.
        let issued = match self.exchange(&request, None) {
            Err(err) if err.oauth_error == "invalid_grant" && request.subject.token_type == REFRESH_TOKEN => {
                // Another request may have refreshed the session meanwhile.
                request.subject = self.rotated(session_id, sign_in, &request.subject.token).ok_or_else(|| AgentError { kind: AgentErrorKind::SignInRequired, ..err })?;
                self.exchange(&request, None)?
            }
            other => other?,
        };
        let assertion = IdentityAssertion::read(&issued.token)?;
        if assertion.audience != service.authorization_server {
            return Err(AgentError::protocol(format!("the identity assertion is for {}, not {}", assertion.audience, service.authorization_server)));
        }
        let own_key = self.rp.dpop_jkt().unwrap_or_default();
        if assertion.key_thumbprint != own_key {
            return Err(AgentError::protocol(if assertion.key_thumbprint.is_empty() { "the identity assertion names no key, though this client proved one" } else { "the identity assertion names another key than this client's" }));
        }
        Ok(assertion)
    }

    // The ID token while it is good, then the refresh token, which lets the
    // agent go on without another sign-in.
    fn subject_of(&self, login: &Login) -> Result<TypedToken, AgentError> {
        let good = login.claims.get("exp").and_then(as_f64).is_some_and(|at| at - now_sec() > ASSERTION_MARGIN_SEC);
        if good && !login.id_token.is_empty() {
            return Ok(TypedToken::new(&self.rp.open_nested(&login.id_token)?, ID_TOKEN));
        }
        if !login.refresh_token.is_empty() {
            return Ok(TypedToken::new(&login.refresh_token, REFRESH_TOKEN));
        }
        Err(AgentError::new(AgentErrorKind::SignInRequired, "the session's ID token has expired and there is no refresh token"))
    }

    // The session's refresh token once it is another than `sent`. The refresh
    // that replaced it may not have reached the store yet.
    fn rotated(&self, session_id: &str, sign_in: &SignIn, sent: &str) -> Option<TypedToken> {
        let deadline = Instant::now() + Duration::from_millis(REFRESH_RACE_GRACE_MS);
        loop {
            let (login, binding) = self.rp.session_binding(session_id)?;
            if binding != sign_in.binding {
                return None;
            }
            if login.refresh_token != sent {
                return self.subject_of(&login).ok();
            }
            if Instant::now() >= deadline {
                return None;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    }

    // ---- what they need -----------------------------------------------------------

    fn sign_in(&self, acting_for: ActingFor<'_>) -> Result<Option<SignIn>, AgentError> {
        let ActingFor::Session(session_id) = acting_for else {
            return Ok(None);
        };
        let (login, binding) = self.rp.session_binding(session_id).ok_or_else(Self::no_session)?;
        Ok(Some(SignIn { login, binding }))
    }

    fn no_session() -> AgentError {
        AgentError::new(AgentErrorKind::SignInRequired, "there is no such session, or it has ended")
    }

    // A refresh that failed ended the session, which is what the caller has to
    // know.
    fn session_failed(&self, session_id: &str, error: AgentError) -> AgentError {
        if self.rp.session(session_id).is_some() {
            return error;
        }
        AgentError { kind: AgentErrorKind::SignInRequired, ..error }
    }

    // A sign-out while the request was under way: its token is dropped.
    fn still_signed_in(&self, acting_for: ActingFor<'_>, before: Option<&SignIn>) -> Result<(), AgentError> {
        let now = self.sign_in(acting_for)?;
        if now.map(|s| s.binding) == before.map(|s| s.binding.clone()) {
            return Ok(());
        }
        Err(Self::no_session())
    }

    // Everything that makes one token another. The key is in it, because a
    // token bound to another process's key is of no use here.
    fn slot(&self, kind: &str, sign_in: Option<&SignIn>, service: &Service, details: Option<&Value>) -> String {
        let mut scopes: Vec<&str> = service.scope.split_whitespace().collect();
        scopes.sort_unstable();
        scopes.dedup();
        let own = self.rp.own_client().0;
        let client = service.client.as_ref().map(|client| client.client_id().to_string()).unwrap_or_else(|| map_str(own, "clientId"));
        let server = if service.authorization_server.is_empty() { self.provider_issuer() } else { service.authorization_server.clone() };
        let id = serde_json::json!([sign_in.map(|s| &s.binding), self.provider_issuer(), map_str(own, "clientId"), client, self.rp.dpop_jkt(), server, service.resource, scopes, service.parameters, details]);
        self.cache.slot(kind, &id.to_string())
    }

    fn actor(&self) -> Result<Option<TypedToken>, AgentError> {
        self.options.actor_token.as_ref().map(|source| source()).transpose().map_err(|why| AgentError::new(AgentErrorKind::Unavailable, format!("the agent's own token could not be had: {why}")))
    }

    fn provider_issuer(&self) -> String {
        map_str(self.rp.metadata(), "issuer")
    }

    fn provider(&self) -> Result<Server, AgentError> {
        let allow_insecure = self.rp.config().get("allowInsecure").is_some_and(crate::value::is_exact_true);
        Server::from_metadata(&self.provider_issuer(), self.rp.metadata(), allow_insecure)
    }

    fn server_of(&self, service: &Service) -> Result<Arc<Server>, AgentError> {
        if service.authorization_server.is_empty() || service.authorization_server == self.provider_issuer() {
            return Ok(Arc::new(self.provider()?));
        }
        self.servers.find(&service.authorization_server, self.rp.config(), self.rp.tls_ca())
    }

    // Empty values are left out: OAuth reads an empty parameter as an absent one.
    fn post(&self, server: &Server, client: Option<&ServiceClient>, fields: Vec<(&str, &str)>, details: Option<&Value>, parameters: &[(String, String)]) -> Result<(JsonMap, bool), AgentError> {
        if let Some((name, _)) = parameters.iter().find(|(name, _)| name.is_empty() || RESERVED.contains(&name.as_str())) {
            return Err(AgentError::config(format!("the parameter {name:?} has a field of its own and cannot be an extra one")));
        }
        let mut form: Vec<(String, String)> = fields.into_iter().filter(|(_, value)| !value.is_empty()).map(|(name, value)| (name.to_string(), value.to_string())).collect();
        if let Some(details) = details {
            form.push(("authorization_details".into(), details.to_string()));
        }
        form.extend(parameters.iter().cloned());
        let (config, key): (&JsonMap, Option<&ClientKey>) = client.map_or_else(|| self.rp.own_client(), |client| (&client.config, client.key.as_ref()));
        server.takes(&map_str(config, "tokenEndpointAuthMethod"), self.rp.dpop_alg())?;
        Ok(self.rp.post_fields(&server.token_endpoint, &FormClient { config, key, audience: &server.issuer }, &form)?)
    }
}

/// Reads a token response. `requested` is the token type an exchange asked for
/// (empty: the server's choice), and `None` for any other grant.
fn read_issued(document: &JsonMap, proof_sent: bool, asked_scope: &str, requested: Option<&str>) -> Result<IssuedToken, AgentError> {
    let text = |name: &str| document.get(name).and_then(Value::as_str).unwrap_or("").to_string();
    let token = text("access_token");
    let token_type = text("token_type");
    if token.is_empty() || token_type.is_empty() {
        return Err(AgentError::protocol("the token response has no access_token or no token_type"));
    }
    let issued_token_type = text("issued_token_type");
    if let Some(requested) = requested {
        if issued_token_type.is_empty() {
            return Err(AgentError::protocol("the token exchange's answer has no issued_token_type"));
        }
        if !requested.is_empty() && issued_token_type != requested {
            return Err(AgentError::protocol(format!("the token exchange asked for {requested} and was answered {issued_token_type}")));
        }
    }
    // `N_A` is a token that is no access token (RFC 8693 section 2.2.1), so
    // one that was asked for as an access token cannot be it.
    let usable = requested.is_none_or(|requested| requested.is_empty() || requested == ACCESS_TOKEN);
    if !token_type.eq_ignore_ascii_case("N_A") {
        if requested.is_some_and(request::is_assertion_type) {
            return Err(AgentError::protocol(format!("the identity assertion came with token_type {token_type}, not N_A")));
        }
        check_token_type(&token_type, proof_sent)?;
    } else if usable {
        return Err(AgentError::protocol("the token response's token is no access token (token_type N_A)"));
    }
    let scope = document.get("scope").and_then(Value::as_str).unwrap_or(asked_scope).to_string();
    Ok(IssuedToken {
        token,
        issued_token_type,
        token_type,
        expires_at: document.get("expires_in").and_then(as_f64).filter(|n| *n >= 0.0).map(|n| now_sec() + n),
        scope,
        refresh_token: text("refresh_token"),
        authorization_details: document.get("authorization_details").filter(|v| !v.is_null()).cloned(),
    })
}
