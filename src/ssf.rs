// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value};

use crate::b64::b64url_decode;
use crate::discovery::well_known_urls;
use crate::error::OidcError;
use crate::http::send;
use crate::rp::RelyingParty;
use crate::keys::{kty_for, verify_signature, SUPPORTED_JWS};
use crate::value::{as_f64, as_map, as_map_owned, as_string_list, clip, contains_str, is_exact_true, json_compact, map_str, sprint, JsonMap};

const POLL_METHOD: &str = "urn:ietf:rfc:8936";
const CAEP: &str = "https://schemas.openid.net/secevent/caep/event-type/";
const RISC: &str = "https://schemas.openid.net/secevent/risc/event-type/";
const SSF: &str = "https://schemas.openid.net/secevent/ssf/event-type/";

fn now_sec() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

/// Short names for CAEP, RISC, and SSF event types.
pub fn event_map() -> HashMap<&'static str, String> {
    let mut out = HashMap::new();
    let pairs = [
        ("sessionRevoked", format!("{CAEP}session-revoked")),
        ("tokenClaimsChange", format!("{CAEP}token-claims-change")),
        ("credentialChange", format!("{CAEP}credential-change")),
        ("assuranceLevelChange", format!("{CAEP}assurance-level-change")),
        ("deviceComplianceChange", format!("{CAEP}device-compliance-change")),
        ("sessionEstablished", format!("{CAEP}session-established")),
        ("sessionPresented", format!("{CAEP}session-presented")),
        ("riskLevelChange", format!("{CAEP}risk-level-change")),
        ("accountCredentialChangeRequired", format!("{RISC}account-credential-change-required")),
        ("accountPurged", format!("{RISC}account-purged")),
        ("accountDisabled", format!("{RISC}account-disabled")),
        ("accountEnabled", format!("{RISC}account-enabled")),
        ("identifierChanged", format!("{RISC}identifier-changed")),
        ("identifierRecycled", format!("{RISC}identifier-recycled")),
        ("credentialCompromise", format!("{RISC}credential-compromise")),
        ("optIn", format!("{RISC}opt-in")),
        ("optOutInitiated", format!("{RISC}opt-out-initiated")),
        ("optOutCancelled", format!("{RISC}opt-out-cancelled")),
        ("optOutEffective", format!("{RISC}opt-out-effective")),
        ("recoveryActivated", format!("{RISC}recovery-activated")),
        ("recoveryInformationChanged", format!("{RISC}recovery-information-changed")),
        ("sessionsRevoked", format!("{RISC}sessions-revoked")),
        ("verification", format!("{SSF}verification")),
        ("streamUpdated", format!("{SSF}stream-updated")),
    ];
    for (name, uri) in pairs {
        out.insert(name, uri);
    }
    out
}

/// The event-type map. Built once per call; tests compare a few keys.
pub struct Event;

impl Event {
    pub fn get(name: &str) -> String {
        event_map().get(name).cloned().unwrap_or_default()
    }
}

pub fn default_events_requested() -> Vec<String> {
    ["sessionRevoked", "credentialChange", "assuranceLevelChange", "tokenClaimsChange", "accountDisabled", "accountEnabled", "accountPurged", "credentialCompromise", "sessionsRevoked", "accountCredentialChangeRequired"]
        .into_iter()
        .map(Event::get)
        .collect()
}

/// The events that remove the affected sessions from the relying party's
/// session cache (`ReceiverOptions::revoke_on`): the sessions this receiver
/// tracked, and through the store's indexes every session of the person (or,
/// for `session-revoked` naming a provider session, that session) in every
/// process that shares the store. `token-claims-change` and
/// `credential-change` are here because the cached tokens carry what changed:
/// the next request refreshes or signs in again.
pub fn default_revoking_events() -> Vec<String> {
    ["sessionRevoked", "credentialChange", "tokenClaimsChange", "sessionsRevoked", "accountDisabled", "accountPurged", "credentialCompromise", "identifierChanged"].into_iter().map(Event::get).collect()
}

pub fn default_ending_events() -> Vec<String> {
    ["sessionRevoked", "accountDisabled", "accountPurged", "credentialCompromise", "sessionsRevoked"].into_iter().map(Event::get).collect()
}

/// Removes an event's sessions through the relying party's store (every
/// process sharing it): for `session-revoked` naming a provider session, that
/// session (of that person, when the event names one too); otherwise every
/// session of the person.
/// An error (a store or key error) means some may remain, and the SET is
/// then not acknowledged, so the transmitter delivers it again.
///
/// `cutoff_ms` (a retried removal): only sessions signed in at or before it.
///
/// `owners`: for an account-wide event that names only a provider session,
/// the people whose sessions carry it (tracked here or listed in the store);
/// every session of theirs ends, and every session at that provider session.
pub(crate) fn revoke_in_store(rp: &RelyingParty, event_type: &str, subject: &HashMap<String, String>, owners: &[String], cutoff_ms: Option<u64>) -> Result<usize, String> {
    each_target(&index_targets(event_type, subject, owners), |kind, value| rp.remove_indexed_created_by(kind, value, cutoff_ms))
}

/// The session store's indexes an event's removal goes through.
fn index_targets(event_type: &str, subject: &HashMap<String, String>, owners: &[String]) -> Vec<(String, String)> {
    let person = subject.get("person").filter(|v| !v.is_empty());
    let idp = subject.get("idpSession").filter(|v| !v.is_empty());
    let one = |kind: &str, value: String| vec![(kind.to_string(), value)];
    if event_type == Event::get("sessionRevoked") {
        if let Some(idp) = idp {
            return match person {
                Some(person) => one("sub-sid", format!("{person}\n{idp}")),
                None => one("sid", idp.clone()),
            };
        }
    }
    if let Some(person) = person {
        return one("sub", person.clone());
    }
    if subject.get("email").is_some_and(|v| !v.is_empty()) {
        return Vec::new();
    }
    let Some(idp) = idp else { return Vec::new() };
    // The provider session's own sessions always, and every session of the
    // people who own one there.
    let mut targets = one("sid", idp.clone());
    targets.extend(owners.iter().map(|owner| ("sub".to_string(), owner.clone())));
    targets
}

// Every target is tried; the first error is reported at the end.
fn each_target(targets: &[(String, String)], mut remove: impl FnMut(&str, &str) -> Result<usize, String>) -> Result<usize, String> {
    let mut removed = 0;
    let mut failed = None;
    for (kind, value) in targets {
        match remove(kind, value) {
            Ok(n) => removed += n,
            Err(e) => {
                failed.get_or_insert(e);
            }
        }
    }
    match failed {
        Some(e) => Err(e),
        None => Ok(removed),
    }
}

/// How long a SET whose removal fails stays unacknowledged (redelivered),
/// from its first failure; after that it is refused and its removal goes on
/// the local retry list.
const REDELIVERY_BOUND_MS: u64 = 15 * 60_000;
/// The most SETs whose first failure is remembered, and the most entries on
/// the retry list (the oldest dropped, with a log line).
const RETRY_MAX: usize = 10_000;
/// Each poll retries at most this many entries, for at most this long.
const RETRY_BUDGET_ENTRIES: usize = 100;
const RETRY_BUDGET: Duration = Duration::from_secs(2);
/// A retried removal ends only sessions signed in at or before the SET's
/// `iat` (or its arrival) plus this.
const RETRY_IAT_GRACE_MS: u64 = 60_000;

/// A removal still owed: the event, its subject and the sign-in cutoff.
#[derive(Clone)]
struct RetryItem {
    targets: Vec<(String, String)>,
    /// The entries this process could not open at the first failure, with
    /// their sign-in markers: past the bound, only these may still go, and
    /// an unreadable entry not among them is a newer sign-in, kept. `None`
    /// when the list could not be read then: the retry waits until a
    /// listing can be read, and that listing becomes the capture.
    marked: Option<Vec<(String, String)>>,
    cutoff_ms: u64,
    /// When the retry gives up (the entry is dropped, logged once).
    deadline_ms: u64,
}


/// The unreadable entries under every target, or `None` if any target's
/// list cannot be read.
fn capture(rp: &RelyingParty, targets: &[(String, String)]) -> Option<Vec<(String, String)>> {
    let mut out = Vec::new();
    for (kind, value) in targets {
        out.extend(rp.unreadable_markers(kind, value)?);
    }
    Some(out)
}

/// SETs whose removal failed, and the removals on the local retry list.
#[derive(Default)]
struct Removals {
    first_failure: HashMap<String, u64>,
    /// What each SET in `first_failure` could not open then (slot, marker).
    captured: HashMap<String, Option<Vec<(String, String)>>>,
    deadline_logged: bool,
    /// For a test: how long a removal stays on the retry list.
    deadline_ms: Option<u64>,
    order: VecDeque<String>,
    /// Jtis evicted from `first_failure`: one that fails again is past the bound.
    evicted: HashSet<String>,
    evicted_order: VecDeque<String>,
    list: VecDeque<RetryItem>,
    logged: bool,
    budget_logged: bool,
    bound_ms: Option<u64>,
    /// For a test: the bound of the first-failure map and the retry list.
    cap: Option<usize>,
    /// For a test: the entries a poll retries.
    budget: Option<usize>,
}

/// A SET's `iat` in ms, when it is a finite, positive number of seconds
/// a u64 of ms can hold; anything else is as if it were absent.
pub(crate) fn valid_iat_ms(iat: Option<&Value>) -> Option<u64> {
    let at = iat.and_then(as_f64)?;
    (at.is_finite() && at > 0.0 && at < (u64::MAX / 1000) as f64).then(|| (at * 1000.0) as u64)
}

fn wall_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// The code of a SET that was neither acknowledged nor refused: a removal
/// from the session store failed, and the transmitter delivers it again.
const RETRY_LATER: &str = "ssf-retry";

fn present<'a>(document: &'a JsonMap, names: &[&str]) -> Option<&'a Value> {
    names.iter().find_map(|name| document.get(*name).filter(|v| !v.is_null()))
}

fn simple_subject(identifier: &JsonMap, issuer: &str) -> HashMap<String, String> {
    let fmt = present(identifier, &["format", "subject_type"]).map(sprint).unwrap_or_default();
    let mut out = HashMap::new();
    match fmt.as_str() {
        "iss_sub" => {
            if let Some(sub) = identifier.get("sub").and_then(|v| v.as_str()) {
                let iss = identifier.get("iss");
                if iss.is_none() || iss.is_some_and(|v| v.is_null()) || sprint(iss.unwrap()) == issuer {
                    out.insert("sub".into(), sub.to_string());
                }
            }
        }
        "email" => {
            if let Some(email) = identifier.get("email").and_then(|v| v.as_str()) {
                out.insert("email".into(), email.to_string());
            }
        }
        "opaque" => {
            if let Some(id) = identifier.get("id").and_then(|v| v.as_str()) {
                out.insert("opaque".into(), id.to_string());
            }
        }
        "aliases" => {
            if let Some(list) = identifier.get("identifiers").and_then(|v| v.as_array()) {
                for one in list {
                    if let Some(doc) = one.as_object() {
                        for (k, v) in simple_subject(doc, issuer) {
                            out.insert(k, v);
                        }
                    }
                }
            }
        }
        _ => {}
    }
    out
}

/// Reads an event's subject. A complex subject's user is the person and its session the provider session.
pub fn subject_of(sub_id: Option<&JsonMap>, issuer: &str) -> HashMap<String, String> {
    let Some(sub_id) = sub_id else {
        return HashMap::new();
    };
    let fmt = present(sub_id, &["format", "subject_type"]).map(sprint).unwrap_or_default();
    let has_user = sub_id.get("user").is_some_and(|v| !v.is_null());
    let has_session = sub_id.get("session").is_some_and(|v| !v.is_null());
    if fmt == "complex" || (fmt.is_empty() && (has_user || has_session)) {
        let user = sub_id.get("user").and_then(as_map).map(|doc| simple_subject(doc, issuer)).unwrap_or_default();
        let session = sub_id.get("session").and_then(as_map).map(|doc| simple_subject(doc, issuer)).unwrap_or_default();
        let mut out = HashMap::new();
        if let Some(person) = user.get("sub").filter(|v| !v.is_empty()) {
            out.insert("person".into(), person.clone());
        }
        if let Some(email) = user.get("email").filter(|v| !v.is_empty()) {
            out.insert("email".into(), email.clone());
        }
        let session_id = session.get("opaque").filter(|v| !v.is_empty()).or_else(|| session.get("sub").filter(|v| !v.is_empty()));
        if let Some(id) = session_id {
            out.insert("idpSession".into(), id.clone());
        }
        return out;
    }
    let one = simple_subject(sub_id, issuer);
    let mut out = HashMap::new();
    // A bare opaque subject is the person's sub.
    if let Some(person) = one.get("sub").filter(|v| !v.is_empty()).or_else(|| one.get("opaque").filter(|v| !v.is_empty())) {
        out.insert("person".into(), person.clone());
    }
    if let Some(email) = one.get("email").filter(|v| !v.is_empty()) {
        out.insert("email".into(), email.clone());
    }
    out
}

/// Verifies a compact JWS against the keys of a JWKS. The key comes from the JWKS, never from the token.
pub fn verify_compact_jws(token: &str, keys: &[JsonMap]) -> Result<(JsonMap, JsonMap), OidcError> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 || parts.iter().any(|part| part.is_empty()) {
        return Err(OidcError::new("signature", "the SET is not a compact JWS"));
    }
    let header_raw = b64url_decode(parts[0], "header").map_err(|err| OidcError::new("signature", format!("the SET's header is not base64url: {err}")))?;
    let payload_raw = b64url_decode(parts[1], "payload").map_err(|err| OidcError::new("signature", format!("the SET's payload is not base64url: {err}")))?;
    let header_val: Value = serde_json::from_slice(&header_raw).map_err(|err| OidcError::new("signature", format!("the SET's header or payload is not JSON: {err}")))?;
    let payload_val: Value = serde_json::from_slice(&payload_raw).map_err(|err| OidcError::new("signature", format!("the SET's header or payload is not JSON: {err}")))?;
    let header = as_map_owned(header_val).ok_or_else(|| OidcError::new("signature", "the SET's header or payload is not a JSON object"))?;
    let payload = as_map_owned(payload_val).ok_or_else(|| OidcError::new("signature", "the SET's header or payload is not a JSON object"))?;
    let alg = map_str(&header, "alg");
    if !SUPPORTED_JWS.contains(&alg.as_str()) {
        let shown = if alg.is_empty() { "(no alg)" } else { alg.as_str() };
        return Err(OidcError::new("signature", format!("the SET is signed with {shown}, which this receiver does not verify ({})", SUPPORTED_JWS.join(", "))));
    }
    if header.get("crit").is_some_and(|v| !v.is_null()) {
        return Err(OidcError::new("signature", "the SET's header has a crit member this receiver does not understand"));
    }
    let kid = header.get("kid").and_then(|v| v.as_str()).unwrap_or("");
    let kty = kty_for(&alg).unwrap_or("RSA");
    let matched: Vec<&JsonMap> = keys
        .iter()
        .filter(|jwk| kid.is_empty() || map_str(jwk, "kid") == kid)
        .filter(|jwk| map_str(jwk, "kty") == kty)
        .filter(|jwk| {
            let use_ = jwk.get("use").map(sprint).unwrap_or_default();
            use_.is_empty() || use_ == "sig"
        })
        .filter(|jwk| {
            let named = jwk.get("alg").map(sprint).unwrap_or_default();
            named.is_empty() || named == alg
        })
        .collect();
    if matched.is_empty() {
        let suffix = if kid.is_empty() { String::new() } else { format!(" with kid {kid}") };
        return Err(OidcError::new("signature", format!("the transmitter publishes no {kty} signing key{suffix}")));
    }
    b64url_decode(parts[2], "signature").map_err(|err| OidcError::new("signature", format!("the SET's signature is not base64url: {err}")))?;
    for jwk in matched {
        if verify_signature(jwk, &alg, token) {
            return Ok((header, payload));
        }
    }
    Err(OidcError::new("signature", "the SET's signature does not verify against the transmitter's keys"))
}

struct SessionIndex {
    max: usize,
    order: Vec<String>,
    sessions: HashMap<String, JsonMap>,
    /// When each session was first tracked (its sign-in), kept when it is
    /// tracked again (a refresh).
    created: HashMap<String, u64>,
    /// The write each session was last tracked by (every `add` is a new
    /// one): what an end-sessions callback's forget compares against.
    writes: HashMap<String, u64>,
    next_write: u64,
}

impl SessionIndex {
    fn new(max: usize) -> Self {
        Self { max: if max == 0 { 100_000 } else { max }, order: Vec::new(), sessions: HashMap::new(), created: HashMap::new(), writes: HashMap::new(), next_write: 0 }
    }

    fn add(&mut self, session: JsonMap) {
        let local_id = map_str(&session, "local_id");
        if self.sessions.len() >= self.max && !self.sessions.contains_key(&local_id) {
            let now = now_sec();
            self.order.retain(|key| {
                let Some(value) = self.sessions.get(key) else {
                    return false;
                };
                if let Some(exp) = value.get("expires_at").and_then(as_f64) {
                    if exp <= now {
                        return false;
                    }
                }
                true
            });
            self.sessions.retain(|key, value| {
                if let Some(exp) = value.get("expires_at").and_then(as_f64) {
                    if exp <= now {
                        return false;
                    }
                }
                self.order.iter().any(|item| item == key)
            });
            while self.sessions.len() >= self.max && !self.order.is_empty() {
                let oldest = self.order.remove(0);
                self.sessions.remove(&oldest);
            }
            let sessions = &self.sessions;
            self.created.retain(|key, _| sessions.contains_key(key));
            self.writes.retain(|key, _| sessions.contains_key(key));
        }
        let mut stored = session;
        if let Some(email) = stored.get("email").and_then(|v| v.as_str()) {
            if !email.is_empty() {
                stored.insert("email".into(), Value::String(email.to_ascii_lowercase()));
            }
        }
        if !self.sessions.contains_key(&local_id) {
            self.order.push(local_id.clone());
            self.created.insert(local_id.clone(), wall_ms());
        }
        self.next_write += 1;
        self.writes.insert(local_id.clone(), self.next_write);
        self.sessions.insert(local_id, stored);
    }

    /// The write `local_id` was last tracked by, if it is tracked.
    fn written(&self, local_id: &str) -> Option<u64> {
        self.writes.get(local_id).copied()
    }

    /// `take`, only while `local_id` is still the write `written` named:
    /// a sign-in tracked again since is kept.
    fn take_if_written(&mut self, local_id: &str, written: u64) -> Option<JsonMap> {
        if self.written(local_id) != Some(written) {
            return None;
        }
        self.take(local_id)
    }

    /// Removes `local_id` and answers what was tracked under it.
    fn take(&mut self, local_id: &str) -> Option<JsonMap> {
        let taken = self.sessions.remove(local_id);
        self.created.remove(local_id);
        self.writes.remove(local_id);
        if taken.is_some() {
            self.order.retain(|key| key != local_id);
        }
        taken
    }

    /// Every tracked session that has not expired.
    fn live(&self) -> Vec<JsonMap> {
        let now = now_sec();
        self.order.iter().filter_map(|key| self.sessions.get(key)).filter(|s| s.get("expires_at").and_then(as_f64).map_or(true, |exp| exp > now)).cloned().collect()
    }

    fn find<F: Fn(&JsonMap) -> bool>(&mut self, match_fn: F) -> Vec<String> {
        let now = now_sec();
        let mut out = Vec::new();
        let mut kept = Vec::new();
        for key in self.order.drain(..) {
            let Some(value) = self.sessions.get(&key) else {
                continue;
            };
            if let Some(exp) = value.get("expires_at").and_then(as_f64) {
                if exp <= now {
                    self.sessions.remove(&key);
                    self.created.remove(&key);
                    self.writes.remove(&key);
                    continue;
                }
            }
            if match_fn(value) {
                out.push(key.clone());
            }
            kept.push(key);
        }
        self.order = kept;
        out
    }
}

#[derive(Clone)]
pub struct SignalEvent {
    pub event_type: String,
    pub payload: JsonMap,
    pub subject: HashMap<String, String>,
    pub jti: String,
    pub sessions: Vec<String>,
    pub ended: bool,
    pub iat: Option<f64>,
    pub txn: String,
}

/// Prints the event without the local session ids it ended, or the
/// subject's values: only their count and kinds.
impl std::fmt::Debug for SignalEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut kinds: Vec<&str> = self.subject.keys().map(String::as_str).collect();
        kinds.sort_unstable();
        f.debug_struct("SignalEvent")
            .field("event_type", &self.event_type)
            .field("jti", &self.jti)
            .field("subject", &format_args!("[redacted: {}]", kinds.join(", ")))
            .field("sessions", &format_args!("[{} redacted]", self.sessions.len()))
            .field("ended", &self.ended)
            .field("iat", &self.iat)
            .field("txn", &self.txn)
            .finish_non_exhaustive()
    }
}

pub struct ReceiverOptions {
    pub tls_ca: Option<String>,
    /// Extra headers for every transmitter call. Not needed with `relying_party`.
    pub headers: Option<Arc<dyn Fn() -> Vec<(String, String)> + Send + Sync>>,
    /// Authorizes every transmitter call with this relying party's client-credentials
    /// token for `scope` (`ssf.manage` by default), with a DPoP proof (and `ath`) when the
    /// token is DPoP-bound, retrying once on `use_dpop_nonce`. A session the receiver ends
    /// is also removed from its session cache.
    pub relying_party: Option<Arc<RelyingParty>>,
    pub scope: String,
    pub events_requested: Vec<String>,
    pub end_on: Vec<String>,
    /// The events that remove the affected sessions from the relying party's
    /// session cache (needs `relying_party`). Empty: `default_revoking_events()`.
    pub revoke_on: Vec<String>,
    pub description: String,
    pub poll_interval_ms: i64,
    pub max_events: i64,
    /// Where the receiver reports a failed poll, a refused SET, or a handler that
    /// panicked: one line, no token. Unset, it is written to stderr.
    pub on_error: Option<Arc<dyn Fn(&str) + Send + Sync>>,
    /// Tell the transmitter which people this application follows (SSF 1.0
    /// sections 8.1.3.2 and 8.1.3.3): Add Subject when `track` follows a
    /// person's sign-in, Remove Subject when the last one `track`ed for that
    /// person ends (`untrack`, or an event that ends it); and, when the
    /// relying party's PEP wants events, the application
    /// (`{format: opaque, id}`) at `start`, never removed, so
    /// `pep-policies-changed` still reaches a stream that names people.
    /// Default `true`.
    /// A relying party whose configuration says `ssf.addSubjects: false`
    /// turns it off too. Skipped when the transmitter publishes no
    /// `add_subject_endpoint` (or `remove_subject_endpoint`) and while the
    /// receiver is not running.
    pub add_subjects: bool,
}

impl Default for ReceiverOptions {
    fn default() -> Self {
        Self { tls_ca: None, headers: None, relying_party: None, scope: String::new(), events_requested: Vec::new(), end_on: Vec::new(), revoke_on: Vec::new(), description: String::new(), poll_interval_ms: 0, max_events: 0, on_error: None, add_subjects: true }
    }
}

/// What a receiver can say about its poll stream, for a health endpoint
/// (`SignalsReceiver::health`). Times are seconds since the Unix epoch. No
/// token, no event and no subject is ever kept here.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ReceiverHealth {
    /// `start` succeeded and `stop` has not been called.
    pub running: bool,
    /// The transmitter's stream id, once the stream was found or created.
    pub stream_id: String,
    pub started_at: Option<f64>,
    /// The last poll that was attempted, whatever its outcome.
    pub last_poll_at: Option<f64>,
    /// The last poll the transmitter answered with 200.
    pub last_success_at: Option<f64>,
    /// The last failure (of `start` or of a poll), and when.
    pub last_error: String,
    pub last_error_at: Option<f64>,
    /// Polls that failed since the last one that succeeded.
    pub consecutive_failures: u64,
    pub polls: u64,
    pub failed_polls: u64,
    pub sets_accepted: u64,
    pub sets_refused: u64,
    /// Local sessions the receiver ended (each session once per event).
    pub sessions_ended: u64,
    /// The configured poll interval, so a reader can judge `last_success_at`.
    pub poll_interval_ms: i64,
    /// Add Subject calls the transmitter accepted (200, 201 or 204).
    pub subjects_added: u64,
    /// Remove Subject calls the transmitter accepted.
    pub subjects_removed: u64,
    /// Add or Remove Subject calls answered 4xx. A 403 is expected in a race:
    /// the person's session at the transmitter ended first (iya-sts#2234).
    pub subject_refusals: u64,
    /// Add or Remove Subject calls that failed (no answer, or 5xx).
    pub subject_failures: u64,
    /// The last refused or failed subject call, as `on_error` got it (no
    /// subject identifier in it).
    pub last_subject_error: String,
}

impl ReceiverHealth {
    /// Running, and a poll succeeded within `max_age_sec` of `now` (seconds since
    /// the epoch). A receiver that has not completed its first poll yet counts from
    /// `started_at`, since `start` itself reached the transmitter.
    pub fn is_healthy_at(&self, now: f64, max_age_sec: f64) -> bool {
        if !self.running {
            return false;
        }
        match self.last_success_at.or(self.started_at) {
            Some(at) => now - at <= max_age_sec,
            None => false,
        }
    }

    /// `is_healthy_at` now.
    pub fn is_healthy(&self, max_age_sec: f64) -> bool {
        self.is_healthy_at(now_sec(), max_age_sec)
    }
}

struct Shared {
    health: ReceiverHealth,
    config: Option<JsonMap>,
    stream: Option<JsonMap>,
    keys: Vec<JsonMap>,
    keys_at: f64,
    running: bool,
    /// Counts the starts and stops. A poll remembers the one it began in and
    /// reports a stream state only if it is still the current one and the
    /// receiver is running, so a poll that finishes after `stop` (or after a
    /// stop and a new start) never overwrites the `down` that `stop` reported.
    generation: u64,
    ack: Vec<String>,
    errs: Map<String, Value>,
    handlers: HashMap<String, Vec<Arc<dyn Fn(SignalEvent) + Send + Sync>>>,
    inflight_done: bool,
    inflight: Option<Arc<(Mutex<Option<Result<bool, String>>>, std::sync::Condvar)>>,
    removals: Removals,
    /// What the stream carries for the PEP (`requested` or `excluded`), once
    /// known: a failed poll reports `down`, and the next good one this.
    #[cfg(feature = "pep")]
    pep_stream: Option<crate::pep::EventStream>,
    /// For a test: holds the next poll, after the transmitter answered and
    /// before it is recorded, until `stop` has been called.
    #[cfg(test)]
    poll_hold: Option<Arc<PollHold>>,
}

/// For a test: a poll held until `stop` (see `SignalsReceiver::hold_next_poll`).
#[cfg(test)]
pub(crate) struct PollHold {
    held: Mutex<bool>,
    wake: Condvar,
}

#[cfg(test)]
impl PollHold {
    /// Waits until the held poll has reached the hold.
    pub(crate) fn wait_until_held(&self) {
        let mut held = self.held.lock().unwrap_or_else(|e| e.into_inner());
        while !*held {
            held = self.wake.wait(held).unwrap_or_else(|e| e.into_inner());
        }
    }
}

/// Tells the relying party's PEP what its event stream is doing, so its
/// heartbeat's `policyEvents` is true and it polls when it cannot hear.
#[cfg(feature = "pep")]
fn report_pep_stream(rp: Option<&Arc<RelyingParty>>, state: crate::pep::EventStream) {
    if let Some(pep) = rp.and_then(|rp| rp.pep().cloned()).filter(|pep| crate::pep::wants_events(pep)) {
        pep.set_event_stream(state);
    }
}

/// Finds or creates this application's poll stream and turns events into local sessions.
pub struct SignalsReceiver {
    transmitter: String,
    on_end: Arc<dyn Fn(Vec<String>, SignalEvent) + Send + Sync>,
    tls_ca: Option<String>,
    headers: Option<Arc<dyn Fn() -> Vec<(String, String)> + Send + Sync>>,
    relying_party: Option<Arc<RelyingParty>>,
    scope: String,
    events_requested: Vec<String>,
    end_on: Vec<String>,
    revoke_on: Vec<String>,
    description: String,
    poll_ms: i64,
    max_events: i64,
    on_error: Option<Arc<dyn Fn(&str) + Send + Sync>>,
    add_subjects: bool,
    /// The subjects the transmitter accepted from Add Subject (by key), so
    /// Remove Subject goes only for those.
    added: Arc<Mutex<HashSet<String>>>,
    /// One lock per subject being added or removed, so the decision (is a
    /// sign-in of theirs still tracked, and is the subject added?) and the
    /// call that follows it are one step per person, in order.
    subject_locks: SubjectLocks,
    index: Arc<Mutex<SessionIndex>>,
    shared: Arc<Mutex<Shared>>,
    stop: Arc<(Mutex<bool>, Condvar)>,
    thread: Mutex<Option<JoinHandle<()>>>,
    /// Held for the whole of `start` and `stop`: concurrent starts make one
    /// stream and one poll thread, and a stop never races a start half done.
    lifecycle: Mutex<()>,
}

type SubjectLocks = Arc<Mutex<HashMap<String, Arc<Mutex<()>>>>>;

impl SignalsReceiver {
    pub fn new(transmitter: &str, on_end: Arc<dyn Fn(Vec<String>, SignalEvent) + Send + Sync>, opts: ReceiverOptions) -> Result<Self, OidcError> {
        if transmitter.is_empty() || !(transmitter.starts_with("http://") || transmitter.starts_with("https://")) {
            return Err(OidcError::new("config", "transmitter must be an http(s) URL"));
        }
        #[allow(unused_mut)]
        let mut events = if opts.events_requested.is_empty() { default_events_requested() } else { opts.events_requested };
        // The embedded PEP's policy events ride this stream (iya-sts#1206 D4).
        #[cfg(feature = "pep")]
        let pep = opts.relying_party.as_ref().and_then(|rp| rp.pep().cloned()).filter(|pep| crate::pep::wants_events(pep));
        #[cfg(feature = "pep")]
        if pep.is_some() && !events.iter().any(|e| e == crate::pep::POLICIES_CHANGED_EVENT) {
            events.push(crate::pep::POLICIES_CHANGED_EVENT.to_string());
        }
        #[cfg(feature = "pep")]
        let mut handlers: HashMap<String, Vec<Arc<dyn Fn(SignalEvent) + Send + Sync>>> = HashMap::new();
        #[cfg(not(feature = "pep"))]
        let handlers: HashMap<String, Vec<Arc<dyn Fn(SignalEvent) + Send + Sync>>> = HashMap::new();
        #[cfg(feature = "pep")]
        if let Some(pep) = pep {
            // The SET was verified like every other before a handler sees it;
            // the PEP treats the event as a hint and pulls with its own token.
            let handler: Arc<dyn Fn(SignalEvent) + Send + Sync> = Arc::new(move |event: SignalEvent| {
                pep.on_policy_event(&Value::Object(event.payload));
            });
            handlers.insert(crate::pep::POLICIES_CHANGED_EVENT.to_string(), vec![handler]);
        }
        let end_on = if opts.end_on.is_empty() { default_ending_events() } else { opts.end_on };
        let revoke_on = if opts.revoke_on.is_empty() { default_revoking_events() } else { opts.revoke_on };
        let poll = if opts.poll_interval_ms <= 0 { 5000 } else { opts.poll_interval_ms };
        let max_events = if opts.max_events <= 0 { 50 } else { opts.max_events };
        // The configuration's switch (resolve_config checked it is a boolean).
        let configured_off = opts.relying_party.as_ref().and_then(|rp| rp.config().get("ssf").and_then(|ssf| ssf.get("addSubjects")).cloned()) == Some(Value::Bool(false));
        let add_subjects = opts.add_subjects && !configured_off;
        Ok(Self {
            transmitter: transmitter.trim_end_matches('/').to_string(),
            on_end,
            tls_ca: opts.tls_ca,
            headers: opts.headers,
            relying_party: opts.relying_party,
            scope: if opts.scope.is_empty() { "ssf.manage".to_string() } else { opts.scope },
            events_requested: events,
            end_on,
            revoke_on,
            description: opts.description,
            poll_ms: poll,
            max_events,
            on_error: opts.on_error,
            add_subjects,
            added: Arc::new(Mutex::new(HashSet::new())),
            subject_locks: Arc::new(Mutex::new(HashMap::new())),
            index: Arc::new(Mutex::new(SessionIndex::new(0))),
            shared: Arc::new(Mutex::new(Shared {
                config: None,
                stream: None,
                keys: Vec::new(),
                keys_at: 0.0,
                running: false,
                generation: 0,
                ack: Vec::new(),
                errs: Map::new(),
                handlers,
                inflight_done: true,
                inflight: None,
                removals: Removals::default(),
                #[cfg(feature = "pep")]
                pep_stream: None,
                #[cfg(test)]
                poll_hold: None,
                health: ReceiverHealth { poll_interval_ms: poll, ..ReceiverHealth::default() },
            })),
            stop: Arc::new((Mutex::new(false), Condvar::new())),
            thread: Mutex::new(None),
            lifecycle: Mutex::new(()),
        })
    }

    /// The event types this receiver asks its stream for.
    pub fn events_requested(&self) -> &[String] {
        &self.events_requested
    }

    pub fn stream(&self) -> Option<JsonMap> {
        self.shared.lock().unwrap_or_else(|e| e.into_inner()).stream.clone()
    }

    /// Follows a local sign-in (`local_id`, `person`, `email`, `idp_session`,
    /// `expires_at`). An `email` is matched against events, so it must be a
    /// verified one (`Login::email` is set only when `email_verified`). With `add_subjects`, a running receiver and a
    /// transmitter that publishes `add_subject_endpoint`, it also calls Add
    /// Subject for the person, once per person: inline, on the caller's
    /// thread, bounded by the HTTP timeout, never retried. A refusal or a
    /// failure goes to `on_error` and the subject counters of `health()`;
    /// a sign-in never fails because of it. Sessions tracked before `start`
    /// are added when `start` has the stream.
    pub fn track(&self, session: JsonMap) {
        let local_id = map_str(&session, "local_id");
        let replaced = {
            let mut index = self.index.lock().unwrap_or_else(|e| e.into_inner());
            let replaced = index.sessions.get(&local_id).cloned();
            index.add(session.clone());
            replaced
        };
        let worker = self.worker();
        if let Some(old) = replaced {
            worker.reconcile_subject(&old);
        }
        worker.reconcile_subject(&session);
    }

    /// Stops following a local sign-in. When it was the person's last one
    /// and the transmitter had accepted the subject, it also calls Remove
    /// Subject, inline, as `track` calls Add Subject.
    pub fn untrack(&self, local_id: &str) {
        let gone = self.index.lock().unwrap_or_else(|e| e.into_inner()).take(local_id);
        if let Some(gone) = gone {
            self.worker().reconcile_subject(&gone);
        }
    }

    pub fn on<F>(&self, event_type: &str, handler: F)
    where
        F: Fn(SignalEvent) + Send + Sync + 'static,
    {
        self.shared.lock().unwrap_or_else(|e| e.into_inner()).handlers.entry(event_type.to_string()).or_default().push(Arc::new(handler));
    }

    /// The poll stream's state: running, the last successful poll, the last error.
    pub fn health(&self) -> ReceiverHealth {
        self.shared.lock().unwrap_or_else(|e| e.into_inner()).health.clone()
    }

    /// Finds or creates the stream and starts polling it on a thread of its own.
    /// A failure is also recorded in `health()`.
    pub fn start(&self) -> Result<(), OidcError> {
        let _one = self.lifecycle.lock().unwrap_or_else(|e| e.into_inner());
        let result = self.start_inner();
        if let Err(err) = &result {
            let mut shared = self.shared.lock().unwrap_or_else(|e| e.into_inner());
            shared.health.last_error = format!("start: {err}");
            shared.health.last_error_at = Some(now_sec());
        }
        result
    }

    fn start_inner(&self) -> Result<(), OidcError> {
        if self.shared.lock().unwrap_or_else(|e| e.into_inner()).running {
            return Ok(());
        }
        let cfg = self.discover()?;
        {
            self.shared.lock().unwrap_or_else(|e| e.into_inner()).config = Some(cfg);
        }
        self.jwks(true)?;
        let stream = self.ensure_stream()?;
        // The PEP's heartbeat says whether this stream carries its event.
        #[cfg(feature = "pep")]
        if let Some(pep) = self.relying_party.as_ref().and_then(|rp| rp.pep().cloned()).filter(|pep| crate::pep::wants_events(pep)) {
            let delivered = stream.get("events_delivered").and_then(Value::as_array).map(|list| list.iter().any(|v| v.as_str() == Some(crate::pep::POLICIES_CHANGED_EVENT)));
            let requested = stream.get("events_requested").and_then(Value::as_array).map(|list| list.iter().any(|v| v.as_str() == Some(crate::pep::POLICIES_CHANGED_EVENT)));
            let carried = delivered.or(requested).unwrap_or(true);
            let state = if carried { crate::pep::EventStream::Requested } else { crate::pep::EventStream::Excluded };
            pep.set_event_stream(state);
            self.shared.lock().unwrap_or_else(|e| e.into_inner()).pep_stream = Some(state);
        }
        let endpoint = stream.get("delivery").and_then(as_map).map(|d| map_str(d, "endpoint_url")).unwrap_or_default();
        if endpoint.is_empty() {
            return Err(OidcError::new("ssf", "the stream has no poll endpoint_url"));
        }
        {
            let mut shared = self.shared.lock().unwrap_or_else(|e| e.into_inner());
            if shared.running {
                shared.stream = Some(stream);
                return Ok(());
            }
            shared.health.stream_id = map_str(&stream, "stream_id");
            shared.stream = Some(stream);
            shared.running = true;
            shared.generation += 1;
            shared.health.running = true;
            shared.health.started_at = Some(now_sec());
        }
        *self.stop.0.lock().unwrap_or_else(|e| e.into_inner()) = false;
        let worker = self.worker();
        let generation = self.shared.lock().unwrap_or_else(|e| e.into_inner()).generation;
        // A transmitter narrows a stream that names subjects to those
        // subjects (iya-sts under default_subjects ALL; SSF 1.0 8.1.3), and
        // pep-policies-changed is about the application the PEP is embedded
        // in (a complex subject whose `application` member is
        // {format: opaque, id: <application>}). Once people are added the
        // stream would stop carrying it, so the application is named too,
        // here, and never removed.
        #[cfg(feature = "pep")]
        if let Some(pep) = self.relying_party.as_ref().and_then(|rp| rp.pep().cloned()).filter(|pep| crate::pep::wants_events(pep)) {
            worker.application_added(&pep.config().application);
        }
        // The people tracked before the stream was known: Add Subject now.
        let tracked: Vec<JsonMap> = self.index.lock().unwrap_or_else(|e| e.into_inner()).live();
        for session in &tracked {
            worker.reconcile_subject(session);
        }
        let handle = thread::spawn(move || worker.loop_poll(generation));
        *self.thread.lock().unwrap_or_else(|e| e.into_inner()) = Some(handle);
        Ok(())
    }

    /// Stops polling and waits until the background poll has finished. The poll
    /// thread is woken at once; only a transmitter call already in flight is waited
    /// for (at most the HTTP timeout, 15 s).
    ///
    /// The PEP is told `down` here, and nothing after this reports anything
    /// else: a poll still in flight (on the poll thread, or one an application
    /// started with `poll_once`) reports a stream state only under the same
    /// lock, only while running and only in the generation it began in.
    pub fn stop(&self) {
        let _one = self.lifecycle.lock().unwrap_or_else(|e| e.into_inner());
        {
            let mut shared = self.shared.lock().unwrap_or_else(|e| e.into_inner());
            if shared.running {
                shared.generation += 1;
            }
            shared.running = false;
            shared.health.running = false;
            // A stopped receiver hears nothing: the PEP polls from now on.
            // Reported under the lock record_poll reports under, so no poll
            // can report between the two lines above and this one.
            #[cfg(feature = "pep")]
            report_pep_stream(self.relying_party.as_ref(), crate::pep::EventStream::Down);
        }
        {
            let (flag, wake) = &*self.stop;
            *flag.lock().unwrap_or_else(|e| e.into_inner()) = true;
            wake.notify_all();
        }
        let handle = self.thread.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(handle) = handle {
            let started = Instant::now();
            while !handle.is_finished() && started.elapsed() < Duration::from_secs(20) {
                thread::sleep(Duration::from_millis(20));
            }
            if handle.is_finished() {
                let _ = handle.join();
            }
        }
    }

    pub fn poll_once(&self) -> Result<bool, OidcError> {
        self.worker().poll_once()
    }

    /// For a test: the next poll is held, once the transmitter has answered
    /// and before it is recorded, until `stop` has been called.
    #[cfg(test)]
    pub(crate) fn hold_next_poll(&self) -> Arc<PollHold> {
        let hold = Arc::new(PollHold { held: Mutex::new(false), wake: Condvar::new() });
        self.shared.lock().unwrap_or_else(|e| e.into_inner()).poll_hold = Some(Arc::clone(&hold));
        hold
    }

    /// For a test: the redelivery bound, in ms.
    #[cfg(test)]
    pub(crate) fn set_redelivery_bound_ms(&self, ms: u64) {
        self.shared.lock().unwrap_or_else(|e| e.into_inner()).removals.bound_ms = Some(ms);
    }

    /// For a test: the bound of the first-failure map and the retry list.
    #[cfg(test)]
    pub(crate) fn set_retry_cap(&self, cap: usize) {
        self.shared.lock().unwrap_or_else(|e| e.into_inner()).removals.cap = Some(cap);
    }

    /// For a test: how long a removal stays on the retry list.
    #[cfg(test)]
    pub(crate) fn set_retry_deadline_ms(&self, ms: u64) {
        self.shared.lock().unwrap_or_else(|e| e.into_inner()).removals.deadline_ms = Some(ms);
    }

    /// For a test: the entries a poll retries.
    #[cfg(test)]
    pub(crate) fn set_retry_budget(&self, entries: usize) {
        self.shared.lock().unwrap_or_else(|e| e.into_inner()).removals.budget = Some(entries);
    }

    /// For a test: the deadline of each removal on the local retry list.
    #[cfg(test)]
    pub(crate) fn retry_deadlines_ms(&self) -> Vec<u64> {
        self.shared.lock().unwrap_or_else(|e| e.into_inner()).removals.list.iter().map(|item| item.deadline_ms).collect()
    }

    /// For a test: how many removals are on the local retry list.
    #[cfg(test)]
    pub(crate) fn retry_list_len(&self) -> usize {
        self.shared.lock().unwrap_or_else(|e| e.into_inner()).removals.list.len()
    }

    pub fn verify(&self, state: &str) -> Result<(), OidcError> {
        self.worker().verify(state)
    }

    fn worker(&self) -> Worker {
        Worker {
            on_end: Arc::clone(&self.on_end),
            tls_ca: self.tls_ca.clone(),
            headers: self.headers.clone(),
            relying_party: self.relying_party.clone(),
            scope: self.scope.clone(),
            end_on: self.end_on.clone(),
            revoke_on: self.revoke_on.clone(),
            poll_ms: self.poll_ms,
            max_events: self.max_events,
            on_error: self.on_error.clone(),
            add_subjects: self.add_subjects,
            added: Arc::clone(&self.added),
            subject_locks: Arc::clone(&self.subject_locks),
            index: Arc::clone(&self.index),
            shared: Arc::clone(&self.shared),
            stop: Arc::clone(&self.stop),
        }
    }
}

struct Worker {
    on_end: Arc<dyn Fn(Vec<String>, SignalEvent) + Send + Sync>,
    tls_ca: Option<String>,
    headers: Option<Arc<dyn Fn() -> Vec<(String, String)> + Send + Sync>>,
    relying_party: Option<Arc<RelyingParty>>,
    scope: String,
    end_on: Vec<String>,
    revoke_on: Vec<String>,
    poll_ms: i64,
    max_events: i64,
    on_error: Option<Arc<dyn Fn(&str) + Send + Sync>>,
    add_subjects: bool,
    added: Arc<Mutex<HashSet<String>>>,
    subject_locks: SubjectLocks,
    index: Arc<Mutex<SessionIndex>>,
    shared: Arc<Mutex<Shared>>,
    stop: Arc<(Mutex<bool>, Condvar)>,
}

impl Worker {
    fn report(&self, line: &str) {
        match &self.on_error {
            Some(report) => {
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| report(line)));
            }
            None => eprintln!("{line}"),
        }
    }
}

impl Worker {
    /// The subject a tracked sign-in is followed by, in the form `handle`
    /// matches events on: `iss_sub` with the transmitter's issuer when the
    /// person's subject identifier is known, else `email`. `None` without
    /// either, or before the transmitter's configuration is known.
    fn subject_of_session(&self, session: &JsonMap) -> Option<Value> {
        let issuer = self.shared.lock().unwrap_or_else(|e| e.into_inner()).config.as_ref().map(|c| map_str(c, "issuer")).unwrap_or_default();
        let person = map_str(session, "person");
        if !person.is_empty() {
            if issuer.is_empty() {
                return None;
            }
            return Some(serde_json::json!({"format": "iss_sub", "iss": issuer, "sub": person}));
        }
        let email = map_str(session, "email");
        (!email.is_empty()).then(|| serde_json::json!({"format": "email", "email": email.to_ascii_lowercase()}))
    }

    /// The endpoint (`add_subject_endpoint` or `remove_subject_endpoint`)
    /// and the stream id, while the receiver runs and both are known.
    fn subject_endpoint(&self, name: &str) -> Option<(String, String)> {
        let shared = self.shared.lock().unwrap_or_else(|e| e.into_inner());
        if !shared.running {
            return None;
        }
        let endpoint = shared.config.as_ref().map(|c| map_str(c, name)).unwrap_or_default();
        let stream_id = shared.stream.as_ref().map(|s| map_str(s, "stream_id")).unwrap_or_default();
        (!endpoint.is_empty() && !stream_id.is_empty()).then_some((endpoint, stream_id))
    }

    /// Brings the transmitter's view of `session`'s person in line with the
    /// index: Add Subject while a live sign-in of theirs is tracked and the
    /// subject is not yet added, Remove Subject once none is and it was.
    /// `track` and `untrack` change the index first and then call this, so
    /// whichever call runs last sees the final state. The decision and the
    /// call are made under the person's own lock, so concurrent sign-ins and
    /// sign-outs of one person are ordered, and other people never wait.
    fn reconcile_subject(&self, session: &JsonMap) {
        if !self.add_subjects {
            return;
        }
        let Some(subject) = self.subject_of_session(session) else { return };
        let key = subject.to_string();
        let lock = Arc::clone(self.subject_locks.lock().unwrap_or_else(|e| e.into_inner()).entry(key.clone()).or_default());
        {
            let _person = lock.lock().unwrap_or_else(|e| e.into_inner());
            let wanted = self.index.lock().unwrap_or_else(|e| e.into_inner()).live().iter().any(|other| self.subject_of_session(other).map(|s| s.to_string()).as_deref() == Some(key.as_str()));
            let added = self.added.lock().unwrap_or_else(|e| e.into_inner()).contains(&key);
            let format = subject["format"].as_str().unwrap_or("").to_string();
            if wanted && !added {
                if let Some((endpoint, stream_id)) = self.subject_endpoint("add_subject_endpoint") {
                    // The person comes from an ID token this library verified, issued by
                    // the provider that is this transmitter (section 8.1.3.2).
                    let body = serde_json::json!({"stream_id": stream_id, "subject": subject, "verified": true});
                    let what = format!("Add Subject ({format}) for a signed-in person on stream {stream_id}");
                    if self.subject_call(&endpoint, &body, &what, true) {
                        self.added.lock().unwrap_or_else(|e| e.into_inner()).insert(key.clone());
                    }
                }
            } else if !wanted && added {
                if let Some((endpoint, stream_id)) = self.subject_endpoint("remove_subject_endpoint") {
                    self.added.lock().unwrap_or_else(|e| e.into_inner()).remove(&key);
                    let body = serde_json::json!({"stream_id": stream_id, "subject": subject});
                    let what = format!("Remove Subject ({format}) for a signed-out person on stream {stream_id}");
                    self.subject_call(&endpoint, &body, &what, false);
                }
            }
        }
        let mut locks = self.subject_locks.lock().unwrap_or_else(|e| e.into_inner());
        // The map's reference and this one: nobody else is deciding for this person.
        if Arc::strong_count(&lock) == 2 {
            locks.remove(&key);
        }
    }

    /// Add Subject for the application this receiver's PEP hears about, so
    /// `pep-policies-changed` still reaches a stream that names people. The
    /// application is this receiver's own, hence `verified`.
    #[cfg(feature = "pep")]
    fn application_added(&self, application: &str) {
        if !self.add_subjects || application.is_empty() {
            return;
        }
        let Some((endpoint, stream_id)) = self.subject_endpoint("add_subject_endpoint") else { return };
        let body = serde_json::json!({"stream_id": stream_id, "subject": {"format": "opaque", "id": application}, "verified": true});
        let what = format!("Add Subject (opaque) for the application on stream {stream_id}");
        self.subject_call(&endpoint, &body, &what, true);
    }

    /// One subject call, counted in `health()`; a refusal or failure goes to
    /// `on_error` (the person's identifier stays out of the line). Answers
    /// whether the transmitter accepted it. Never retried.
    fn subject_call(&self, endpoint: &str, body: &Value, what: &str, add: bool) -> bool {
        let line = match self.call("POST", endpoint, Some(body)) {
            Ok((200 | 201 | 204, _, _)) => {
                let mut shared = self.shared.lock().unwrap_or_else(|e| e.into_inner());
                if add { shared.health.subjects_added += 1 } else { shared.health.subjects_removed += 1 }
                return true;
            }
            Ok((status, parsed, _)) => {
                let line = format!("ssf: {what} answered {status}: {}", clip(&json_compact(&parsed), 300));
                let mut shared = self.shared.lock().unwrap_or_else(|e| e.into_inner());
                if (400..500).contains(&status) { shared.health.subject_refusals += 1 } else { shared.health.subject_failures += 1 }
                shared.health.last_subject_error = line.clone();
                line
            }
            Err(err) => {
                let line = format!("ssf: {what} failed: {err}");
                let mut shared = self.shared.lock().unwrap_or_else(|e| e.into_inner());
                shared.health.subject_failures += 1;
                shared.health.last_subject_error = line.clone();
                line
            }
        };
        self.report(&line);
        false
    }

    /// Polls until `stop`. `generation` is the start this thread belongs to:
    /// a thread a stop gave up waiting for leaves when it sees a later one,
    /// rather than polling beside the thread of a new start.
    fn loop_poll(&self, generation: u64) {
        let current = |worker: &Worker| {
            let shared = worker.shared.lock().unwrap_or_else(|e| e.into_inner());
            shared.running && shared.generation == generation
        };
        loop {
            if !current(self) {
                return;
            }
            let polled = self.poll_once();
            let mut delay = self.poll_ms;
            match &polled {
                Ok(true) => delay = 0,
                Ok(false) => {}
                Err(err) => {
                    self.report(&format!("ssf: poll failed: {err}"));
                    delay = (self.poll_ms * 4).min(60_000);
                }
            }
            if !current(self) {
                return;
            }
            // Sleeps until the delay has passed or `stop` wakes it.
            let deadline = Instant::now() + Duration::from_millis(delay.max(0) as u64);
            let (flag, wake) = &*self.stop;
            let mut stopped = flag.lock().unwrap_or_else(|e| e.into_inner());
            while !*stopped {
                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                stopped = wake.wait_timeout(stopped, deadline - now).unwrap_or_else(|e| e.into_inner()).0;
            }
            if *stopped {
                return;
            }
        }
    }

    /// One poll, single-flight: a caller that finds no poll in flight runs it on its
    /// own thread (no thread is spawned per poll); one that finds a poll in flight
    /// waits for that poll's result.
    /// One poll that started after this call did: a caller that arrives
    /// while a poll is in flight waits for it, then joins (or starts) the
    /// next, so what the transmitter held when it was called is delivered.
    fn poll_once(&self) -> Result<bool, OidcError> {
        let (result, mine) = self.poll_flight();
        if mine {
            return result;
        }
        self.poll_flight().0
    }

    fn poll_flight(&self) -> (Result<bool, OidcError>, bool) {
        type Flight = Arc<(Mutex<Option<Result<bool, String>>>, Condvar)>;
        let (flight, mine): (Flight, bool) = {
            let mut shared = self.shared.lock().unwrap_or_else(|e| e.into_inner());
            let finished = match &shared.inflight {
                None => true,
                Some(existing) => existing.0.lock().unwrap_or_else(|e| e.into_inner()).is_some(),
            };
            if finished {
                let flight = Arc::new((Mutex::new(None), Condvar::new()));
                shared.inflight = Some(Arc::clone(&flight));
                (flight, true)
            } else {
                (Arc::clone(shared.inflight.as_ref().unwrap()), false)
            }
        };
        if mine {
            // Whatever happens (a panic in a handler included), the waiters are
            // released with a result.
            struct Release(Flight, Option<Result<bool, String>>);
            impl Drop for Release {
                fn drop(&mut self) {
                    let result = self.1.take().unwrap_or_else(|| Err("the poll did not finish".into()));
                    let mut slot = self.0 .0.lock().unwrap_or_else(|e| e.into_inner());
                    *slot = Some(result);
                    self.0 .1.notify_all();
                }
            }
            let mut release = Release(Arc::clone(&flight), None);
            let generation = self.shared.lock().unwrap_or_else(|e| e.into_inner()).generation;
            let result = self.poll_now();
            #[cfg(test)]
            self.hold_until_stop();
            self.record_poll(&result, generation);
            release.1 = Some(result.as_ref().map(|more| *more).map_err(|err| err.message.clone()));
            drop(release);
            return (result, true);
        }
        let mut slot = flight.0.lock().unwrap_or_else(|e| e.into_inner());
        while slot.is_none() {
            slot = flight.1.wait(slot).unwrap_or_else(|e| e.into_inner());
        }
        let result = match slot.clone().unwrap() {
            Ok(more) => Ok(more),
            Err(message) => Err(OidcError::new("ssf", message)),
        };
        (result, false)
    }

    /// For a test: waits, if `hold_next_poll` asked for it, until `stop` has
    /// been called.
    #[cfg(test)]
    fn hold_until_stop(&self) {
        let Some(hold) = self.shared.lock().unwrap_or_else(|e| e.into_inner()).poll_hold.take() else {
            return;
        };
        *hold.held.lock().unwrap_or_else(|e| e.into_inner()) = true;
        hold.wake.notify_all();
        let (flag, wake) = &*self.stop;
        let mut stopped = flag.lock().unwrap_or_else(|e| e.into_inner());
        while !*stopped {
            stopped = wake.wait(stopped).unwrap_or_else(|e| e.into_inner());
        }
    }

    /// Records a poll in `health()`, and tells the PEP what the stream is
    /// doing if the receiver is still running in the generation the poll
    /// began in (`generation`); a poll that finishes after `stop` reports
    /// nothing to the PEP.
    fn record_poll(&self, result: &Result<bool, OidcError>, generation: u64) {
        let now = now_sec();
        let mut shared = self.shared.lock().unwrap_or_else(|e| e.into_inner());
        let health = &mut shared.health;
        health.polls += 1;
        health.last_poll_at = Some(now);
        match result {
            Ok(_) => {
                health.last_success_at = Some(now);
                health.consecutive_failures = 0;
            }
            Err(err) => {
                health.failed_polls += 1;
                health.consecutive_failures += 1;
                health.last_error = clip(&err.to_string(), 300);
                health.last_error_at = Some(now);
            }
        }
        // The PEP's view of the stream follows the polls: down while they
        // fail (it polls its own policies instead), and what the stream
        // carries again once one succeeds.
        // Reported under the lock, which `stop` reports `down` under, so
        // the two cannot interleave; set_event_stream only sets a value.
        #[cfg(feature = "pep")]
        if shared.running && shared.generation == generation {
            let state = if result.is_ok() { shared.pep_stream } else { Some(crate::pep::EventStream::Down) };
            if let Some(state) = state {
                report_pep_stream(self.relying_party.as_ref(), state);
            }
        }
        #[cfg(not(feature = "pep"))]
        let _ = generation;
    }

    fn poll_now(&self) -> Result<bool, OidcError> {
        self.retry_removals();
        let (stream, ack, set_errs) = {
            let mut shared = self.shared.lock().unwrap_or_else(|e| e.into_inner());
            let stream = shared.stream.clone().unwrap_or_default();
            let ack = std::mem::take(&mut shared.ack);
            let set_errs = std::mem::take(&mut shared.errs);
            (stream, ack, set_errs)
        };
        let endpoint = stream.get("delivery").and_then(as_map).map(|d| map_str(d, "endpoint_url")).unwrap_or_default();
        let mut body = serde_json::json!({"maxEvents": self.max_events, "returnImmediately": true});
        if !ack.is_empty() {
            body["ack"] = Value::Array(ack.iter().cloned().map(Value::String).collect());
        }
        if !set_errs.is_empty() {
            body["setErrs"] = Value::Object(set_errs.clone());
        }
        let answer = self.call("POST", &endpoint, Some(&body));
        let (status, parsed, raw) = match answer {
            Ok(value) => value,
            Err(err) => {
                self.restore(ack, set_errs);
                return Err(err);
            }
        };
        if status != 200 {
            self.restore(ack, set_errs);
            return Err(OidcError::new("ssf", format!("the poll answered {status}: {}", clip(&json_compact(&parsed), 300))));
        }
        let sets = parsed.get("sets").and_then(as_map).cloned().unwrap_or_default();
        for (jti, token) in &sets {
            let Some(token) = token.as_str() else {
                continue;
            };
            if let Err(err) = self.handle(jti, token) {
                if err.code == RETRY_LATER {
                    // Neither acknowledged nor refused: delivered again.
                    self.report(&format!("ssf: SET {jti} not acknowledged: {err}"));
                    continue;
                }
                self.report(&format!("ssf: SET {jti} refused: {err}"));
                let code = if err.code == "signature" { "invalid_key" } else { "invalid_request" };
                let mut shared = self.shared.lock().unwrap_or_else(|e| e.into_inner());
                let mut doc = Map::new();
                doc.insert("err".into(), Value::String(code.into()));
                doc.insert("description".into(), Value::String(err.message.clone()));
                shared.errs.insert(jti.clone(), Value::Object(doc));
                shared.health.sets_refused += 1;
            } else {
                let mut shared = self.shared.lock().unwrap_or_else(|e| e.into_inner());
                shared.ack.push(jti.clone());
                shared.health.sets_accepted += 1;
            }
        }
        let _ = raw;
        Ok(parsed.get("moreAvailable").is_some_and(is_exact_true))
    }

    fn restore(&self, ack: Vec<String>, set_errs: Map<String, Value>) {
        let mut shared = self.shared.lock().unwrap_or_else(|e| e.into_inner());
        let mut merged = ack;
        merged.append(&mut shared.ack);
        shared.ack = merged;
        for (key, value) in set_errs {
            shared.errs.entry(key).or_insert(value);
        }
    }

    /// Records a failed removal; answers whether the SET is past the
    /// redelivery bound (then its removal is on the local retry list).
    ///
    /// A SET issued more than the bound ago is past it too, whatever the
    /// first-failure map remembers (a jti pushed out of it and out of the
    /// evicted set gets no fresh window).
    fn removal_failed(&self, rp: &RelyingParty, jti: &str, targets: &[(String, String)], cutoff_ms: u64, iat_ms: u64) -> bool {
        let now = wall_ms();
        // A retry gives up once every session it could still end has passed
        // its absolute lifetime: the bound, that lifetime and a minute from
        // the first failure.
        let first_failure = self.shared.lock().unwrap_or_else(|e| e.into_inner()).removals.first_failure.get(jti).copied().unwrap_or(now);
        // What cannot be opened now; kept only from a SET's first failure.
        // A capture whose list could not be read is taken again at the next
        // failure that can read it.
        let unreadable: Option<Vec<(String, String)>> = {
            let known = matches!(self.shared.lock().unwrap_or_else(|e| e.into_inner()).removals.captured.get(jti), Some(Some(_)));
            if known {
                None
            } else {
                capture(rp, targets)
            }
        };
        let mut lines = Vec::new();
        let past = {
            let mut shared = self.shared.lock().unwrap_or_else(|e| e.into_inner());
            let removals = &mut shared.removals;
            let bound = removals.bound_ms.unwrap_or(REDELIVERY_BOUND_MS);
            let deadline = first_failure.saturating_add(bound).saturating_add(rp.absolute_lifetime_ms()).saturating_add(60_000);
            let cap = removals.cap.unwrap_or(RETRY_MAX);
            let past = if removals.evicted.contains(jti) || now.saturating_sub(iat_ms) > bound {
                true
            } else if let Some(first) = removals.first_failure.get(jti).copied() {
                if unreadable.is_some() && !matches!(removals.captured.get(jti), Some(Some(_))) {
                    removals.captured.insert(jti.to_string(), unreadable.clone());
                }
                now.saturating_sub(first) >= bound
            } else {
                removals.first_failure.insert(jti.to_string(), now);
                removals.captured.insert(jti.to_string(), unreadable.clone());
                removals.order.push_back(jti.to_string());
                while removals.first_failure.len() > cap {
                    let Some(oldest) = removals.order.pop_front() else { break };
                    removals.captured.remove(&oldest);
                    if removals.first_failure.remove(&oldest).is_some() {
                        removals.evicted.insert(oldest.clone());
                        removals.evicted_order.push_back(oldest);
                        while removals.evicted.len() > cap {
                            let Some(gone) = removals.evicted_order.pop_front() else { break };
                            removals.evicted.remove(&gone);
                        }
                    }
                }
                false
            };
            if past {
                removals.first_failure.remove(jti);
                removals.evicted.remove(jti);
                // The entries captured at the first failure; a SET with none
                // (evicted, or past the bound at once) captures them now.
                let marked = removals.captured.remove(jti).flatten().or(unreadable);
                removals.list.push_back(RetryItem { targets: targets.to_vec(), marked, cutoff_ms, deadline_ms: removals.deadline_ms.map_or(deadline, |ms| now.saturating_add(ms)) });
                if removals.list.len() > cap {
                    removals.list.pop_front();
                    lines.push("ssf: the removal retry list is full; its oldest entry was dropped".to_string());
                }
                if !removals.logged {
                    removals.logged = true;
                    lines.push(format!("ssf: a session removal is past its {} min redelivery bound; it is retried at each poll", bound / 60_000));
                }
            }
            past
        };
        for line in lines {
            self.report(&line);
        }
        past
    }

    /// Retries the removals on the local retry list, at most
    /// `RETRY_BUDGET_ENTRIES` or `RETRY_BUDGET` per poll; one that fails
    /// again goes to the back, so every entry gets its turn.
    fn retry_removals(&self) {
        let Some(rp) = &self.relying_party else { return };
        let started = Instant::now();
        let mut tried = 0;
        // Each listed entry once at most, so a failing one is not tried
        // again in the same poll.
        let (listed, budget) = {
            let shared = self.shared.lock().unwrap_or_else(|e| e.into_inner());
            (shared.removals.list.len(), shared.removals.budget.unwrap_or(RETRY_BUDGET_ENTRIES))
        };
        loop {
            if tried >= listed {
                break;
            }
            if tried >= budget || started.elapsed() >= RETRY_BUDGET {
                let (left, first) = {
                    let mut shared = self.shared.lock().unwrap_or_else(|e| e.into_inner());
                    let first = !shared.removals.budget_logged;
                    shared.removals.budget_logged = true;
                    (shared.removals.list.len(), first)
                };
                if left > 0 && first {
                    self.report(&format!("ssf: the removal retry budget ({RETRY_BUDGET_ENTRIES} entries or {} s a poll) ran out with {left} still listed; the rest wait for the next poll", RETRY_BUDGET.as_secs()).replace(&format!("({RETRY_BUDGET_ENTRIES} "), &format!("({budget} ")));
                }
                break;
            }
            tried += 1;
            let item = {
                let mut shared = self.shared.lock().unwrap_or_else(|e| e.into_inner());
                shared.removals.list.pop_front()
            };
            let Some(mut item) = item else { break };
            if wall_ms() > item.deadline_ms {
                let first = {
                    let mut shared = self.shared.lock().unwrap_or_else(|e| e.into_inner());
                    !std::mem::replace(&mut shared.removals.deadline_logged, true)
                };
                if first {
                    self.report("ssf: a session removal reached its retry deadline and was dropped");
                }
                continue;
            }
            if item.marked.is_none() {
                // Nothing was captured: the first listing that can be read is.
                item.marked = capture(rp, &item.targets);
            }
            let done = match &item.marked {
                None => false,
                Some(marked) => each_target(&item.targets, |kind, value| rp.remove_indexed_past_bound(kind, value, item.cutoff_ms, marked)).is_ok(),
            };
            if !done {
                let mut shared = self.shared.lock().unwrap_or_else(|e| e.into_inner());
                shared.removals.list.push_back(item);
            }
        }
    }

    fn handle(&self, jti: &str, token: &str) -> Result<(), OidcError> {
        let keys = self.jwks(false)?;
        let verified = match verify_compact_jws(token, &keys) {
            Ok(value) => value,
            Err(err) if err.code == "signature" && (err.message.contains("publishes no") || err.message.contains("does not verify")) => {
                let keys = self.jwks(true).map_err(|_| err.clone_message())?;
                verify_compact_jws(token, &keys)?
            }
            Err(err) => return Err(err),
        };
        let (header, payload) = verified;
        if let Some(typ) = header.get("typ").filter(|v| !v.is_null()) {
            if sprint(typ).to_ascii_lowercase() != "secevent+jwt" {
                return Err(OidcError::new("validation", format!("the SET's typ is {typ}")));
            }
        }
        let (issuer, stream) = {
            let shared = self.shared.lock().unwrap_or_else(|e| e.into_inner());
            (shared.config.as_ref().map(|c| map_str(c, "issuer")).unwrap_or_default(), shared.stream.clone().unwrap_or_default())
        };
        if map_str(&payload, "iss") != issuer {
            return Err(OidcError::new("validation", format!("the SET was issued by {}, not {issuer}", payload.get("iss").map(sprint).unwrap_or_default())));
        }
        let want = match stream.get("aud") {
            Some(Value::Array(list)) => list.iter().map(sprint).collect::<Vec<_>>(),
            Some(other) if !other.is_null() && !sprint(other).is_empty() => vec![sprint(other)],
            _ => Vec::new(),
        };
        let aud = match payload.get("aud") {
            Some(Value::Array(list)) => list.iter().map(sprint).collect::<Vec<_>>(),
            Some(other) if !other.is_null() => vec![sprint(other)],
            _ => Vec::new(),
        };
        if !want.is_empty() && !aud.iter().any(|one| contains_str(&want, one)) {
            return Err(OidcError::new("validation", format!("the SET is for {}, not this stream", aud.join(", "))));
        }
        if let Some(named) = payload.get("jti").filter(|v| !v.is_null()) {
            if sprint(named) != jti {
                return Err(OidcError::new("validation", "the SET's jti is not the one it was delivered under"));
            }
        }
        let events = payload.get("events").and_then(as_map).cloned().unwrap_or_default();
        if events.is_empty() {
            return Err(OidcError::new("validation", "the SET carries no events"));
        }
        for (event_type, body) in events {
            let body_map = body.as_object().cloned().unwrap_or_default();
            let subject_src = if payload.get("sub_id").is_some_and(|v| !v.is_null()) {
                payload.get("sub_id").and_then(as_map).cloned()
            } else {
                body_map.get("subject").and_then(as_map).cloned()
            };
            let subject = subject_of(subject_src.as_ref(), &issuer);
            // The sign-in cutoff: a SET ends only sessions signed in at or
            // before the earlier of its iat and its arrival (its first
            // failure, if it failed before) plus a minute; an unknown sign-in
            // time counts as covered.
            let (retried, first) = {
                let shared = self.shared.lock().unwrap_or_else(|e| e.into_inner());
                let first = shared.removals.first_failure.get(jti).copied();
                (first.is_some() || shared.removals.evicted.contains(jti), first)
            };
            let arrival = first.unwrap_or_else(wall_ms);
            let iat_ms = valid_iat_ms(payload.get("iat")).unwrap_or(arrival);
            let cutoff = iat_ms.min(arrival).saturating_add(RETRY_IAT_GRACE_MS);
            let _ = retried;
            let mut sessions = {
                let found = self.sessions_for(&event_type, &subject);
                let index = self.index.lock().unwrap_or_else(|e| e.into_inner());
                found.into_iter().filter(|local_id| index.created.get(local_id).map_or(true, |at| *at <= cutoff)).collect::<Vec<_>>()
            };
            // The write each session was tracked by, read before anything is
            // removed: a re-track landing after this (during the removals or
            // the callback) is a new sign-in, and stays followed.
            let written: HashMap<String, u64> = {
                let index = self.index.lock().unwrap_or_else(|e| e.into_inner());
                sessions.iter().filter_map(|local_id| Some((local_id.clone(), index.written(local_id)?))).collect()
            };
            let owners = self.owners_of_session(&event_type, &subject);
            let mut ended = self.end_on.iter().any(|item| item == &event_type) && !sessions.is_empty();
            let mut event = SignalEvent {
                event_type: event_type.clone(),
                payload: if body.is_object() { body_map.clone() } else { JsonMap::new() },
                subject,
                jti: jti.to_string(),
                sessions: sessions.clone(),
                ended,
                iat: payload.get("iat").and_then(as_f64),
                txn: payload.get("txn").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            };
            // The library's own removals run first, then the application's
            // callbacks; a callback that throws is logged and the SET acked.
            if self.revoke_on.iter().any(|item| item == &event_type) {
                if let Some(rp) = &self.relying_party {
                    let only_until = Some(cutoff);
                    let removed: Vec<String> = sessions.iter().filter(|local_id| rp.remove_session_created_by(local_id, only_until)).cloned().collect();
                    sessions = removed.clone();
                    event.sessions = sessions.clone();
                    ended = ended && !sessions.is_empty();
                    event.ended = ended;
                    match revoke_in_store(rp, &event_type, &event.subject, &owners, only_until) {
                        Ok(_) => {
                            let mut shared = self.shared.lock().unwrap_or_else(|e| e.into_inner());
                            shared.removals.first_failure.remove(jti);
                            shared.removals.captured.remove(jti);
                            shared.removals.evicted.remove(jti);
                        }
                        Err(e) => {
                            let message = format!("the sessions of a {event_type} event could not all be removed from the session store ({e})");
                            // The sessions already removed have left the index,
                            // so a redelivery would never name them: the
                            // application hears of them now.
                            if ended && !removed.is_empty() {
                                let partial = { let mut partial = event.clone(); partial.ended = true; partial };
                                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| (self.on_end)(removed.clone(), partial)));
                                if result.is_err() {
                                    self.report(&format!("ssf: onEndSessions threw for {event_type} (SET {jti}, sessions removed before a failed removal)"));
                                }
                                let gone: Vec<JsonMap> = {
                                    let mut index = self.index.lock().unwrap_or_else(|e| e.into_inner());
                                    removed.iter().filter_map(|local_id| index.take_if_written(local_id, *written.get(local_id)?)).collect()
                                };
                                for session in &gone {
                                    self.reconcile_subject(session);
                                }
                            }
                            if self.removal_failed(rp, jti, &index_targets(&event_type, &event.subject, &owners), cutoff, iat_ms) {
                                return Err(OidcError::new("ssf", format!("{message}; past the redelivery bound, the removal is retried locally")));
                            }
                            return Err(OidcError::new(RETRY_LATER, message));
                        }
                    }
                }
            }
            if ended {
                if let Some(rp) = &self.relying_party {
                    for local_id in &sessions {
                        rp.remove_session(local_id);
                    }
                }
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| (self.on_end)(sessions.clone(), event.clone())));
                if result.is_err() {
                    self.report(&format!("ssf: onEndSessions threw for {event_type} (SET {jti} is still acknowledged)"));
                    ended = false;
                    event.ended = false;
                } else {
                    self.shared.lock().unwrap_or_else(|e| e.into_inner()).health.sessions_ended += sessions.len() as u64;
                    let gone: Vec<JsonMap> = {
                        let mut index = self.index.lock().unwrap_or_else(|e| e.into_inner());
                        // A sign-in tracked again while the callback ran is a
                        // new one, and stays followed.
                        sessions.iter().filter_map(|local_id| index.take_if_written(local_id, *written.get(local_id)?)).collect()
                    };
                    // On the poll thread, inline: Remove Subject for a person
                    // whose last sign-in here the event ended.
                    for session in &gone {
                        self.reconcile_subject(session);
                    }
                }
            }
            let handlers = {
                let shared = self.shared.lock().unwrap_or_else(|e| e.into_inner());
                let mut list = shared.handlers.get(&event_type).cloned().unwrap_or_default();
                if let Some(star) = shared.handlers.get("*") {
                    list.extend(star.clone());
                }
                list
            };
            for handler in handlers {
                let event = event.clone();
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| handler(event)));
            }
        }
        Ok(())
    }

    fn sessions_for(&self, event_type: &str, subject: &HashMap<String, String>) -> Vec<String> {
        if event_type == Event::get("verification") || event_type == Event::get("streamUpdated") {
            return Vec::new();
        }
        let mut by_session = Vec::new();
        if let Some(idp) = subject.get("idpSession").filter(|v| !v.is_empty()) {
            // When the event also names the person, a session of somebody else
            // that happens to carry the same provider session id is not theirs.
            let person = subject.get("person").filter(|v| !v.is_empty());
            let found = self.index.lock().unwrap_or_else(|e| e.into_inner()).find(|session| {
                map_str(session, "idp_session") == *idp && person.map_or(true, |p| {
                    let mine = map_str(session, "person");
                    mine.is_empty() || mine == *p
                })
            });
            // Only CAEP session-revoked is about one session; every other
            // event naming `{user, session}` is about the whole account.
            if event_type == Event::get("sessionRevoked") {
                return found;
            }
            by_session = found;
        }
        if let Some(person) = subject.get("person").filter(|v| !v.is_empty()) {
            return self.index.lock().unwrap_or_else(|e| e.into_inner()).find(|session| map_str(session, "person") == *person);
        }
        if let Some(email) = subject.get("email").filter(|v| !v.is_empty()) {
            let wanted = email.to_ascii_lowercase();
            return self.index.lock().unwrap_or_else(|e| e.into_inner()).find(|session| map_str(session, "email") == wanted);
        }
        // An account-wide event that names only a session: every session
        // of the people who own a session there, and that session's alone
        // when nobody does.
        let owners: HashSet<String> = self.owners_of_session(event_type, subject).into_iter().collect();
        if owners.is_empty() {
            return by_session;
        }
        let mut out = self.index.lock().unwrap_or_else(|e| e.into_inner()).find(|session| owners.contains(&map_str(session, "person")));
        for local_id in by_session {
            if !out.contains(&local_id) {
                out.push(local_id);
            }
        }
        out
    }

    /// For an account-wide event that names only a provider session: the
    /// people whose sessions carry it, tracked here or listed in the shared
    /// store by any process.
    fn owners_of_session(&self, event_type: &str, subject: &HashMap<String, String>) -> Vec<String> {
        let named = |key: &str| subject.get(key).is_some_and(|v| !v.is_empty());
        if event_type == Event::get("sessionRevoked") || named("person") || named("email") || !named("idpSession") {
            return Vec::new();
        }
        let idp = subject.get("idpSession").cloned().unwrap_or_default();
        let mut owners: Vec<String> = {
            let index = self.index.lock().unwrap_or_else(|e| e.into_inner());
            index.sessions.values().filter(|session| map_str(session, "idp_session") == idp).map(|session| map_str(session, "person")).filter(|p| !p.is_empty()).collect()
        };
        // And the people the shared store lists there, signed in through
        // any process.
        if let Some(rp) = &self.relying_party {
            owners.extend(rp.subjects_with_sid(&idp));
        }
        owners.sort();
        owners.dedup();
        owners
    }

    fn verify(&self, state: &str) -> Result<(), OidcError> {
        let (endpoint, stream_id) = {
            let shared = self.shared.lock().unwrap_or_else(|e| e.into_inner());
            let endpoint = shared.config.as_ref().map(|c| map_str(c, "verification_endpoint")).unwrap_or_default();
            let stream_id = shared.stream.as_ref().map(|s| map_str(s, "stream_id")).unwrap_or_default();
            (endpoint, stream_id)
        };
        if endpoint.is_empty() {
            return Err(OidcError::new("ssf", "the transmitter publishes no verification_endpoint"));
        }
        let mut body = serde_json::json!({"stream_id": stream_id});
        if !state.is_empty() {
            body["state"] = Value::String(state.to_string());
        }
        let (status, _, _) = self.call("POST", &endpoint, Some(&body))?;
        if status != 200 && status != 204 {
            return Err(OidcError::new("ssf", format!("verification answered {status}")));
        }
        Ok(())
    }

    fn jwks(&self, force: bool) -> Result<Vec<JsonMap>, OidcError> {
        {
            let shared = self.shared.lock().unwrap_or_else(|e| e.into_inner());
            if !force && !shared.keys.is_empty() && now_sec() - shared.keys_at < 3600.0 {
                return Ok(shared.keys.clone());
            }
        }
        let uri = self.shared.lock().unwrap_or_else(|e| e.into_inner()).config.as_ref().map(|c| map_str(c, "jwks_uri")).unwrap_or_default();
        let (status, parsed, _) = self.call("GET", &uri, None)?;
        let doc = parsed.as_object().cloned().unwrap_or_default();
        let Some(list) = doc.get("keys").and_then(|v| v.as_array()).cloned().filter(|_| status == 200) else {
            return Err(OidcError::new("ssf", format!("the transmitter's JWKS answered {status}")));
        };
        let mut keys = Vec::new();
        for item in list {
            keys.push(as_map_owned(item).ok_or_else(|| OidcError::new("ssf", format!("the transmitter's JWKS answered {status}")))?);
        }
        let mut shared = self.shared.lock().unwrap_or_else(|e| e.into_inner());
        shared.keys = keys.clone();
        shared.keys_at = now_sec();
        Ok(keys)
    }

    fn call(&self, method: &str, raw_url: &str, body: Option<&Value>) -> Result<(u16, Value, String), OidcError> {
        transmitter_call(self.relying_party.as_deref(), &self.scope, self.headers.as_ref(), self.tls_ca.as_deref(), method, raw_url, body)
    }
}

/// One call to the transmitter. With a relying party, the call carries its
/// client-credentials token (and a DPoP proof when that token is DPoP-bound).
fn transmitter_call(
    rp: Option<&RelyingParty>,
    scope: &str,
    extra: Option<&Arc<dyn Fn() -> Vec<(String, String)> + Send + Sync>>,
    ca: Option<&str>,
    method: &str,
    raw_url: &str,
    body: Option<&Value>,
) -> Result<(u16, Value, String), OidcError> {
    let mut headers = vec![("accept".into(), "application/json".into())];
    if let Some(extra) = extra {
        headers.extend(extra());
    }
    let payload = if let Some(body) = body {
        let text = serde_json::to_string(body).map_err(|err| OidcError::new("ssf", err.to_string()))?;
        headers.push(("content-type".into(), "application/json".into()));
        Some(text)
    } else {
        None
    };
    let answer = if let Some(rp) = rp {
        let access = rp.client_credentials(scope).map_err(|err| OidcError::new("ssf", format!("no access token for the transmitter: {err}")))?;
        rp.send_resource(method, raw_url, &access.access_token, &access.token_type, &headers, payload.as_deref(), ca, "ssf")?
    } else {
        send(raw_url, method, &headers, payload.as_deref(), ca, "ssf")?
    };
    let parsed = if answer.body.is_empty() { Value::Null } else { serde_json::from_str(&answer.body).unwrap_or(Value::String(answer.body.clone())) };
    Ok((answer.status, parsed, answer.body))
}

impl OidcError {
    fn clone_message(&self) -> OidcError {
        OidcError { code: self.code.clone(), message: self.message.clone(), oauth_error: self.oauth_error.clone() }
    }
}

impl SignalsReceiver {
    fn call(&self, method: &str, raw_url: &str, body: Option<&Value>) -> Result<(u16, Value, String), OidcError> {
        transmitter_call(self.relying_party.as_deref(), &self.scope, self.headers.as_ref(), self.tls_ca.as_deref(), method, raw_url, body)
    }

    fn discover(&self) -> Result<JsonMap, OidcError> {
        let urls = well_known_urls(&self.transmitter, "ssf-configuration");
        let mut last = OidcError::new("ssf", format!("no transmitter configuration at {}", urls.join(" or ")));
        for (i, one) in urls.iter().enumerate() {
            let (status, parsed, _) = self.call("GET", one, None)?;
            let doc = parsed.as_object().cloned().unwrap_or_default();
            if status == 404 && i + 1 != urls.len() {
                continue;
            }
            if status != 200 || map_str(&doc, "configuration_endpoint").is_empty() || map_str(&doc, "jwks_uri").is_empty() {
                last = OidcError::new("ssf", format!("{one} answered {status} without a usable transmitter configuration"));
                continue;
            }
            if let Some(methods) = as_string_list(doc.get("delivery_methods_supported").unwrap_or(&Value::Null)) {
                if !methods.is_empty() && !contains_str(&methods, POLL_METHOD) {
                    return Err(OidcError::new("ssf", "the transmitter does not offer poll delivery (RFC 8936)"));
                }
            }
            return Ok(doc);
        }
        Err(last)
    }

    fn jwks(&self, force: bool) -> Result<Vec<JsonMap>, OidcError> {
        {
            let shared = self.shared.lock().unwrap_or_else(|e| e.into_inner());
            if !force && !shared.keys.is_empty() && now_sec() - shared.keys_at < 3600.0 {
                return Ok(shared.keys.clone());
            }
        }
        let uri = self.shared.lock().unwrap_or_else(|e| e.into_inner()).config.as_ref().map(|c| map_str(c, "jwks_uri")).unwrap_or_default();
        let (status, parsed, _) = self.call("GET", &uri, None)?;
        let doc = parsed.as_object().cloned().unwrap_or_default();
        let list = doc.get("keys").and_then(|v| v.as_array()).cloned();
        let Some(list) = list.filter(|_| status == 200) else {
            return Err(OidcError::new("ssf", format!("the transmitter's JWKS answered {status}")));
        };
        let mut keys = Vec::new();
        for item in list {
            let Some(key) = as_map_owned(item) else {
                return Err(OidcError::new("ssf", format!("the transmitter's JWKS answered {status}")));
            };
            keys.push(key);
        }
        let mut shared = self.shared.lock().unwrap_or_else(|e| e.into_inner());
        shared.keys = keys.clone();
        shared.keys_at = now_sec();
        Ok(keys)
    }

    fn ensure_stream(&self) -> Result<JsonMap, OidcError> {
        let endpoint = self.shared.lock().unwrap_or_else(|e| e.into_inner()).config.as_ref().map(|c| map_str(c, "configuration_endpoint")).unwrap_or_default();
        let (status, parsed, _) = self.call("GET", &endpoint, None)?;
        if status == 200 {
            let all = match &parsed {
                Value::Array(list) => list.clone(),
                Value::Null => Vec::new(),
                other => vec![other.clone()],
            };
            for item in all {
                if let Some(stream) = item.as_object() {
                    let method = stream.get("delivery").and_then(as_map).map(|d| map_str(d, "method")).unwrap_or_default();
                    if method == POLL_METHOD && !map_str(stream, "stream_id").is_empty() {
                        return Ok(self.with_requested_events(stream.clone(), &endpoint));
                    }
                }
            }
        } else if status != 404 {
            return Err(OidcError::new("ssf", format!("listing the streams at {endpoint} answered {status}: {}", clip(&json_compact(&parsed), 300))));
        }
        let mut body = serde_json::json!({"delivery": {"method": POLL_METHOD}, "events_requested": self.events_requested});
        if !self.description.is_empty() {
            body["description"] = Value::String(self.description.clone());
        }
        let (created_status, created, _) = self.call("POST", &endpoint, Some(&body))?;
        let stream = created.as_object().cloned().unwrap_or_default();
        if (created_status != 200 && created_status != 201) || map_str(&stream, "stream_id").is_empty() {
            return Err(OidcError::new("ssf", format!("creating a stream at {endpoint} answered {created_status}: {}", clip(&json_compact(&created), 300))));
        }
        Ok(stream)
    }

    /// A stream found rather than created can predate an event type this
    /// receiver asks for now: the embedded PEP's `pep-policies-changed`,
    /// added once the configuration gained a `pep` section (or moved from
    /// `central` to `local`). Reused as it was, the transmitter never sends
    /// that type and the PEP hears of a change only on its fallback poll.
    /// PATCH merges the missing types in (SSF 1.0, updating a stream). A
    /// transmitter that refuses leaves the stream as it was, and the refusal
    /// goes to `on_error`; the receiver still starts.
    fn with_requested_events(&self, stream: JsonMap, endpoint: &str) -> JsonMap {
        let listed = |name: &str| stream.get(name).and_then(Value::as_array).map(|list| list.iter().filter_map(|v| v.as_str().map(str::to_string)).collect::<Vec<_>>());
        let Some(requested) = listed("events_requested").or_else(|| listed("events_delivered")) else {
            return stream;
        };
        let missing: Vec<String> = self.events_requested.iter().filter(|e| !requested.contains(e)).cloned().collect();
        if missing.is_empty() {
            return stream;
        }
        let mut merged = requested;
        merged.extend(missing.iter().cloned());
        let body = serde_json::json!({"stream_id": map_str(&stream, "stream_id"), "events_requested": merged});
        let line = match self.call("PATCH", endpoint, Some(&body)) {
            Ok((200, Value::Object(mut updated), _)) if map_str(&updated, "stream_id") == map_str(&stream, "stream_id") => {
                if !updated.contains_key("delivery") {
                    if let Some(delivery) = stream.get("delivery") {
                        updated.insert("delivery".into(), delivery.clone());
                    }
                }
                return updated;
            }
            Ok((status, parsed, _)) => format!("ssf: adding {} to stream {} answered {status}: {}", missing.join(", "), map_str(&stream, "stream_id"), clip(&json_compact(&parsed), 300)),
            Err(err) => format!("ssf: adding {} to stream {} failed: {err}", missing.join(", "), map_str(&stream, "stream_id")),
        };
        match &self.on_error {
            Some(report) => {
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| report(&line)));
            }
            None => eprintln!("{line}"),
        }
        stream
    }
}
