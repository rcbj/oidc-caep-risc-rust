// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

use crate::http_url::HttpUrl;
use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::config::{apply_defaults, check_redirect, read_config_file};
use crate::discovery::{discover_provider, id_token_algorithms, scheme_of};
use crate::dpop::{resource_wants_nonce, Dpop, DPOP_ALG};
use crate::jwe;
use crate::error::OidcError;
use crate::http::{send, Answer};
use crate::value::{string_list, JsonMap};
use crate::idtoken::{validate_id_token, TokenChecks};
use crate::keys::{load_private_key, sign_jws, PrivateKey};
use crate::token_cache::{redact, sha256_slot, warn_once, CacheBackend, CacheKeyProvider, Lifetimes, MemoryBackend, MemoryKeyProvider, SealedCache};
use zeroize::Zeroizing;

/// The `private_key_jwt` key, the algorithm it signs with and its `kid` (sent when known).
#[derive(Clone)]
pub(crate) struct ClientKey {
    pub(crate) key: PrivateKey,
    pub(crate) alg: String,
    pub(crate) kid: Option<String>,
}
use crate::pkce::{code_challenge_s256, random_token};
use crate::value::{as_f64, as_map, as_string_list, contains_str, is_exact_true, map_str};

const FRONT: &[&str] = &["access_token", "id_token", "refresh_token", "token_type"];

fn now_sec() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

fn form_encode(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || b"-_.!~*'()".contains(&byte) {
            out.push(byte as char);
        } else if byte == b' ' {
            out.push('+');
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn query_escape(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || b"-_.~".contains(&byte) {
            out.push(byte as char);
        } else if byte == b' ' {
            out.push('+');
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn form_body(fields: &HashMap<String, String>, order: &[String]) -> String {
    let mut parts = Vec::new();
    let mut seen = Vec::new();
    for key in order {
        if let Some(value) = fields.get(key) {
            parts.push(format!("{}={}", query_escape(key), query_escape(value)));
            seen.push(key.clone());
        }
    }
    for (key, value) in fields {
        if !seen.iter().any(|item| item == key) {
            parts.push(format!("{}={}", query_escape(key), query_escape(value)));
        }
    }
    parts.join("&")
}

fn uuid4() -> String {
    let mut buf = [0u8; 16];
    rand::Rng::fill_bytes(&mut rand::rng(), &mut buf);
    buf[6] = (buf[6] & 0x0f) | 0x40;
    buf[8] = (buf[8] & 0x3f) | 0x80;
    format!("{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7], buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15])
}

pub(crate) fn apply_client_auth(config: &JsonMap, key: Option<&ClientKey>, body: &mut HashMap<String, String>, headers: &mut Vec<(String, String)>, audience: &str) -> Result<(), OidcError> {
    let method = map_str(config, "tokenEndpointAuthMethod");
    let client_id = map_str(config, "clientId");
    match method.as_str() {
        "client_secret_basic" => {
            let raw = format!("{}:{}", form_encode(&client_id), form_encode(&map_str(config, "clientSecret")));
            headers.push(("authorization".into(), format!("Basic {}", STANDARD.encode(raw.as_bytes()))));
            Ok(())
        }
        "client_secret_post" => {
            body.insert("client_id".into(), client_id);
            body.insert("client_secret".into(), map_str(config, "clientSecret"));
            Ok(())
        }
        _ => {
            let client = key.ok_or_else(|| OidcError::new("config", "private_key_jwt has no signing key"))?;
            let (key, alg) = (&client.key, client.alg.clone());
            let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
            let mut header = serde_json::json!({"alg": alg, "typ": "JWT"});
            if let Some(kid) = &client.kid {
                header["kid"] = Value::String(kid.clone());
            }
            let claims = serde_json::json!({"iss": client_id, "sub": client_id, "aud": audience, "jti": uuid4(), "iat": now, "exp": now + 60});
            let assertion = sign_jws(key, &alg, &header, &claims)?;
            body.insert("client_id".into(), client_id);
            body.insert("client_assertion_type".into(), "urn:ietf:params:oauth:client-assertion-type:jwt-bearer".into());
            body.insert("client_assertion".into(), assertion);
            Ok(())
        }
    }
}

fn with_query(base: &str, params: &HashMap<String, String>, order: &[String]) -> String {
    let Ok(mut parts) = HttpUrl::parse(base).or_else(|_| HttpUrl::parse("http://invalid/")) else {
        return String::new();
    };
    parts.set_query(Some(&form_body(params, order)));
    parts.set_fragment(None);
    parts.to_string()
}

/// The sign-in kept until the browser returns.
#[derive(Clone, Default)]
pub struct Transaction {
    pub state: String,
    pub nonce: String,
    pub code_verifier: String,
    pub redirect_uri: String,
    pub url: String,
    pub max_age: Option<f64>,
    pub expected_sub: String,
    /// The `acr_values` the request named (space-separated). The ID token's `acr` must be one of them.
    pub acr_values: String,
}

/// The nonce and the code verifier are redacted.
impl fmt::Debug for Transaction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Transaction")
            .field("state", &self.state)
            .field("nonce", &redact(&self.nonce))
            .field("code_verifier", &redact(&self.code_verifier))
            .field("redirect_uri", &self.redirect_uri)
            .field("max_age", &self.max_age)
            .field("expected_sub", &self.expected_sub)
            .field("acr_values", &self.acr_values)
            .finish()
    }
}

/// A completed sign-in. Tokens stay in this process.
#[derive(Clone, Default)]
pub struct Login {
    pub subject: String,
    pub issuer: String,
    pub claims: JsonMap,
    pub access_token: String,
    pub id_token: String,
    pub token_type: String,
    pub email: String,
    pub name: String,
    pub preferred_username: String,
    pub sid: String,
    pub refresh_token: String,
    pub expires_at: Option<f64>,
    pub scope: String,
    /// The session cache key (`complete_session`), or empty.
    pub session_id: String,
}

/// The access, ID and refresh tokens and the session id are redacted.
impl fmt::Debug for Login {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Login")
            .field("subject", &self.subject)
            .field("issuer", &self.issuer)
            .field("claims", &self.claims.keys().collect::<Vec<_>>())
            .field("access_token", &redact(&self.access_token))
            .field("id_token", &redact(&self.id_token))
            .field("token_type", &self.token_type)
            .field("sid", &self.sid)
            .field("refresh_token", &redact(&self.refresh_token))
            .field("expires_at", &self.expires_at)
            .field("scope", &self.scope)
            .field("session_id", &redact(&self.session_id))
            .finish()
    }
}

impl Login {
    /// The access token and its type, as a resource request needs them.
    pub fn access(&self) -> Access {
        Access { access_token: self.access_token.clone(), token_type: self.token_type.clone(), expires_at: self.expires_at, scope: self.scope.clone() }
    }

    /// The bytes a sealed store keeps (wiped when dropped).
    fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let value = serde_json::json!({
            "subject": self.subject, "issuer": self.issuer, "claims": self.claims,
            "access_token": self.access_token, "id_token": self.id_token, "token_type": self.token_type,
            "email": self.email, "name": self.name, "preferred_username": self.preferred_username,
            "sid": self.sid, "refresh_token": self.refresh_token, "expires_at": self.expires_at,
            "scope": self.scope, "session_id": self.session_id,
        });
        Zeroizing::new(serde_json::to_vec(&value).unwrap_or_default())
    }

    fn from_bytes(bytes: &[u8]) -> Option<Login> {
        let value: Value = serde_json::from_slice(bytes).ok()?;
        let map = value.as_object()?;
        let s = |name: &str| map.get(name).and_then(|v| v.as_str()).unwrap_or("").to_string();
        Some(Login {
            subject: s("subject"),
            issuer: s("issuer"),
            claims: map.get("claims").and_then(|v| v.as_object()).cloned().unwrap_or_default(),
            access_token: s("access_token"),
            id_token: s("id_token"),
            token_type: s("token_type"),
            email: s("email"),
            name: s("name"),
            preferred_username: s("preferred_username"),
            sid: s("sid"),
            refresh_token: s("refresh_token"),
            expires_at: map.get("expires_at").and_then(|v| v.as_f64()),
            scope: s("scope"),
            session_id: s("session_id"),
        })
    }
}

/// Where completed sign-ins are kept, by a session identifier the application chooses.
/// The default is `MemorySessionStore`; `EncryptedSessionStore` puts the same
/// protection over a store several processes share (`CacheBackend`).
///
/// A store of the application's own that implements only `get`, `set` and
/// `remove` keeps working as before, with two differences: it is handed the
/// SHA-256 slot of the session id (`token_cache::sha256_slot`), never the id,
/// and the relying party says once on standard error that its entries are not
/// encrypted. The other methods have defaults: `protects_keys` (the store
/// hashes and seals itself, so it is handed the raw id), `get_versioned` and
/// `compare_and_set` (a refresh writes back only over the entry it read;
/// without them, get, check, set), and the subject and `sid` indexes that
/// Shared Signals revocation reaches every process through.
pub trait SessionStore: Send + Sync {
    fn get(&self, session_id: &str) -> Option<Login>;
    fn set(&self, session_id: &str, login: Login);
    fn remove(&self, session_id: &str);

    /// True when the store hashes the session id and seals the entry itself.
    fn protects_keys(&self) -> bool {
        false
    }

    /// The entry and a version that changes on every write.
    fn get_versioned(&self, session_id: &str) -> Option<(u64, Login)> {
        self.get(session_id).map(|login| (0, login))
    }

    /// Writes `next` (or with `None` removes) only while the version is still
    /// `expected`. `None`: the store cannot, and the caller gets, checks, sets.
    fn compare_and_set(&self, _session_id: &str, _expected: u64, _next: Option<Login>) -> Option<bool> {
        None
    }

    /// Records the session under an index (`sub` or `sid`, and its value).
    /// It is called BEFORE the session is written; an error stops the
    /// sign-in, so a session is never stored and unlisted.
    fn index_session(&self, _kind: &str, _value: &str, _session_id: &str) -> Result<(), String> {
        Ok(())
    }

    /// Removes every session recorded under an index; answers how many. An
    /// error (a store or key error) means the removal may be incomplete.
    fn remove_indexed(&self, _kind: &str, _value: &str) -> Result<usize, String> {
        Ok(0)
    }

    /// `remove_indexed` for a retried removal: only the sessions created at
    /// or before `cutoff_ms` (a session whose creation time is unknown counts
    /// as covered). The default cannot tell, and removes them all.
    fn remove_indexed_created_by(&self, kind: &str, value: &str, _cutoff_ms: u64) -> Result<usize, String> {
        self.remove_indexed(kind, value)
    }

    /// When the session was signed in (kept across refreshes), if known.
    fn created_at_ms(&self, _session_id: &str) -> Option<u64> {
        None
    }

    /// The entries listed under `kind`/`value` that this process cannot
    /// open, each with its sign-in marker: what a removal past the
    /// redelivery bound may still delete. `None` when the list itself cannot
    /// be read (nothing could be captured). The default knows none.
    fn unreadable_markers(&self, _kind: &str, _value: &str) -> Option<Vec<(String, String)>> {
        Some(Vec::new())
    }

    /// A removal past the redelivery bound: as `remove_indexed_created_by`,
    /// except that an entry this process cannot open is deleted only when it
    /// is in `marked` and still carries that marker (the same sign-in), and
    /// is otherwise kept without an error.
    fn remove_indexed_past_bound(&self, kind: &str, value: &str, cutoff_ms: u64, _marked: &[(String, String)]) -> Result<usize, String> {
        self.remove_indexed_created_by(kind, value, cutoff_ms)
    }

    /// The subjects of the sessions listed under `kind`/`value` that this
    /// process can open (every process sharing the store, not only this
    /// one). The default knows none.
    fn subjects_indexed(&self, _kind: &str, _value: &str) -> Vec<String> {
        Vec::new()
    }
}

/// The most sign-ins `MemorySessionStore::default()` keeps (`sessionMaxEntries`).
pub const DEFAULT_SESSION_MAX_ENTRIES: usize = 10_000;

/// How long `MemorySessionStore::default()` keeps a sign-in after it was last
/// written (`sessionTtlSec`): 24 hours.
pub const DEFAULT_SESSION_TTL_SEC: u64 = 86_400;

/// What a `MemorySessionStore` holds and has dropped, for a status page.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SessionStoreStats {
    pub entries: usize,
    pub max_entries: usize,
    pub ttl_sec: u64,
    /// Entries dropped because their time to live had passed.
    pub expired: u64,
    /// Entries dropped, oldest first, to make room for a new one.
    pub evicted: u64,
}

/// The namespace of this crate's sealed entries (part of every entry's
/// additional authenticated data and of every slot's hash).
pub const SESSION_NAMESPACE: &str = "oidc-caep-risc/session";

/// Sign-ins sealed under a `CacheKeyProvider` in a `CacheBackend`: every
/// entry AES-256-GCM, every slot an HMAC of the session id, the idle timeout
/// and the absolute lifetime checked at each read, writes back by
/// compare-and-set, and the subject and `sid` indexes in the same backend
/// (or a second one, `with_index_backend`). Two processes that build one
/// over the same backend with the same keys share every session.
pub struct EncryptedSessionStore {
    sessions: SealedCache,
    index: SealedCache,
}

impl fmt::Debug for EncryptedSessionStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptedSessionStore").field("sessions", &self.sessions).finish()
    }
}

impl EncryptedSessionStore {
    pub fn new(backend: Arc<dyn CacheBackend>, keys: Arc<dyn CacheKeyProvider>, lifetimes: Lifetimes) -> Self {
        Self::with_index_backend(backend.clone(), backend, keys, lifetimes)
    }

    /// The same with the indexes in a backend of their own (so they never
    /// take a bounded store's room from a session).
    pub fn with_index_backend(backend: Arc<dyn CacheBackend>, index_backend: Arc<dyn CacheBackend>, keys: Arc<dyn CacheKeyProvider>, lifetimes: Lifetimes) -> Self {
        Self { sessions: SealedCache::new(SESSION_NAMESPACE, backend, keys.clone(), lifetimes), index: SealedCache::new(SESSION_NAMESPACE, index_backend, keys, lifetimes) }
    }

    /// Replaces the clock (milliseconds since the epoch), for tests of the lifetimes.
    pub fn with_clock(self, clock: Arc<dyn Fn() -> u64 + Send + Sync>) -> Self {
        Self { sessions: self.sessions.with_clock(clock.clone()), index: self.index.with_clock(clock) }
    }

    /// The slot a session id is kept under.
    pub fn slot(&self, session_id: &str) -> String {
        self.sessions.slot("session", session_id)
    }

    // With `cutoff_ms`, a session signed in after it is kept, and stays
    // listed. Every entry is opened before it is deleted: one this process
    // cannot open is kept and the removal fails (it is redelivered), unless
    // `marked` (past the redelivery bound) names it with its marker.
    fn remove_members(&self, kind: &str, value: &str, cutoff_ms: Option<u64>, marked: Option<&[(String, String)]>) -> Result<usize, String> {
        if value.is_empty() {
            return Ok(0);
        }
        let index = self.index.slot(kind, value);
        let members = self.index.index_members(&index, &self.sessions).map_err(|e| e.to_string())?;
        // The pass goes on past an entry it cannot read or unlist, and
        // reports the first error once at the end.
        let mut removed = 0;
        let mut failed: Option<String> = None;
        for member in &members {
            let gone = match self.sessions.try_peek(member) {
                Ok(None) => true,
                Ok(Some(opened)) => {
                    if cutoff_ms.is_some_and(|cutoff| opened.created_at_ms > cutoff) {
                        continue;
                    }
                    // A row left by an earlier sign-in in this slot (a reused
                    // session id): the sign-in there now is another's, kept,
                    // and only the stale row goes.
                    if !Login::from_bytes(&opened.body).is_some_and(|login| Self::listed_under(&login, kind, value)) {
                        if let Err(e) = self.index.index_remove(&index, member) {
                            failed.get_or_insert(e.to_string());
                        }
                        continue;
                    }
                    match self.sessions.delete_opened(member, &opened) {
                        Ok(true) => {
                            removed += 1;
                            true
                        }
                        // A newer sign-in in the slot: kept.
                        Ok(false) => continue,
                        Err(e) => {
                            failed.get_or_insert(e.to_string());
                            continue;
                        }
                    }
                }
                Err(e) => match marked {
                    None => {
                        failed.get_or_insert(e.to_string());
                        continue;
                    }
                    Some(marked) => {
                        let Some((_, marker)) = marked.iter().find(|(slot, _)| slot == member) else { continue };
                        if !self.sessions.delete_if_marker(member, marker) {
                            continue;
                        }
                        removed += 1;
                        true
                    }
                },
            };
            if gone {
                if let Err(e) = self.index.index_remove(&index, member) {
                    failed.get_or_insert(e.to_string());
                }
            }
        }
        match failed {
            Some(e) => Err(e),
            None => Ok(removed),
        }
    }

    // Whether a sign-in belongs under the index row `kind`/`value`.
    fn listed_under(login: &Login, kind: &str, value: &str) -> bool {
        match kind {
            "sub" => login.subject == value,
            "sid" => login.sid == value,
            "sub-sid" => format!("{}\n{}", login.subject, login.sid) == value,
            _ => true,
        }
    }

    fn subjects(&self, kind: &str, value: &str) -> Vec<String> {
        if value.is_empty() {
            return Vec::new();
        }
        let Ok(members) = self.index.index_members(&self.index.slot(kind, value), &self.sessions) else { return Vec::new() };
        let mut out: Vec<String> = members
            .iter()
            .filter_map(|member| self.sessions.try_peek(member).ok().flatten())
            .filter_map(|opened| Login::from_bytes(&opened.body))
            .filter(|login| Self::listed_under(login, kind, value) && !login.subject.is_empty())
            .map(|login| login.subject.clone())
            .collect();
        out.sort();
        out.dedup();
        out
    }

    fn unreadable(&self, kind: &str, value: &str) -> Option<Vec<(String, String)>> {
        if value.is_empty() {
            return Some(Vec::new());
        }
        let members = self.index.index_members(&self.index.slot(kind, value), &self.sessions).ok()?;
        Some(members.into_iter().filter(|member| self.sessions.try_peek(member).is_err()).filter_map(|member| self.sessions.marker(&member).map(|marker| (member, marker))).collect())
    }
}

impl SessionStore for EncryptedSessionStore {
    fn get(&self, session_id: &str) -> Option<Login> {
        self.get_versioned(session_id).map(|(_, login)| login)
    }

    fn set(&self, session_id: &str, login: Login) {
        // A set is a sign-in (complete_session): it gets a fresh creation
        // time, even under a session id used before. A refresh writes back
        // by compare_and_set, which keeps the sign-in's creation time.
        self.sessions.write(&self.slot(session_id), &login.to_bytes(), None);
    }

    fn remove(&self, session_id: &str) {
        self.sessions.remove(&self.slot(session_id));
    }

    fn protects_keys(&self) -> bool {
        true
    }

    fn get_versioned(&self, session_id: &str) -> Option<(u64, Login)> {
        let slot = self.slot(session_id);
        let opened = self.sessions.read(&slot)?;
        match Login::from_bytes(&opened.body) {
            Some(login) => Some((opened.version, login)),
            None => {
                self.sessions.replace(&slot, Some(opened.version), None, None);
                None
            }
        }
    }

    fn compare_and_set(&self, session_id: &str, expected: u64, next: Option<Login>) -> Option<bool> {
        let slot = self.slot(session_id);
        let Some(current) = self.sessions.peek(&slot).filter(|o| o.version == expected) else {
            return Some(false);
        };
        let body = next.map(|login| login.to_bytes());
        Some(self.sessions.replace(&slot, Some(expected), body.as_ref().map(|b| &b[..]), Some(current.created_at_ms)))
    }

    fn index_session(&self, kind: &str, value: &str, session_id: &str) -> Result<(), String> {
        if value.is_empty() {
            return Ok(());
        }
        // The member's expiry hint is the session's absolute lifetime: a
        // session cannot outlive it, so neither need its index row.
        let absolute = self.sessions.lifetimes().absolute_sec;
        let until = (absolute > 0).then(|| (SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)).saturating_add(absolute.saturating_mul(1000)));
        self.index.index_add(&self.index.slot(kind, value), &self.slot(session_id), until, &self.sessions).map_err(|e| e.to_string())
    }

    fn remove_indexed(&self, kind: &str, value: &str) -> Result<usize, String> {
        self.remove_members(kind, value, None, None)
    }

    fn remove_indexed_created_by(&self, kind: &str, value: &str, cutoff_ms: u64) -> Result<usize, String> {
        self.remove_members(kind, value, Some(cutoff_ms), None)
    }

    fn unreadable_markers(&self, kind: &str, value: &str) -> Option<Vec<(String, String)>> {
        self.unreadable(kind, value)
    }

    fn remove_indexed_past_bound(&self, kind: &str, value: &str, cutoff_ms: u64, marked: &[(String, String)]) -> Result<usize, String> {
        self.remove_members(kind, value, Some(cutoff_ms), Some(marked))
    }

    fn created_at_ms(&self, session_id: &str) -> Option<u64> {
        self.sessions.peek(&self.slot(session_id)).map(|opened| opened.created_at_ms)
    }

    fn subjects_indexed(&self, kind: &str, value: &str) -> Vec<String> {
        self.subjects(kind, value)
    }
}

/// The default session store: this process's memory, BOUNDED and SEALED.
///
/// Every entry is AES-256-GCM under a random key generated when the store is
/// built and held only in memory (`MemoryKeyProvider`); slots are HMACs of the
/// session ids. An entry lives `ttl_sec` after it was last written
/// (`complete_session`, or a refresh), and is also ended by the idle timeout
/// and absolute lifetime (`sessionIdleTimeoutSec`, `sessionAbsoluteLifetimeSec`);
/// an expired entry is never answered and is dropped when it is next read or
/// when a write needs room. Past `max_entries` a write of a NEW session drops
/// the oldest-written one, so memory is bounded whatever the application
/// forgets to remove. An application that must never lose a live session to
/// eviction bounds its own sessions below `max_entries` (and removes each one
/// it ends), or uses `EncryptedSessionStore` over a store of its own.
pub struct MemorySessionStore {
    backend: Arc<MemoryBackend>,
    sealed: EncryptedSessionStore,
}

impl fmt::Debug for MemorySessionStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemorySessionStore").field("stats", &self.stats()).finish()
    }
}

impl Default for MemorySessionStore {
    fn default() -> Self {
        Self::new(DEFAULT_SESSION_MAX_ENTRIES, DEFAULT_SESSION_TTL_SEC)
    }
}

impl MemorySessionStore {
    /// A store of at most `max_entries` sign-ins (at least 1), each kept
    /// `ttl_sec` seconds after it was last written (0: until removed or evicted),
    /// with the default idle timeout and absolute lifetime.
    pub fn new(max_entries: usize, ttl_sec: u64) -> Self {
        Self::with_lifetimes(max_entries, ttl_sec, Lifetimes::default())
    }

    /// The same with the idle timeout and absolute lifetime given (0 turns one off).
    pub fn with_lifetimes(max_entries: usize, ttl_sec: u64, lifetimes: Lifetimes) -> Self {
        let backend = Arc::new(MemoryBackend::new(max_entries, ttl_sec));
        let index = Arc::new(MemoryBackend::new(max_entries.max(1).saturating_mul(2), 0));
        let sealed = EncryptedSessionStore::with_index_backend(backend.clone(), index, Arc::new(MemoryKeyProvider::new()), lifetimes);
        Self { backend, sealed }
    }

    /// Drops every expired entry. Writes do this when they need room; an
    /// application may also call it from a timer of its own.
    pub fn purge_expired(&self) -> usize {
        self.backend.purge_expired()
    }

    /// How many sign-ins are held (expired ones not yet dropped included).
    pub fn len(&self) -> usize {
        self.backend.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn stats(&self) -> SessionStoreStats {
        let s = self.backend.stats();
        SessionStoreStats { entries: s.entries, max_entries: s.max_entries, ttl_sec: s.ttl_sec, expired: s.expired, evicted: s.evicted }
    }

    /// What the store holds, sealed, for a test that looks at it: slot to envelope.
    pub fn raw_entries(&self) -> Vec<(String, String)> {
        self.backend.slots().into_iter().filter_map(|slot| self.backend.raw(&slot).map(|raw| (slot, raw))).collect()
    }
}

impl SessionStore for MemorySessionStore {
    fn get(&self, session_id: &str) -> Option<Login> {
        self.sealed.get(session_id)
    }

    fn set(&self, session_id: &str, login: Login) {
        self.sealed.set(session_id, login)
    }

    fn remove(&self, session_id: &str) {
        self.sealed.remove(session_id)
    }

    fn protects_keys(&self) -> bool {
        true
    }

    fn get_versioned(&self, session_id: &str) -> Option<(u64, Login)> {
        self.sealed.get_versioned(session_id)
    }

    fn compare_and_set(&self, session_id: &str, expected: u64, next: Option<Login>) -> Option<bool> {
        self.sealed.compare_and_set(session_id, expected, next)
    }

    fn index_session(&self, kind: &str, value: &str, session_id: &str) -> Result<(), String> {
        self.sealed.index_session(kind, value, session_id)
    }

    fn remove_indexed(&self, kind: &str, value: &str) -> Result<usize, String> {
        self.sealed.remove_indexed(kind, value)
    }

    fn remove_indexed_created_by(&self, kind: &str, value: &str, cutoff_ms: u64) -> Result<usize, String> {
        self.sealed.remove_indexed_created_by(kind, value, cutoff_ms)
    }

    fn created_at_ms(&self, session_id: &str) -> Option<u64> {
        self.sealed.created_at_ms(session_id)
    }

    fn unreadable_markers(&self, kind: &str, value: &str) -> Option<Vec<(String, String)>> {
        self.sealed.unreadable_markers(kind, value)
    }

    fn remove_indexed_past_bound(&self, kind: &str, value: &str, cutoff_ms: u64, marked: &[(String, String)]) -> Result<usize, String> {
        self.sealed.remove_indexed_past_bound(kind, value, cutoff_ms, marked)
    }

    fn subjects_indexed(&self, kind: &str, value: &str) -> Vec<String> {
        self.sealed.subjects_indexed(kind, value)
    }
}

/// How long a refresh refused with `invalid_grant` waits for another process's
/// rotation of the same refresh token to reach the store before the session
/// is removed.
pub const REFRESH_RACE_GRACE_MS: u64 = 1_000;

/// A cached access token is used while it has more than this many seconds left.
pub const SESSION_REFRESH_MARGIN_SEC: f64 = 30.0;

#[derive(Clone, Debug, Default)]
pub struct AuthorizeOptions {
    pub redirect_uri: String,
    pub scope: String,
    pub prompt: String,
    pub login_hint: String,
    pub max_age: Option<f64>,
    pub acr_values: String,
    pub expected_sub: String,
}

#[derive(Clone, Default)]
pub struct EndSessionOptions {
    pub id_token: String,
    pub post_logout: Option<String>,
    pub state: String,
    pub logout_hint: String,
}

/// The ID token hint is redacted.
impl fmt::Debug for EndSessionOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EndSessionOptions").field("id_token", &redact(&self.id_token)).field("post_logout", &self.post_logout).field("state", &self.state).field("logout_hint", &self.logout_hint).finish()
    }
}

#[derive(Clone, Default)]
pub struct Access {
    pub access_token: String,
    pub token_type: String,
    pub expires_at: Option<f64>,
    pub scope: String,
}

/// The access token is redacted.
impl fmt::Debug for Access {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Access").field("access_token", &redact(&self.access_token)).field("token_type", &self.token_type).field("expires_at", &self.expires_at).field("scope", &self.scope).finish()
    }
}

/// A session's refresh lock and its generation (see `RelyingParty::session_slots`).
#[derive(Default)]
struct SessionSlot {
    refresh: Mutex<()>,
    generation: Mutex<u64>,
}

struct TokenResponse {
    access_token: String,
    token_type: String,
    id_token: String,
    refresh_token: String,
    expires_in: Option<f64>,
    scope: String,
}

/// Who a form is sent as: the client's settings and key, and the issuer of the
/// authorization server it authenticates at (`private_key_jwt`'s `aud`).
pub(crate) struct FormClient<'a> {
    pub(crate) config: &'a JsonMap,
    pub(crate) key: Option<&'a ClientKey>,
    pub(crate) audience: &'a str,
}

/// What a token endpoint answered when it issued nothing.
pub(crate) struct Refusal {
    pub(crate) error: OidcError,
    /// The error document (`interval`, `acr_values`, `error_uri`, ...).
    pub(crate) document: JsonMap,
    /// The HTTP status; 0 when there was no answer.
    pub(crate) status: u16,
    pub(crate) retry_after_sec: Option<u64>,
}

impl From<OidcError> for Refusal {
    fn from(error: OidcError) -> Self {
        Self { error, document: JsonMap::new(), status: 0, retry_after_sec: None }
    }
}

/// The token type an access token must have come with.
pub(crate) fn check_token_type(token_type: &str, proof_sent: bool) -> Result<(), OidcError> {
    // RFC 9449 section 5: a proof was sent, so the token must be DPoP-bound; none was
    // sent, so it must be a Bearer token.
    if proof_sent && !token_type.eq_ignore_ascii_case("dpop") {
        return Err(OidcError::new("protocol", format!("this client sent a DPoP proof and the provider returned token_type {token_type}, not DPoP")));
    }
    if !proof_sent && token_type.eq_ignore_ascii_case("dpop") {
        return Err(OidcError::new("protocol", "the provider returned a DPoP token; this client sent no DPoP proof and asked for a Bearer token"));
    }
    if !proof_sent && !token_type.eq_ignore_ascii_case("bearer") {
        return Err(OidcError::new("protocol", format!("the token response token_type is {token_type}")));
    }
    Ok(())
}

/// A confidential OpenID Connect client.
pub struct RelyingParty {
    config: JsonMap,
    metadata: JsonMap,
    key: Option<ClientKey>,
    algs: Vec<String>,
    /// Private JWKs that open JWE ID Tokens and UserInfo (`decryptionKeys`).
    decryption_keys: Vec<JsonMap>,
    /// `allowCbcJwe`: AxxxCBC-HSyyy content encryption accepted.
    allow_cbc_jwe: bool,
    dpop: Option<Dpop>,
    require_typ_at_hash: bool,
    /// The provider's keys and the generation they were fetched in (a
    /// refetch after a signature failure is single-flight: a caller that
    /// waited while another refetched uses that answer).
    jwks: Mutex<Option<(u64, Vec<JsonMap>)>>,
    jwks_flight: Mutex<u64>,
    used_codes: Mutex<HashMap<String, f64>>,
    cc: Mutex<Option<(String, Access, f64)>>,
    /// Held while one client-credentials token is fetched, so concurrent
    /// callers wait for it rather than each asking the token endpoint.
    cc_flight: Mutex<()>,
    sessions: RwLock<Arc<dyn SessionStore>>,
    /// One slot per session with a refresh in flight (or waiting): its own
    /// refresh lock, so one person's refresh never waits on another's, and a
    /// generation that `remove_session` (and every write of a new sign-in
    /// under the id) bumps, so a refresh that finishes after the session
    /// ended writes nothing back. Removed once nobody holds it.
    session_slots: Mutex<HashMap<String, Arc<SessionSlot>>>,
    /// Set once the application's store has been warned about (it is not encrypted).
    plain_store_warned: AtomicBool,
    #[cfg(feature = "pep")]
    pep: Option<Arc<crate::pep::Pep>>,
}

impl RelyingParty {
    pub fn config(&self) -> &JsonMap {
        &self.config
    }

    pub fn metadata(&self) -> &JsonMap {
        &self.metadata
    }

    pub fn tls_ca(&self) -> Option<&str> {
        self.config.get("tlsCa").and_then(|v| v.as_str()).filter(|v| !v.is_empty())
    }

    pub fn from_file(path: &str) -> Result<Self, OidcError> {
        Self::create(read_config_file(path)?)
    }

    /// Builds a relying party from a configuration object. The defaults and the redirect
    /// URI rule apply here exactly as they do to `from_file` (`apply_defaults`).
    pub fn create(config: JsonMap) -> Result<Self, OidcError> {
        let mut config = config;
        apply_defaults(&mut config)?;
        let method = map_str(&config, "tokenEndpointAuthMethod");
        if method == "private_key_jwt" && map_str(&config, "privateKeyPem").is_empty() {
            return Err(OidcError::new("config", "private_key_jwt needs a private key"));
        }
        if method != "private_key_jwt" && map_str(&config, "clientSecret").is_empty() {
            return Err(OidcError::new("config", format!("{method} needs a client secret")));
        }
        let allow = config.get("allowInsecure").is_some_and(is_exact_true);
        if !allow {
            let issuer = map_str(&config, "issuer");
            // Fails closed: scheme_of is empty for an http(s) URL that
            // src/http_url.rs refuses, so only an https issuer passes.
            if !issuer.is_empty() && scheme_of(&issuer) != "https" {
                return Err(OidcError::new("config", "issuer must use https (set allowInsecure for a development provider)"));
            }
        }
        let metadata = if let Some(metadata) = config.get("metadata").and_then(as_map) {
            metadata.clone()
        } else {
            let metadata_url = map_str(&config, "metadataUrl");
            if metadata_url.is_empty() {
                return Err(OidcError::new("config", "metadataUrl or metadata is required"));
            }
            if !allow && scheme_of(&metadata_url) != "https" {
                return Err(OidcError::new("config", "metadataUrl must use https (set allowInsecure for a development provider)"));
            }
            discover_provider(&metadata_url, config.get("tlsCa").and_then(|v| v.as_str()))?
        };
        if !allow {
            for (name, value) in &metadata {
                if let Some(text) = value.as_str() {
                    // The scheme as written, in any case: HTTP:// is plain http too.
                    let plain = crate::http_url::scheme_of(text).is_some_and(|scheme| scheme == "http");
                    if plain && (name.ends_with("endpoint") || name == "jwks_uri" || name == "issuer") {
                        return Err(OidcError::new("discovery", format!("{name} must use https: {text}")));
                    }
                }
            }
        }
        if let Some(methods) = metadata.get("token_endpoint_auth_methods_supported").and_then(as_string_list) {
            if !methods.is_empty() && !contains_str(&methods, &method) {
                return Err(OidcError::new("discovery", format!("the provider does not advertise {method}")));
            }
        }
        if let Some(challenges) = metadata.get("code_challenge_methods_supported").and_then(as_string_list) {
            if !challenges.is_empty() && !contains_str(&challenges, "S256") {
                return Err(OidcError::new("discovery", "the provider does not advertise PKCE S256"));
            }
        }
        let key = if map_str(&config, "privateKeyPem").is_empty() {
            None
        } else {
            let named = map_str(&config, "privateKeyAlg");
            let (key, kid) = load_private_key(&map_str(&config, "privateKeyPem"), &named)?;
            let alg = if named.is_empty() { key.default_alg().to_string() } else { named };
            // The provider's advertised list, when it has one, must name the algorithm.
            if let Some(list) = metadata.get("token_endpoint_auth_signing_alg_values_supported").and_then(as_string_list) {
                if method == "private_key_jwt" && !list.is_empty() && !contains_str(&list, &alg) {
                    return Err(OidcError::new("discovery", format!("the provider does not advertise {alg} in token_endpoint_auth_signing_alg_values_supported ({})", list.join(", "))));
                }
            }
            Some(ClientKey { key, alg, kid })
        };
        let decryption_keys = crate::config::decryption_keys(config.get("decryptionKeys"))?;
        let allow_cbc_jwe = match config.get("allowCbcJwe") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(flag)) => *flag,
            Some(_) => return Err(OidcError::new("config", "allowCbcJwe must be true or false")),
        };
        let pinned = map_str(&config, "idTokenSignedResponseAlg");
        let allowed = string_list(config.get("idTokenSigningAlgs").unwrap_or(&Value::Null));
        let advertised = as_string_list(metadata.get("id_token_signing_alg_values_supported").unwrap_or(&Value::Null)).unwrap_or_default();
        let algs = id_token_algorithms(&advertised, &pinned, &allowed)?;
        let par_mode = map_str(&config, "par");
        let par_endpoint = map_str(&metadata, "pushed_authorization_request_endpoint");
        let par_required = metadata.get("require_pushed_authorization_requests").is_some_and(is_exact_true);
        if par_required && par_mode == "never" {
            return Err(OidcError::new("config", "par is never, and the provider requires pushed authorization requests"));
        }
        if par_endpoint.is_empty() && par_mode == "always" {
            return Err(OidcError::new("discovery", "par is always, and the provider has no pushed authorization endpoint"));
        }
        if par_endpoint.is_empty() && par_required {
            return Err(OidcError::new("discovery", "the provider requires pushed authorization requests and has no pushed authorization endpoint"));
        }
        let dpop = Self::dpop_key(&config, &metadata)?;
        #[cfg(feature = "pep")]
        let pep = crate::pep::build(&config, &metadata, key.as_ref().map(|k| &k.key), dpop.as_ref())?;
        #[cfg(not(feature = "pep"))]
        if config.get("pep").is_some_and(|v| !v.is_null()) {
            return Err(OidcError::new("config", "pep is configured, and this build has no embedded PEP (the oidc-caep-risc `pep` feature)"));
        }
        // Registration and (in local mode) the first pull, then the PEP's own
        // thread. An unreachable service is retried there, and decisions are
        // Unavailable until then.
        #[cfg(feature = "pep")]
        if let Some(pep) = &pep {
            pep.start().map_err(|e| OidcError::new("config", e.message))?;
        }
        let require_typ_at_hash = !matches!(config.get("requireIdTokenTypAndAtHash"), Some(Value::Bool(false)));
        let sessions: Arc<dyn SessionStore> = Arc::new(MemorySessionStore::with_lifetimes(
            config.get("sessionMaxEntries").and_then(|v| v.as_u64()).map_or(DEFAULT_SESSION_MAX_ENTRIES, |n| n as usize),
            config.get("sessionTtlSec").and_then(|v| v.as_u64()).unwrap_or(DEFAULT_SESSION_TTL_SEC),
            session_lifetimes(&config),
        ));
        Ok(Self {
            config,
            metadata,
            key,
            algs,
            decryption_keys,
            allow_cbc_jwe,
            dpop,
            require_typ_at_hash,
            jwks: Mutex::new(None),
            jwks_flight: Mutex::new(0),
            used_codes: Mutex::new(HashMap::new()),
            cc: Mutex::new(None),
            cc_flight: Mutex::new(()),
            sessions: RwLock::new(sessions),
            session_slots: Mutex::new(HashMap::new()),
            plain_store_warned: AtomicBool::new(false),
            #[cfg(feature = "pep")]
            pep,
        })
    }

    /// `dpop`: `auto` uses DPoP when the provider advertises the proof
    /// algorithm in `dpop_signing_alg_values_supported`, `always` requires
    /// that, `never` sends no proofs. The algorithm is `dpopAlg`, else the
    /// `dpopKey`'s own (RS256 for RSA), else ES256 for a generated key.
    fn dpop_key(config: &JsonMap, metadata: &JsonMap) -> Result<Option<Dpop>, OidcError> {
        let mode = map_str(config, "dpop");
        let pem = map_str(config, "dpopKey");
        let alg = map_str(config, "dpopAlg");
        if !alg.is_empty() && !crate::sigsign::SIGNING_ALGORITHMS.contains(&alg.as_str()) {
            return Err(OidcError::new("config", format!("dpopAlg {alg} is not an algorithm this library signs with")));
        }
        let named = if pem.is_empty() { None } else { Some(Dpop::from_text(&pem, &alg)?) };
        if mode == "never" {
            return Ok(None);
        }
        let want = match &named {
            Some(dpop) => dpop.alg().to_string(),
            None if alg.is_empty() => DPOP_ALG.to_string(),
            None => alg.clone(),
        };
        let advertised = metadata.get("dpop_signing_alg_values_supported").and_then(as_string_list);
        let listed = advertised.as_ref().is_some_and(|list| contains_str(list, &want));
        if mode == "always" && advertised.is_none() {
            return Err(OidcError::new("discovery", "dpop is always, and the provider does not advertise dpop_signing_alg_values_supported"));
        }
        if mode == "always" && !listed {
            return Err(OidcError::new("discovery", format!("dpop is always, and the provider does not advertise {want} for DPoP")));
        }
        if !listed {
            return Ok(None);
        }
        match named {
            Some(dpop) => Ok(Some(dpop)),
            None => Ok(Some(Dpop::generate_for(&want)?)),
        }
    }

    /// The public JWK Set of the `private_key_jwt` key (`use: sig`, its `alg`,
    /// and `kid` when the key has one), for registering the client.
    pub fn client_jwks(&self) -> Value {
        let keys: Vec<Value> = self.key.iter().map(|client| {
            let mut jwk = client.key.public_jwk();
            jwk.insert("use".into(), Value::String("sig".into()));
            jwk.insert("alg".into(), Value::String(client.alg.clone()));
            if let Some(kid) = &client.kid {
                jwk.insert("kid".into(), Value::String(kid.clone()));
            }
            Value::Object(jwk)
        }).collect();
        serde_json::json!({ "keys": keys })
    }

    /// The public JWK Set of the decryption keys (`decryptionKeys`), for the
    /// client's `jwks` / `jwks_uri` at the provider.
    pub fn encryption_jwks(&self) -> Value {
        let keys: Vec<Value> = self.decryption_keys.iter().map(|k| Value::Object(jwe::public_jwk(k))).collect();
        serde_json::json!({ "keys": keys })
    }

    /// Opens a JWE (an encrypted ID Token or UserInfo response) and returns
    /// the signed JWT inside. A token that is not a JWE is returned as it is.
    pub(crate) fn open_nested(&self, token: &str) -> Result<String, OidcError> {
        if !jwe::is_compact_jwe(token) {
            return Ok(token.to_string());
        }
        if self.decryption_keys.is_empty() {
            return Err(OidcError::new("validation", "the token is encrypted (JWE), and this client has no decryptionKeys"));
        }
        let (_, plain) = jwe::decrypt(token, &self.decryption_keys, self.allow_cbc_jwe).map_err(|err| OidcError::new("validation", err.0))?;
        let inner = String::from_utf8(plain).map_err(|_| OidcError::new("validation", "the decrypted token is not a signed JWT; an unsigned (encrypted-only) token is refused"))?;
        let inner = inner.trim().to_string();
        let parts: Vec<&str> = inner.split('.').collect();
        let jws = parts.len() == 3
            && parts[..2].iter().all(|p| !p.is_empty())
            && parts.iter().all(|p| p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
            && crate::b64::b64url_decode(parts[0], "header").ok().and_then(|h| serde_json::from_slice::<Value>(&h).ok()).is_some_and(|h| h.get("alg").is_some());
        if !jws {
            return Err(OidcError::new("validation", "the decrypted token is not a signed JWT; an unsigned (encrypted-only) token is refused"));
        }
        Ok(inner)
    }

    /// The embedded PEP, when the configuration has a `pep` section.
    #[cfg(feature = "pep")]
    pub fn pep(&self) -> Option<&Arc<crate::pep::Pep>> {
        self.pep.as_ref()
    }

    /// Decides one access for a sign-in with the embedded PEP. With no `pep`
    /// section the answer is `Unavailable`: nothing here permits by default.
    ///
    /// Blocking: in `central` mode (and while a `local` PEP has no policy yet)
    /// this is an HTTP call to the service on the caller's thread, bounded by
    /// the PEP's timeout. Safe to call from many request threads at once; on
    /// a tokio runtime use `decide_async` (features `tokio` and `pep`).
    #[cfg(feature = "pep")]
    pub fn decide(&self, login: &Login, access: &crate::pep::Access) -> crate::pep::Decision {
        match &self.pep {
            Some(pep) => pep.decide(&crate::pep::subject_of(login), access),
            None => crate::pep::Decision::Unavailable { why: "no pep section is configured".into() },
        }
    }

    /// `decide` for the sign-in kept under `session_id`. A session that ended
    /// (signed out, expired, or ended by a CAEP `session-revoked`) has no
    /// subject, and is denied without asking.
    #[cfg(feature = "pep")]
    pub fn decide_session(&self, session_id: &str, access: &crate::pep::Access) -> crate::pep::Decision {
        match self.session(session_id) {
            Some(login) => self.decide(&login, access),
            None => crate::pep::Decision::Deny { why: "no signed-in session".into() },
        }
    }

    /// True when this relying party sends DPoP proofs.
    pub fn uses_dpop(&self) -> bool {
        self.dpop.is_some()
    }

    /// The DPoP proof algorithm, when DPoP is in use.
    pub fn dpop_alg(&self) -> Option<&'static str> {
        self.dpop.as_ref().map(Dpop::alg)
    }

    /// The DPoP key's JWK thumbprint (`dpop_jkt`), when DPoP is in use.
    pub fn dpop_jkt(&self) -> Option<String> {
        self.dpop.as_ref().map(|d| d.jkt().to_string())
    }

    /// The ID token algorithms this relying party accepts.
    pub fn id_token_algs(&self) -> &[String] {
        &self.algs
    }

    /// Replaces the session store (`MemorySessionStore` by default). A store
    /// of the application's own that does not `protects_keys` is handed the
    /// SHA-256 slot of each session id, and its entries are not encrypted:
    /// this says so once on standard error. `EncryptedSessionStore` over the
    /// same storage (a `CacheBackend`) with a `CacheKeyProvider` seals them.
    pub fn set_session_store(&self, store: Arc<dyn SessionStore>) {
        if !store.protects_keys() {
            warn_once(&self.plain_store_warned, "oidc-caep-risc: the session store given to set_session_store does not encrypt its entries; wrap its storage in EncryptedSessionStore with a CacheKeyProvider (see docs/token-cache.md)");
        }
        *self.sessions.write().unwrap_or_else(|e| e.into_inner()) = store;
    }

    fn store(&self) -> Arc<dyn SessionStore> {
        Arc::clone(&self.sessions.read().unwrap_or_else(|e| e.into_inner()))
    }

    /// The key a session id is kept under in `store`: the id itself for a
    /// store that hashes it, its SHA-256 slot otherwise.
    fn store_key(store: &dyn SessionStore, session_id: &str) -> String {
        if store.protects_keys() {
            session_id.to_string()
        } else {
            sha256_slot(SESSION_NAMESPACE, "session", session_id)
        }
    }

    /// The key an application's own store (one that does not `protects_keys`)
    /// holds a session under: `token_cache::sha256_slot` of the id.
    pub fn session_store_key(&self, session_id: &str) -> String {
        Self::store_key(self.store().as_ref(), session_id)
    }

    /// Removes every cached session of a person (the ID token's `sub`) in the
    /// store, which every process sharing it sees; answers how many. A store
    /// of the application's own without the indexes removes nothing here
    /// (the Shared Signals receiver still removes the sessions it tracked).
    /// The removals of a retried Shared Signals event: with `cutoff_ms`,
    /// only sessions signed in at or before it (an unknown sign-in time
    /// counts as covered). `kind` is `sub`, `sid` or `sub-sid`.
    pub(crate) fn remove_indexed_created_by(&self, kind: &str, value: &str, cutoff_ms: Option<u64>) -> Result<usize, String> {
        match cutoff_ms {
            Some(cutoff) => self.store().remove_indexed_created_by(kind, value, cutoff),
            None => self.store().remove_indexed(kind, value),
        }
    }

    /// The absolute session lifetime this relying party configures, in ms;
    /// with it off (0), the default (30 days), which still bounds how long a
    /// retried removal can matter.
    pub(crate) fn absolute_lifetime_ms(&self) -> u64 {
        match session_lifetimes(&self.config).absolute_sec {
            0 => crate::token_cache::DEFAULT_ABSOLUTE_LIFETIME_SEC.saturating_mul(1000),
            sec => sec.saturating_mul(1000),
        }
    }

    /// The subjects of the sessions the store lists under a provider session
    /// (`sid`), from every process sharing it.
    pub(crate) fn subjects_with_sid(&self, sid: &str) -> Vec<String> {
        self.store().subjects_indexed("sid", sid)
    }

    /// The entries under `kind`/`value` this process cannot open, with their
    /// sign-in markers (captured at a removal's first failure).
    pub(crate) fn unreadable_markers(&self, kind: &str, value: &str) -> Option<Vec<(String, String)>> {
        self.store().unreadable_markers(kind, value)
    }

    /// A removal past the redelivery bound (`SessionStore::remove_indexed_past_bound`).
    pub(crate) fn remove_indexed_past_bound(&self, kind: &str, value: &str, cutoff_ms: u64, marked: &[(String, String)]) -> Result<usize, String> {
        self.store().remove_indexed_past_bound(kind, value, cutoff_ms, marked)
    }

    /// `remove_session` for a retried event: a session signed in after
    /// `cutoff_ms` is kept; one with an unknown sign-in time is removed.
    /// Answers whether it removed it.
    pub(crate) fn remove_session_created_by(&self, session_id: &str, cutoff_ms: Option<u64>) -> bool {
        if let Some(cutoff) = cutoff_ms {
            let store = self.store();
            if store.created_at_ms(&Self::store_key(store.as_ref(), session_id)).is_some_and(|at| at > cutoff) {
                return false;
            }
        }
        self.remove_session(session_id);
        true
    }

    /// An error (a store or key error) means some may remain.
    pub fn remove_sessions_of_subject(&self, sub: &str) -> Result<usize, String> {
        self.store().remove_indexed("sub", sub)
    }

    /// Removes every cached session the provider's session `sid` covers, as
    /// `remove_sessions_of_subject` does.
    pub fn remove_sessions_of_sid(&self, sid: &str) -> Result<usize, String> {
        self.store().remove_indexed("sid", sid)
    }

    /// Removes the cached sessions of a person's provider session `sid` (and
    /// no session of anybody else carrying the same `sid`).
    pub fn remove_sessions_of_subject_sid(&self, sub: &str, sid: &str) -> Result<usize, String> {
        self.store().remove_indexed("sub-sid", &format!("{sub}\n{sid}"))
    }

    pub fn authorize(&self) -> Result<Transaction, OidcError> {
        self.authorize_options(AuthorizeOptions::default())
    }

    pub fn authorize_options(&self, opts: AuthorizeOptions) -> Result<Transaction, OidcError> {
        let redirect_uri = if opts.redirect_uri.is_empty() {
            map_str(&self.config, "redirectUri")
        } else {
            check_redirect(&opts.redirect_uri, "redirect_uri")?
        };
        let acr_values = if opts.acr_values.is_empty() { map_str(&self.config, "acrValues") } else { opts.acr_values.split_whitespace().collect::<Vec<_>>().join(" ") };
        let scope = if opts.scope.is_empty() { map_str(&self.config, "scopes") } else { opts.scope };
        let state = random_token();
        let nonce = random_token();
        let verifier = random_token();
        let mut params = HashMap::new();
        params.insert("response_type".into(), "code".into());
        params.insert("client_id".into(), map_str(&self.config, "clientId"));
        params.insert("redirect_uri".into(), redirect_uri.clone());
        params.insert("scope".into(), scope);
        params.insert("state".into(), state.clone());
        params.insert("nonce".into(), nonce.clone());
        params.insert("code_challenge".into(), code_challenge_s256(&verifier));
        params.insert("code_challenge_method".into(), "S256".into());
        let mut order = vec!["response_type", "client_id", "redirect_uri", "scope", "state", "nonce", "code_challenge", "code_challenge_method"].into_iter().map(str::to_string).collect::<Vec<_>>();
        if !opts.prompt.is_empty() {
            params.insert("prompt".into(), opts.prompt);
            order.push("prompt".into());
        }
        if !opts.login_hint.is_empty() {
            params.insert("login_hint".into(), opts.login_hint);
            order.push("login_hint".into());
        }
        if let Some(max_age) = opts.max_age {
            params.insert("max_age".into(), trim_float(max_age));
            order.push("max_age".into());
        }
        if !acr_values.is_empty() {
            params.insert("acr_values".into(), acr_values.clone());
            order.push("acr_values".into());
        }
        let resource = map_str(&self.config, "resource");
        if !resource.is_empty() {
            params.insert("resource".into(), resource);
            order.push("resource".into());
        }
        if let Some(dpop) = &self.dpop {
            params.insert("dpop_jkt".into(), dpop.jkt().to_string());
            order.push("dpop_jkt".into());
        }
        let mut txn = Transaction { state, nonce, code_verifier: verifier, redirect_uri, url: String::new(), max_age: opts.max_age, expected_sub: opts.expected_sub, acr_values };
        let par_endpoint = map_str(&self.metadata, "pushed_authorization_request_endpoint");
        let mode = map_str(&self.config, "par");
        let required = self.metadata.get("require_pushed_authorization_requests").is_some_and(is_exact_true);
        let use_par = mode == "always" || (mode == "auto" && (required || !par_endpoint.is_empty()));
        if required && mode == "never" {
            return Err(OidcError::new("config", "par is never, and the provider requires pushed authorization requests"));
        }
        if mode == "always" && par_endpoint.is_empty() {
            return Err(OidcError::new("discovery", "par is always, and the provider has no pushed authorization endpoint"));
        }
        if use_par && !par_endpoint.is_empty() {
            let (pushed, _) = self.post_form(&par_endpoint, params, order)?;
            let request_uri = pushed.get("request_uri").and_then(|v| v.as_str()).unwrap_or("").to_string();
            if request_uri.is_empty() {
                return Err(OidcError::new("protocol", "the pushed authorization response has no request_uri"));
            }
            let mut q = HashMap::new();
            q.insert("client_id".into(), map_str(&self.config, "clientId"));
            q.insert("request_uri".into(), request_uri);
            txn.url = with_query(&map_str(&self.metadata, "authorization_endpoint"), &q, &["client_id".into(), "request_uri".into()]);
            return Ok(txn);
        }
        txn.url = with_query(&map_str(&self.metadata, "authorization_endpoint"), &params, &order);
        Ok(txn)
    }

    pub fn complete(&self, query: &HashMap<String, String>, txn: &Transaction) -> Result<Login, OidcError> {
        for name in FRONT {
            if query.contains_key(*name) {
                return Err(OidcError::new("validation", format!("{name} was returned on the redirect, and a code-flow client refuses it")));
            }
        }
        if let Some(error) = query.get("error").filter(|v| !v.is_empty()) {
            let mut message = error.clone();
            if let Some(desc) = query.get("error_description").filter(|v| !v.is_empty()) {
                message = format!("{error}: {desc}");
            }
            return Err(OidcError::oauth("protocol", message, error));
        }
        let state = query.get("state").map(String::as_str).unwrap_or("");
        if txn.state.is_empty() || !crate::idtoken::same_text(state, &txn.state) {
            return Err(OidcError::new("validation", "the callback state does not match this sign-in"));
        }
        if let Some(iss) = query.get("iss") {
            if iss != &map_str(&self.metadata, "issuer") {
                return Err(OidcError::new("validation", format!("iss mismatch in the callback: {iss}")));
            }
        } else if self.metadata.get("authorization_response_iss_parameter_supported").is_some_and(is_exact_true) {
            return Err(OidcError::new("validation", "iss is missing from the callback, and the provider requires it"));
        }
        let code = query.get("code").cloned().unwrap_or_default();
        if code.is_empty() {
            return Err(OidcError::new("validation", "the callback has no code"));
        }
        self.remember_code(&code)?;
        let mut body = HashMap::new();
        body.insert("grant_type".into(), "authorization_code".into());
        body.insert("code".into(), code.clone());
        body.insert("redirect_uri".into(), txn.redirect_uri.clone());
        body.insert("code_verifier".into(), txn.code_verifier.clone());
        let tokens = self.token(body, vec!["grant_type".into(), "code".into(), "redirect_uri".into(), "code_verifier".into()])?;
        if tokens.id_token.is_empty() {
            return Err(OidcError::new("protocol", "the token response has no id_token"));
        }
        let mut extra = TokenChecks::default();
        extra.nonce = Some(txn.nonce.clone());
        extra.access_token = tokens.access_token.clone();
        extra.code = code;
        extra.max_age = txn.max_age;
        extra.require_typ = self.require_typ_at_hash;
        extra.require_at_hash = self.require_typ_at_hash;
        extra.acr_values = txn.acr_values.split_whitespace().map(str::to_string).collect();
        let claims = self.id_token(&tokens.id_token, extra)?;
        if !txn.expected_sub.is_empty() && map_str(&claims, "sub") != txn.expected_sub {
            return Err(OidcError::new("validation", "the provider signed in a different account from the one requested"));
        }
        Ok(login_from(tokens, claims))
    }

    pub fn refresh(&self, refresh_token: &str, scope: &str, previous: Option<&Login>) -> Result<Login, OidcError> {
        if refresh_token.is_empty() {
            return Err(OidcError::new("protocol", "there is no refresh token"));
        }
        let mut body = HashMap::new();
        body.insert("grant_type".into(), "refresh_token".into());
        body.insert("refresh_token".into(), refresh_token.to_string());
        let mut order = vec!["grant_type".into(), "refresh_token".into()];
        if !scope.is_empty() {
            body.insert("scope".into(), scope.to_string());
            order.push("scope".into());
        }
        let mut tokens = self.token(body, order)?;
        let mut claims = previous.map(|login| login.claims.clone());
        let mut id_token = tokens.id_token.clone();
        if previous.is_some() && id_token.is_empty() {
            id_token = previous.unwrap().id_token.clone();
        }
        if !tokens.id_token.is_empty() {
            let previous = previous.ok_or_else(|| OidcError::new("validation", "the refresh returned an ID token and there is no previous sign-in to check it against"))?;
            let mut extra = TokenChecks::default();
            extra.access_token = tokens.access_token.clone();
            extra.previous_sub = Some(previous.subject.clone());
            extra.require_typ = self.require_typ_at_hash;
            extra.require_at_hash = self.require_typ_at_hash;
            claims = Some(self.id_token(&tokens.id_token, extra)?);
            id_token = tokens.id_token.clone();
        }
        if claims.is_none() || id_token.is_empty() {
            return Err(OidcError::new("protocol", "the refresh returned no ID token and no previous sign-in was given"));
        }
        if tokens.refresh_token.is_empty() {
            tokens.refresh_token = refresh_token.to_string();
        }
        tokens.id_token = id_token;
        Ok(login_from(tokens, claims.unwrap()))
    }

    pub fn client_credentials(&self, scope: &str) -> Result<Access, OidcError> {
        let scope = if scope.is_empty() { "ssf.manage" } else { scope };
        let cached = || {
            let now = now_sec();
            self.cc.lock().unwrap_or_else(|e| e.into_inner()).as_ref().filter(|(saved, _, until)| saved == scope && *until > now).map(|(_, token, _)| token.clone())
        };
        if let Some(token) = cached() {
            return Ok(token);
        }
        // Single-flight: one caller asks the token endpoint, and the others
        // wait here and take its token from the cache.
        let _flight = self.cc_flight.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(token) = cached() {
            return Ok(token);
        }
        let now = now_sec();
        let mut body = HashMap::new();
        body.insert("grant_type".into(), "client_credentials".into());
        body.insert("scope".into(), scope.to_string());
        let tokens = self.token(body, vec!["grant_type".into(), "scope".into()])?;
        let token = access_from(&tokens);
        let until = token.expires_at.map(|at| at - 30.0).unwrap_or(now + 60.0);
        *self.cc.lock().unwrap_or_else(|e| e.into_inner()) = Some((scope.to_string(), token.clone(), until));
        Ok(token)
    }

    /// UserInfo with an access token of `token_type` (`Bearer`, or `DPoP` with a proof).
    pub fn userinfo(&self, access_token: &str, token_type: &str, expected_sub: &str) -> Result<JsonMap, OidcError> {
        if expected_sub.is_empty() {
            return Err(OidcError::new("validation", "userinfo needs the subject to check the response against"));
        }
        let endpoint = map_str(&self.metadata, "userinfo_endpoint");
        if endpoint.is_empty() {
            return Err(OidcError::new("discovery", "the provider has no userinfo_endpoint"));
        }
        let accept = [("accept".to_string(), "application/json, application/jwt".to_string())];
        let answer = self.send_resource("GET", &endpoint, access_token, token_type, &accept, None, self.tls_ca(), "protocol")?;
        if answer.status == 401 {
            return Err(OidcError::oauth("protocol", "userinfo refused the access token", "invalid_token"));
        }
        if answer.status != 200 {
            return Err(OidcError::new("protocol", format!("userinfo answered {}", answer.status)));
        }
        if answer.content_type.contains("application/jwt") {
            return self.id_token(answer.body.trim(), TokenChecks { algorithms: self.algs.clone(), ..TokenChecks::default() });
        }
        let body: Value = serde_json::from_str(&answer.body).map_err(|err| OidcError::new("protocol", format!("userinfo did not answer JSON: {err}")))?;
        let claims = as_map(&body).cloned().ok_or_else(|| OidcError::new("validation", "userinfo did not answer a JSON object"))?;
        if map_str(&claims, "sub") != expected_sub {
            return Err(OidcError::new("validation", "userinfo sub does not match the ID token sub"));
        }
        Ok(claims)
    }

    pub fn end_session_url(&self, opts: EndSessionOptions) -> String {
        let endpoint = map_str(&self.metadata, "end_session_endpoint");
        if endpoint.is_empty() {
            return String::new();
        }
        let redirect = opts.post_logout.unwrap_or_else(|| map_str(&self.config, "postLogoutRedirectUri"));
        let mut query = HashMap::new();
        let mut order = Vec::new();
        if !opts.id_token.is_empty() {
            query.insert("id_token_hint".into(), opts.id_token);
            order.push("id_token_hint".into());
        }
        if !redirect.is_empty() {
            query.insert("post_logout_redirect_uri".into(), redirect);
            order.push("post_logout_redirect_uri".into());
        }
        query.insert("client_id".into(), map_str(&self.config, "clientId"));
        order.push("client_id".into());
        if !opts.logout_hint.is_empty() {
            query.insert("logout_hint".into(), opts.logout_hint);
            order.push("logout_hint".into());
        }
        if !opts.state.is_empty() {
            query.insert("state".into(), opts.state);
            order.push("state".into());
        }
        with_query(&endpoint, &query, &order)
    }

    fn id_token(&self, token: &str, mut extra: TokenChecks) -> Result<JsonMap, OidcError> {
        let opened = self.open_nested(token)?;
        let token = opened.as_str();
        extra.issuer = map_str(&self.metadata, "issuer");
        extra.client_id = map_str(&self.config, "clientId");
        if extra.algorithms.is_empty() {
            extra.algorithms = self.algs.clone();
        }
        if let Some(tol) = self.config.get("clockToleranceSec").and_then(as_f64) {
            extra.clock_tolerance_sec = tol;
        }
        if let Some(age) = self.config.get("maxIdTokenAgeSec").and_then(as_f64) {
            extra.max_id_token_age_sec = Some(age);
        }
        if extra.client_secret.is_empty() {
            extra.client_secret = map_str(&self.config, "clientSecret");
        }
        let mut seen = 0;
        if let Ok((generation, keys)) = self.keys() {
            seen = generation;
            extra.jwks = keys;
        }
        match validate_id_token(token, &extra) {
            Ok(claims) => Ok(claims),
            Err(err) if err.code == "signature" => {
                match self.refetch_keys(seen) {
                    Ok((_, keys)) => {
                        extra.jwks = keys;
                        validate_id_token(token, &extra)
                    }
                    Err(_) => Err(err),
                }
            }
            Err(err) => Err(err),
        }
    }

    /// The cached keys and their generation, fetched (single-flight) when
    /// there are none.
    fn keys(&self) -> Result<(u64, Vec<JsonMap>), OidcError> {
        if let Some(cached) = self.jwks.lock().unwrap_or_else(|e| e.into_inner()).clone() {
            return Ok(cached);
        }
        self.refetch_keys(0)
    }

    /// Fetches the keys again, unless another caller fetched a newer
    /// generation than `seen` while this one waited for the flight: then
    /// that answer is used, and the provider is asked once for all of them.
    fn refetch_keys(&self, seen: u64) -> Result<(u64, Vec<JsonMap>), OidcError> {
        let mut generation = self.jwks_flight.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(cached) = self.jwks.lock().unwrap_or_else(|e| e.into_inner()).clone() {
            if cached.0 > seen {
                return Ok(cached);
            }
        }
        let fetched = crate::idtoken::fetch_jwks(&map_str(&self.metadata, "jwks_uri"), self.tls_ca())?;
        *generation += 1;
        let cached = (*generation, fetched);
        *self.jwks.lock().unwrap_or_else(|e| e.into_inner()) = Some(cached.clone());
        Ok(cached)
    }

    fn token(&self, body: HashMap<String, String>, order: Vec<String>) -> Result<TokenResponse, OidcError> {
        let (parsed, proof_sent) = self.post_form(&map_str(&self.metadata, "token_endpoint"), body, order)?;
        let access = parsed.get("access_token").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let token_type = parsed.get("token_type").and_then(|v| v.as_str()).unwrap_or("").to_string();
        if access.is_empty() {
            return Err(OidcError::new("protocol", "the token response has no access_token"));
        }
        if token_type.is_empty() {
            return Err(OidcError::new("protocol", "the token response has no token_type"));
        }
        check_token_type(&token_type, proof_sent)?;
        Ok(TokenResponse {
            access_token: access,
            token_type,
            id_token: parsed.get("id_token").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            refresh_token: parsed.get("refresh_token").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            expires_in: parsed.get("expires_in").and_then(as_f64),
            scope: parsed.get("scope").and_then(|v| v.as_str()).unwrap_or("").to_string(),
        })
    }

    /// A form POST to the authorization server (PAR or token endpoint), with a DPoP proof
    /// when DPoP is in use. A 400 `use_dpop_nonce` is retried once with the nonce it gave.
    /// Returns the JSON answer and whether a proof was sent.
    fn post_form(&self, endpoint: &str, body: HashMap<String, String>, mut order: Vec<String>) -> Result<(JsonMap, bool), OidcError> {
        for key in body.keys() {
            if !order.iter().any(|item| item == key) {
                order.push(key.clone());
            }
        }
        let fields: Vec<(String, String)> = order.iter().filter_map(|name| body.get(name).map(|value| (name.clone(), value.clone()))).collect();
        let issuer = map_str(&self.metadata, "issuer");
        let client = FormClient { config: &self.config, key: self.key.as_ref(), audience: &issuer };
        self.post_fields(endpoint, &client, &fields).map_err(|refusal| refusal.error)
    }

    /// `post_form` as any client at any authorization server, with fields that
    /// may repeat (RFC 8693's `audience` and `resource`). A refusal keeps the
    /// error document, for the members an `OidcError` has no place for.
    pub(crate) fn post_fields(&self, endpoint: &str, client: &FormClient<'_>, fields: &[(String, String)]) -> Result<(JsonMap, bool), Refusal> {
        let mut attempt = 0;
        loop {
            attempt += 1;
            let mut auth = HashMap::new();
            let mut headers = vec![("accept".into(), "application/json".into()), ("content-type".into(), "application/x-www-form-urlencoded".into())];
            // A fresh client assertion (and jti) on every attempt.
            apply_client_auth(client.config, client.key, &mut auth, &mut headers, client.audience)?;
            if let Some(dpop) = &self.dpop {
                headers.push(("dpop".into(), dpop.proof("POST", endpoint, None)?));
            }
            let mut auth: Vec<(String, String)> = auth.into_iter().collect();
            auth.sort();
            // A pushed authorization request names the client itself, and a parameter
            // is sent once (RFC 6749 section 3.1).
            let own = fields.iter().filter(|(name, _)| auth.iter().all(|(known, _)| known != name));
            let encoded = own.chain(auth.iter()).map(|(name, value)| format!("{}={}", query_escape(name), query_escape(value))).collect::<Vec<_>>().join("&");
            let answer = send(endpoint, "POST", &headers, Some(&encoded), self.tls_ca(), "protocol")?;
            if let Some(dpop) = &self.dpop {
                dpop.remember_nonce(endpoint, &answer.dpop_nonce);
            }
            let refusal = |error: OidcError, document: JsonMap| Refusal { error, document, status: answer.status, retry_after_sec: answer.retry_after_sec };
            let parsed: Value = if answer.body.is_empty() {
                Value::Object(JsonMap::new())
            } else {
                serde_json::from_str(&answer.body).map_err(|err| refusal(OidcError::new("protocol", format!("{endpoint} answered {} with no JSON: {err}", answer.status)), JsonMap::new()))?
            };
            let doc = as_map(&parsed).cloned().unwrap_or_default();
            if answer.status != 200 && answer.status != 201 {
                let oauth = doc.get("error").and_then(|v| v.as_str()).unwrap_or("").to_string();
                if self.dpop.is_some() && answer.status == 400 && oauth == "use_dpop_nonce" && attempt == 1 && !answer.dpop_nonce.is_empty() {
                    continue;
                }
                let description = doc.get("error_description").and_then(|v| v.as_str()).unwrap_or("");
                let mut message = format!("{endpoint} answered {}", answer.status);
                if !oauth.is_empty() {
                    message.push_str(": ");
                    message.push_str(&oauth);
                }
                if !description.is_empty() {
                    message.push_str(": ");
                    message.push_str(description);
                }
                return Err(refusal(OidcError::oauth("protocol", message, &oauth), doc));
            }
            return Ok((doc, self.dpop.is_some()));
        }
    }

    /// The DPoP key every request of this client proves, if any.
    pub(crate) fn dpop(&self) -> Option<&Dpop> {
        self.dpop.as_ref()
    }

    /// This client at its own provider's token endpoint.
    pub(crate) fn own_client(&self) -> (&JsonMap, Option<&ClientKey>) {
        (&self.config, self.key.as_ref())
    }

    /// A session's sign-in and what tells it from any other sign-in under the
    /// same session id: what is derived from a sign-in is kept under this, so
    /// it is not answered once the session ended or was replaced. A refresh
    /// changes neither. `None`: there is no such session.
    pub(crate) fn session_binding(&self, session_id: &str) -> Option<(Login, String)> {
        let store = self.store();
        let key = Self::store_key(store.as_ref(), session_id);
        loop {
            // Read on both sides of the sign-in, so the two are of one entry.
            let created = store.created_at_ms(&key);
            let login = store.get(&key)?;
            if store.created_at_ms(&key) != created {
                continue;
            }
            // A store that keeps no sign-in time: the person, their provider
            // session and when they authenticated.
            let at = created.map(|ms| ms.to_string()).unwrap_or_else(|| format!("auth_time {}", login.claims.get("auth_time").map(|v| v.to_string()).unwrap_or_default()));
            let binding = Value::from(vec![at, login.issuer.clone(), login.subject.clone(), login.sid.clone()]).to_string();
            return Some((login, binding));
        }
    }

    /// The `Authorization` header (and `DPoP` proof, with `ath`) for a resource request
    /// made with an access token of `token_type`.
    pub fn resource_headers(&self, method: &str, url: &str, access_token: &str, token_type: &str) -> Result<Vec<(String, String)>, OidcError> {
        if token_type.eq_ignore_ascii_case("dpop") {
            let dpop = self.dpop.as_ref().ok_or_else(|| OidcError::new("protocol", "this access token is DPoP-bound and this client holds no DPoP key"))?;
            return Ok(vec![("authorization".into(), format!("DPoP {access_token}")), ("dpop".into(), dpop.proof(method, url, Some(access_token))?)]);
        }
        Ok(vec![("authorization".into(), format!("Bearer {access_token}"))])
    }

    /// A resource request. With a DPoP-bound token, a 401 carrying
    /// `WWW-Authenticate: DPoP error="use_dpop_nonce"` is retried once with the nonce it gave.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn send_resource(&self, method: &str, url: &str, access_token: &str, token_type: &str, extra: &[(String, String)], body: Option<&str>, ca: Option<&str>, code: &str) -> Result<Answer, OidcError> {
        let bound = token_type.eq_ignore_ascii_case("dpop");
        let mut attempt = 0;
        loop {
            attempt += 1;
            let mut headers = extra.to_vec();
            headers.extend(self.resource_headers(method, url, access_token, token_type)?);
            let answer = send(url, method, &headers, body, ca, code)?;
            if bound {
                if let Some(dpop) = &self.dpop {
                    dpop.remember_nonce(url, &answer.dpop_nonce);
                }
                if attempt == 1 && resource_wants_nonce(answer.status, &answer.www_authenticate) && !answer.dpop_nonce.is_empty() {
                    continue;
                }
            }
            return Ok(answer);
        }
    }

    /// `complete`, and the tokens kept in the session cache under `session_id`
    /// (a new random handle when it is empty, returned as `Login::session_id`).
    /// A refresh of an earlier sign-in under the same id that is still in
    /// flight writes nothing back over this one. The session is also recorded
    /// under its person (`sub`) and provider session (`sid`), so a Shared
    /// Signals event can remove it from every process sharing the store.
    pub fn complete_session(&self, query: &HashMap<String, String>, txn: &Transaction, session_id: &str) -> Result<Login, OidcError> {
        let mut login = self.complete(query, txn)?;
        login.session_id = if session_id.is_empty() { random_token() } else { session_id.to_string() };
        // Listed first, then written: a failure part-way leaves a listed
        // session that does not exist (pruned later), never a stored session
        // that a Shared Signals event could not find.
        let store = self.store();
        let key = Self::store_key(store.as_ref(), &login.session_id);
        let listed = store.index_session("sub", &login.subject, &key).and_then(|_| store.index_session("sid", &login.sid, &key)).and_then(|_| {
            if login.sid.is_empty() {
                Ok(())
            } else {
                store.index_session("sub-sid", &format!("{}\n{}", login.subject, login.sid), &key)
            }
        });
        if let Err(e) = listed {
            return Err(OidcError::new("session", format!("the session could not be recorded in the session store ({e}); it was not kept")));
        }
        self.write_session(&login.session_id, Some(login.clone()));
        Ok(login)
    }

    /// The cached sign-in of a session, if any.
    pub fn session(&self, session_id: &str) -> Option<Login> {
        let store = self.store();
        store.get(&Self::store_key(store.as_ref(), session_id))
    }

    /// A valid access token for a session: the cached one while it has more than 30
    /// seconds left, otherwise one obtained with the refresh token (with a DPoP proof when
    /// DPoP is in use), and the cache is updated. A failed refresh removes the entry.
    ///
    /// Concurrent calls for one session refresh once; calls for different sessions
    /// never wait on each other. A session removed while its refresh is in flight
    /// (`remove_session`: a sign-out, a CAEP `session-revoked`, in this process or
    /// another one sharing the store) stays removed: the refreshed tokens are
    /// discarded and this answers an error. When the provider answers
    /// `invalid_grant` for the refresh token sent, the store is read once more:
    /// if another process already rotated it, its tokens are used.
    pub fn session_access_token(&self, session_id: &str) -> Result<Access, OidcError> {
        self.refresh_session_inner(session_id, false).map(|login| login.access())
    }

    /// Refreshes a session now, whatever its access token has left, under the
    /// same rules as `session_access_token` (one refresh per session at a time,
    /// and nothing written back for a session removed meanwhile). Answers the
    /// refreshed sign-in.
    pub fn refresh_session(&self, session_id: &str) -> Result<Login, OidcError> {
        self.refresh_session_inner(session_id, true)
    }

    fn refresh_session_inner(&self, session_id: &str, force: bool) -> Result<Login, OidcError> {
        let store = self.store();
        let key = Self::store_key(store.as_ref(), session_id);
        let fresh = |login: &Login| !force && login.expires_at.map_or(true, |at| at - now_sec() > SESSION_REFRESH_MARGIN_SEC);
        let missing = || OidcError::new("protocol", "there is no cached sign-in for this session");
        let (_, login) = store.get_versioned(&key).ok_or_else(missing)?;
        if fresh(&login) {
            return Ok(login);
        }
        let slot = self.session_slot(session_id);
        let result = (|| {
            let _one = slot.refresh.lock().unwrap_or_else(|e| e.into_inner());
            // The generation is read BEFORE the store, so a removal after this
            // point is seen either as a missing entry or as a changed generation.
            let generation = *slot.generation.lock().unwrap_or_else(|e| e.into_inner());
            // Another caller may have refreshed (or removed it) while this one waited.
            let (version, login) = store.get_versioned(&key).ok_or_else(missing)?;
            if fresh(&login) {
                return Ok(login);
            }
            if login.refresh_token.is_empty() {
                self.write_back(store.as_ref(), &slot, generation, &key, version, &login.refresh_token, None);
                return Err(OidcError::new("protocol", "the session's access token has expired and there is no refresh token"));
            }
            let sent = Zeroizing::new(login.refresh_token.clone());
            match self.refresh(&sent, "", Some(&login)) {
                Ok(mut refreshed) => {
                    refreshed.session_id = session_id.to_string();
                    if !self.write_back(store.as_ref(), &slot, generation, &key, version, &sent, Some(refreshed.clone())) {
                        return Err(OidcError::new("protocol", "the session ended while its tokens were being refreshed"));
                    }
                    Ok(refreshed)
                }
                Err(err) => {
                    if err.oauth_error == "invalid_grant" {
                        // Another process sharing the store may have rotated
                        // this refresh token first: its tokens are the
                        // session's. Its write-back can trail the provider's
                        // refusal of ours, so the store is read again for up
                        // to REFRESH_RACE_GRACE_MS before the entry goes.
                        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(REFRESH_RACE_GRACE_MS);
                        loop {
                            match store.get_versioned(&key) {
                                Some((_, now)) if now.refresh_token != *sent && !now.refresh_token.is_empty() => return Ok(now),
                                Some(_) if std::time::Instant::now() < deadline => std::thread::sleep(std::time::Duration::from_millis(25)),
                                _ => break,
                            }
                        }
                    }
                    self.write_back(store.as_ref(), &slot, generation, &key, version, &sent, None);
                    Err(OidcError::oauth(&err.code, format!("the session's refresh was refused: {}", err.message), &err.oauth_error))
                }
            }
        })();
        self.release_slot(session_id, slot);
        result
    }

    /// Replaces a session's cached sign-in (for instance with profile claims
    /// from UserInfo) only while the session is still cached: a session removed
    /// meanwhile is not brought back. Answers whether it was written.
    pub fn update_session(&self, session_id: &str, login: Login) -> bool {
        let slots = self.session_slots.lock().unwrap_or_else(|e| e.into_inner());
        let store = self.store();
        let key = Self::store_key(store.as_ref(), session_id);
        let Some((version, _)) = store.get_versioned(&key) else {
            return false;
        };
        if let Some(slot) = slots.get(session_id) {
            *slot.generation.lock().unwrap_or_else(|e| e.into_inner()) += 1;
        }
        match store.compare_and_set(&key, version, Some(login.clone())) {
            Some(done) => done,
            None => {
                store.set(&key, login);
                true
            }
        }
    }

    /// Clears a session's cached tokens (sign-out, a CAEP session-revoked). A
    /// refresh of it in flight discards its answer instead of writing it back.
    pub fn remove_session(&self, session_id: &str) {
        self.write_session(session_id, None);
    }

    /// Writes (or with `None` removes) a session and bumps the generation of
    /// any refresh in flight for it, under the slot map's lock: a refresh that
    /// read the generation before this can no longer write.
    fn write_session(&self, session_id: &str, login: Option<Login>) {
        let slots = self.session_slots.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(slot) = slots.get(session_id) {
            *slot.generation.lock().unwrap_or_else(|e| e.into_inner()) += 1;
        }
        let store = self.store();
        let key = Self::store_key(store.as_ref(), session_id);
        match login {
            Some(login) => store.set(&key, login),
            None => store.remove(&key),
        }
    }

    /// The refresh's write-back: only while this process's generation is
    /// unchanged AND, in a store with compare-and-set, only over the entry
    /// that was read (`version`). A version moved by something that left the
    /// refresh token alone (a recorded use) is retried; a removal, a new
    /// sign-in or another process's refresh is not overwritten. A store
    /// without compare-and-set gets get, check (same refresh token), set.
    #[allow(clippy::too_many_arguments)]
    fn write_back(&self, store: &dyn SessionStore, slot: &SessionSlot, generation: u64, key: &str, version: u64, sent: &str, login: Option<Login>) -> bool {
        let current = slot.generation.lock().unwrap_or_else(|e| e.into_inner());
        if *current != generation {
            return false;
        }
        let mut expected = version;
        for _ in 0..4 {
            match store.compare_and_set(key, expected, login.clone()) {
                Some(true) => return true,
                Some(false) => match store.get_versioned(key) {
                    Some((now, entry)) if entry.refresh_token == sent && now != expected => expected = now,
                    _ => return false,
                },
                None => {
                    match store.get(key) {
                        Some(entry) if entry.refresh_token == sent => {}
                        _ => return false,
                    }
                    match login {
                        Some(login) => store.set(key, login),
                        None => store.remove(key),
                    }
                    return true;
                }
            }
        }
        false
    }

    fn session_slot(&self, session_id: &str) -> Arc<SessionSlot> {
        let mut slots = self.session_slots.lock().unwrap_or_else(|e| e.into_inner());
        Arc::clone(slots.entry(session_id.to_string()).or_default())
    }

    fn release_slot(&self, session_id: &str, slot: Arc<SessionSlot>) {
        let mut slots = self.session_slots.lock().unwrap_or_else(|e| e.into_inner());
        // The map's reference and this one: nobody else is waiting on it.
        if Arc::strong_count(&slot) == 2 {
            slots.remove(session_id);
        }
    }

    fn remember_code(&self, code: &str) -> Result<(), OidcError> {
        let now = now_sec();
        let key = hex_encode(&Sha256::digest(code.as_bytes()));
        let mut used = self.used_codes.lock().unwrap_or_else(|e| e.into_inner());
        used.retain(|_, at| *at >= now - 600.0);
        if used.contains_key(&key) {
            return Err(OidcError::new("validation", "this authorization code was already used"));
        }
        used.insert(key, now);
        Ok(())
    }
}

/// The idle timeout and absolute lifetime of the default store
/// (`sessionIdleTimeoutSec`, `sessionAbsoluteLifetimeSec`; 0 turns one off).
pub(crate) fn session_lifetimes(config: &JsonMap) -> Lifetimes {
    Lifetimes {
        idle_sec: config.get("sessionIdleTimeoutSec").and_then(|v| v.as_u64()).unwrap_or(crate::token_cache::DEFAULT_IDLE_TIMEOUT_SEC),
        absolute_sec: config.get("sessionAbsoluteLifetimeSec").and_then(|v| v.as_u64()).unwrap_or(crate::token_cache::DEFAULT_ABSOLUTE_LIFETIME_SEC),
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn trim_float(value: f64) -> String {
    let text = serde_json::to_string(&value).unwrap_or_else(|_| "0".into());
    text
}

fn claim_string(claims: &JsonMap, name: &str) -> String {
    claims.get(name).and_then(|v| v.as_str()).unwrap_or("").to_string()
}

/// `email_verified` is the boolean true (a string "true" is not).
fn email_verified(claims: &JsonMap) -> bool {
    claims.get("email_verified") == Some(&Value::Bool(true))
}

fn login_from(tokens: TokenResponse, claims: JsonMap) -> Login {
    let expires_at = tokens.expires_in.map(|secs| now_sec() + secs);
    Login {
        subject: map_str(&claims, "sub"),
        issuer: map_str(&claims, "iss"),
        // An email is matched (by the Shared Signals receiver, among
        // others) only when the provider says it is verified.
        email: if email_verified(&claims) { claim_string(&claims, "email") } else { String::new() },
        name: claim_string(&claims, "name"),
        preferred_username: claim_string(&claims, "preferred_username"),
        sid: claim_string(&claims, "sid"),
        claims,
        access_token: tokens.access_token,
        id_token: tokens.id_token,
        token_type: tokens.token_type,
        refresh_token: tokens.refresh_token,
        expires_at,
        scope: tokens.scope,
        session_id: String::new(),
    }
}

fn access_from(tokens: &TokenResponse) -> Access {
    Access {
        access_token: tokens.access_token.clone(),
        token_type: tokens.token_type.clone(),
        expires_at: tokens.expires_in.map(|secs| now_sec() + secs),
        scope: tokens.scope.clone(),
    }
}
