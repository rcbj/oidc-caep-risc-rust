// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//! The token and session cache's protection: sealed entries, hashed slot
//! keys, lifetimes checked at read, compare-and-set, and key providers.
//!
//! **This file is shared word for word** by oidc-caep-risc-rust,
//! gnap-caep-risc-rust, saml2-sp-rust and wsfed-caep-rust: change all four
//! together. `docs/token-cache.md` in each repository is the user guide.
//!
//! - Every entry is an envelope `{"v":1,"kid","nonce","ct"}`: AES-256-GCM
//!   (RustCrypto `aes-gcm`) with a fresh random 12-byte nonce per write. The
//!   additional authenticated data is `"iya-token-cache/v1"`, the namespace,
//!   the slot and the `kid`, each length-prefixed, so an envelope moved to
//!   another slot or namespace does not open.
//! - A slot is never the raw identifier: it is `HMAC-SHA-256(indexKey, ...)`
//!   (base64url), or SHA-256 for a store the library cannot encrypt.
//! - Each entry carries `createdAt` and `lastUsedAt`, checked at every read
//!   against `idle` and `absolute` (0 turns one off). An expired entry, and one
//!   that is malformed or fails authentication, is deleted and answered as
//!   absent. An entry whose key is not available (an unknown `kid` during a
//!   rolling rotation, or a key provider that failed, such as a KMS outage) is
//!   a miss and is KEPT. `lastUsedAt` is written back at most once a minute,
//!   by compare-and-set.
//! - Each entry carries a random generation, drawn when it is created and kept
//!   by every rewrite. The version a read answers is derived from the store's
//!   version AND that generation, so a compare-and-set against an entry that
//!   was deleted and created again fails even in a store whose versions start
//!   again at 1.
//! - No timers: the checks are at the read, the size bound at the insert.
//! - Keys and plaintexts are `Zeroizing`, so they are wiped when dropped.
//!
//! By default nothing here needs anything outside the process: the memory
//! store gets a random key (`MemoryKeyProvider`) that is generated when it is
//! built, held only in memory, never exported and never printed. A key for a
//! store shared by several processes (`StaticKeyProvider`, or the
//! application's own `CacheKeyProvider` over its KMS) is opt-in.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::Aes256Gcm;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hmac::{Hmac, Mac};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// The envelope format, and the first item of every entry's additional data.
pub const CACHE_FORMAT: &str = "iya-token-cache/v1";

/// The default idle timeout: 24 hours since the entry was last used.
pub const DEFAULT_IDLE_TIMEOUT_SEC: u64 = 86_400;

/// The default absolute lifetime: 30 days since the entry was created.
pub const DEFAULT_ABSOLUTE_LIFETIME_SEC: u64 = 2_592_000;

/// `lastUsedAt` is written back at most this often.
pub const LAST_USED_WRITE_INTERVAL_MS: u64 = 60_000;

/// An index (subject to sessions, `sid` to sessions) keeps at most this many members.
pub const MAX_INDEX_MEMBERS: usize = 1024;

/// A 256-bit key, wiped when dropped.
pub type CacheKey = Zeroizing<[u8; 32]>;

/// Where the cache's keys come from.
///
/// Entries are written with `current()` and read with the key their envelope
/// names (`by_id`), so after a rotation the older entries stay readable until
/// they expire, for as long as `by_id` still answers their key. `index_key()`
/// is the key slot identifiers are hashed with; it must not change, or every
/// slot moves (every session signs in again).
///
/// An application with a KMS implements this trait over it; this crate never
/// depends on a KMS or store SDK.
///
/// `by_id` answers `Ok(None)` for a `kid` it does not know and `Err` when it
/// cannot answer now (a KMS outage). Neither deletes the entry: it is a miss,
/// and the entry is readable again once the key is.
pub trait CacheKeyProvider: Send + Sync {
    fn current(&self) -> (String, CacheKey);
    fn by_id(&self, kid: &str) -> Result<Option<CacheKey>, String>;
    fn index_key(&self) -> CacheKey;
}

fn random<const N: usize>() -> Zeroizing<[u8; N]> {
    use rand::RngExt;
    let mut out = Zeroizing::new([0u8; N]);
    rand::rng().fill(&mut out[..]);
    out
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The default: a random key generated when it is built, held only in this
/// process's memory, never exported. Entries written under it are unreadable
/// to any other process and after a restart, which is what a memory store is.
pub struct MemoryKeyProvider {
    kid: String,
    key: CacheKey,
    index: CacheKey,
}

impl MemoryKeyProvider {
    pub fn new() -> Self {
        Self { kid: format!("mem-{}", hex(&random::<6>()[..])), key: random::<32>(), index: random::<32>() }
    }
}

impl Default for MemoryKeyProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for MemoryKeyProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryKeyProvider").field("kid", &self.kid).field("key", &REDACTED).finish()
    }
}

impl CacheKeyProvider for MemoryKeyProvider {
    fn current(&self) -> (String, CacheKey) {
        (self.kid.clone(), self.key.clone())
    }

    fn by_id(&self, kid: &str) -> Result<Option<CacheKey>, String> {
        Ok((kid == self.kid).then(|| self.key.clone()))
    }

    fn index_key(&self) -> CacheKey {
        self.index.clone()
    }
}

/// Derives a 256-bit key from a secret and a label (HMAC-SHA-256 as a PRF).
fn derive(secret: &[u8], label: &str) -> CacheKey {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(secret).expect("HMAC takes any key length");
    mac.update(CACHE_FORMAT.as_bytes());
    mac.update(&[0]);
    mac.update(label.as_bytes());
    let out = mac.finalize().into_bytes();
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&out);
    key
}

/// Keys from the application's configuration, for a store several processes
/// share (opt-in). Each secret is at least 32 bytes; the first named key is
/// the current one and the rest are older ones still read. The index key is
/// derived from `index_secret`, which must stay the same across rotations.
pub struct StaticKeyProvider {
    current: String,
    keys: HashMap<String, CacheKey>,
    index: CacheKey,
}

impl StaticKeyProvider {
    pub fn new(index_secret: &[u8], keys: &[(&str, &[u8])]) -> Result<Self, String> {
        if index_secret.len() < 32 {
            return Err("the cache index secret must be at least 32 bytes".into());
        }
        let Some((current, _)) = keys.first() else {
            return Err("a static cache key provider needs at least one key".into());
        };
        let mut map = HashMap::new();
        for (kid, secret) in keys {
            if kid.is_empty() {
                return Err("every cache key needs a key id".into());
            }
            if secret.len() < 32 {
                return Err(format!("cache key {kid} must be at least 32 bytes"));
            }
            if map.insert(kid.to_string(), derive(secret, "enc")).is_some() {
                return Err(format!("cache key id {kid} is named twice"));
            }
        }
        Ok(Self { current: current.to_string(), keys: map, index: derive(index_secret, "index") })
    }

    /// The same from base64url (or standard base64) text, as a configuration file holds it.
    pub fn from_text(index_secret: &str, keys: &[(&str, &str)]) -> Result<Self, String> {
        let decode = |text: &str, what: &str| -> Result<Zeroizing<Vec<u8>>, String> {
            let text = text.trim().trim_end_matches('=');
            URL_SAFE_NO_PAD
                .decode(text)
                .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(text))
                .map(Zeroizing::new)
                .map_err(|_| format!("{what} is not base64"))
        };
        let index = decode(index_secret, "the cache index secret")?;
        let mut decoded = Vec::new();
        for (kid, text) in keys {
            decoded.push((kid.to_string(), decode(text, &format!("cache key {kid}"))?));
        }
        let refs: Vec<(&str, &[u8])> = decoded.iter().map(|(kid, secret)| (kid.as_str(), &secret[..])).collect();
        Self::new(&index, &refs)
    }
}

impl fmt::Debug for StaticKeyProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut kids: Vec<&String> = self.keys.keys().collect();
        kids.sort();
        f.debug_struct("StaticKeyProvider").field("current", &self.current).field("kids", &kids).field("keys", &REDACTED).finish()
    }
}

impl CacheKeyProvider for StaticKeyProvider {
    fn current(&self) -> (String, CacheKey) {
        (self.current.clone(), self.keys[&self.current].clone())
    }

    fn by_id(&self, kid: &str) -> Result<Option<CacheKey>, String> {
        Ok(self.keys.get(kid).cloned())
    }

    fn index_key(&self) -> CacheKey {
        self.index.clone()
    }
}

/// What every redacted field prints.
pub const REDACTED: Redacted = Redacted;

/// Prints `[redacted]`; a `Debug` impl uses it in place of a secret.
#[derive(Clone, Copy)]
pub struct Redacted;

impl fmt::Debug for Redacted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

impl fmt::Display for Redacted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

/// A secret string field for a `Debug` impl: `""` when empty (so a reader can
/// tell there is none), `[redacted]` otherwise.
pub fn redact(value: &str) -> &'static str {
    if value.is_empty() {
        ""
    } else {
        "[redacted]"
    }
}

/// A store of opaque entries by slot, each with a version that changes on
/// every write. A shared store (Redis, SQL) implements it in the application.
///
/// `compare_and_set` writes `next` (or with `None` deletes) only while the
/// slot's version is `expected` (`None`: only while the slot is empty), and
/// answers whether it did; `None` means the store has no such operation, and
/// the cache falls back to get, check, set (which a concurrent writer can
/// interleave with; the built-in stores implement it).
pub trait CacheBackend: Send + Sync {
    fn get(&self, slot: &str) -> Option<(u64, String)>;
    fn put(&self, slot: &str, value: String);
    fn delete(&self, slot: &str);
    fn compare_and_set(&self, _slot: &str, _expected: Option<u64>, _next: Option<String>) -> Option<bool> {
        None
    }
}

/// What a `MemoryBackend` holds and has dropped, for a status page.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MemoryBackendStats {
    pub entries: usize,
    pub max_entries: usize,
    pub ttl_sec: u64,
    /// Entries dropped because their time to live had passed.
    pub expired: u64,
    /// Entries dropped, oldest first, to make room for a new one.
    pub evicted: u64,
}

struct MemoryEntry {
    value: String,
    version: u64,
    written: Instant,
    seq: u64,
}

#[derive(Default)]
struct MemoryInner {
    entries: HashMap<String, MemoryEntry>,
    order: BTreeMap<u64, String>,
    next_seq: u64,
    expired: u64,
    evicted: u64,
}

/// This process's memory, BOUNDED: at most `max_entries` (the oldest-written
/// dropped to make room for a new slot), each kept `ttl_sec` after it was last
/// written (0: until removed or evicted), with compare-and-set. Versions are
/// unique for the life of the store, so a slot deleted and written again
/// never matches a version read before.
pub struct MemoryBackend {
    max_entries: usize,
    ttl: Duration,
    inner: Mutex<MemoryInner>,
    versions: std::sync::atomic::AtomicU64,
}

impl MemoryBackend {
    pub fn new(max_entries: usize, ttl_sec: u64) -> Self {
        Self {
            max_entries: max_entries.max(1),
            ttl: if ttl_sec == 0 { Duration::MAX } else { Duration::from_secs(ttl_sec) },
            inner: Mutex::new(MemoryInner::default()),
            versions: std::sync::atomic::AtomicU64::new(1),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, MemoryInner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn expired(&self, entry: &MemoryEntry) -> bool {
        entry.written.elapsed() >= self.ttl
    }

    /// Drops every expired entry now (a write does this when it needs room).
    pub fn purge_expired(&self) -> usize {
        let mut inner = self.lock();
        self.purge_locked(&mut inner)
    }

    // `order` is by write, and the time to live runs from the write, so the
    // expired entries are the oldest ones: this pops from the front and stops
    // at the first live entry, touching nothing else (no scan, no decryption).
    fn purge_locked(&self, inner: &mut MemoryInner) -> usize {
        let mut dropped = 0;
        loop {
            let Some((&seq, slot)) = inner.order.first_key_value() else {
                break;
            };
            if !inner.entries.get(slot).is_some_and(|e| self.expired(e)) {
                break;
            }
            let slot = slot.clone();
            inner.order.remove(&seq);
            inner.entries.remove(&slot);
            dropped += 1;
        }
        inner.expired += dropped as u64;
        dropped
    }

    /// How many entries are held (expired ones not yet dropped included).
    pub fn len(&self) -> usize {
        self.lock().entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn stats(&self) -> MemoryBackendStats {
        let inner = self.lock();
        MemoryBackendStats {
            entries: inner.entries.len(),
            max_entries: self.max_entries,
            ttl_sec: if self.ttl == Duration::MAX { 0 } else { self.ttl.as_secs() },
            expired: inner.expired,
            evicted: inner.evicted,
        }
    }

    /// Every slot held, for a test that looks at what is stored.
    pub fn slots(&self) -> Vec<String> {
        self.lock().entries.keys().cloned().collect()
    }

    /// Every slot held, oldest-written first.
    pub fn slots_in_order(&self) -> Vec<String> {
        self.lock().order.values().cloned().collect()
    }

    /// The stored text of a slot, for a test that looks at what is stored.
    pub fn raw(&self, slot: &str) -> Option<String> {
        self.lock().entries.get(slot).map(|e| e.value.clone())
    }

    fn get_locked(&self, inner: &mut MemoryInner, slot: &str) -> Option<(u64, String)> {
        let seq = match inner.entries.get(slot) {
            None => return None,
            Some(entry) if !self.expired(entry) => return Some((entry.version, entry.value.clone())),
            Some(entry) => entry.seq,
        };
        inner.entries.remove(slot);
        inner.order.remove(&seq);
        inner.expired += 1;
        None
    }

    fn put_locked(&self, inner: &mut MemoryInner, slot: &str, value: String) {
        if let Some(old) = inner.entries.remove(slot) {
            inner.order.remove(&old.seq);
        } else if inner.entries.len() >= self.max_entries {
            self.purge_locked(inner);
            while inner.entries.len() >= self.max_entries {
                let Some((_, oldest)) = inner.order.pop_first() else {
                    break;
                };
                inner.entries.remove(&oldest);
                inner.evicted += 1;
            }
        }
        let seq = inner.next_seq;
        inner.next_seq += 1;
        let version = self.versions.fetch_add(1, Ordering::Relaxed);
        inner.order.insert(seq, slot.to_string());
        inner.entries.insert(slot.to_string(), MemoryEntry { value, version, written: Instant::now(), seq });
    }

    fn delete_locked(&self, inner: &mut MemoryInner, slot: &str) {
        if let Some(old) = inner.entries.remove(slot) {
            inner.order.remove(&old.seq);
        }
    }
}

impl Default for MemoryBackend {
    fn default() -> Self {
        Self::new(10_000, 0)
    }
}

impl CacheBackend for MemoryBackend {
    fn get(&self, slot: &str) -> Option<(u64, String)> {
        let mut inner = self.lock();
        self.get_locked(&mut inner, slot)
    }

    fn put(&self, slot: &str, value: String) {
        let mut inner = self.lock();
        self.put_locked(&mut inner, slot, value);
    }

    fn delete(&self, slot: &str) {
        let mut inner = self.lock();
        self.delete_locked(&mut inner, slot);
    }

    fn compare_and_set(&self, slot: &str, expected: Option<u64>, next: Option<String>) -> Option<bool> {
        let mut inner = self.lock();
        let current = self.get_locked(&mut inner, slot).map(|(version, _)| version);
        if current != expected {
            return Some(false);
        }
        match next {
            Some(value) => self.put_locked(&mut inner, slot, value),
            None => self.delete_locked(&mut inner, slot),
        }
        Some(true)
    }
}

/// When entries end, checked at every read. `0` turns one of them off.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lifetimes {
    /// Seconds since the entry was last used (`idleTimeout`, default 24 h).
    pub idle_sec: u64,
    /// Seconds since the entry was created (`absoluteLifetime`, default 30 days).
    pub absolute_sec: u64,
}

impl Default for Lifetimes {
    fn default() -> Self {
        Self { idle_sec: DEFAULT_IDLE_TIMEOUT_SEC, absolute_sec: DEFAULT_ABSOLUTE_LIFETIME_SEC }
    }
}

/// An entry read back: its version (the store's version and the entry's
/// generation together), when it was created and used, and its plaintext.
pub struct Opened {
    pub version: u64,
    store_version: u64,
    generation: [u8; 16],
    pub created_at_ms: u64,
    pub last_used_at_ms: u64,
    pub body: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for Opened {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Opened").field("version", &self.version).field("created_at_ms", &self.created_at_ms).field("body", &REDACTED).finish()
    }
}

type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

fn wall_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// SHA-256 slot of an identifier, for a store this crate cannot encrypt (an
/// application's store with no key provider): still never the raw identifier.
pub fn sha256_slot(namespace: &str, kind: &str, id: &str) -> String {
    let mut hash = Sha256::new();
    for part in [CACHE_FORMAT, namespace, kind, id] {
        hash.update((part.len() as u32).to_be_bytes());
        hash.update(part.as_bytes());
    }
    format!("{kind}.{}", URL_SAFE_NO_PAD.encode(hash.finalize()))
}

/// The HMAC-SHA-256 slot of an identifier: `kind.` and base64url of the HMAC,
/// under `key`, of the format, the namespace, the kind and the id, each
/// length-prefixed.
pub fn hmac_slot(key: &CacheKey, namespace: &str, kind: &str, id: &str) -> String {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&key[..]).expect("HMAC takes any key length");
    for part in [CACHE_FORMAT, namespace, kind, id] {
        mac.update(&(part.len() as u32).to_be_bytes());
        mac.update(part.as_bytes());
    }
    format!("{kind}.{}", URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes()))
}

/// Slots alone, for a structure that keeps values of its own and only needs
/// its keys hashed (a replay cache): HMACs under a key generated for it and
/// held only in memory.
pub struct SlotHasher {
    namespace: String,
    key: CacheKey,
}

impl SlotHasher {
    pub fn new(namespace: &str) -> Self {
        Self { namespace: namespace.to_string(), key: random::<32>() }
    }

    pub fn slot(&self, kind: &str, id: &str) -> String {
        hmac_slot(&self.key, &self.namespace, kind, id)
    }
}

impl fmt::Debug for SlotHasher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SlotHasher").field("namespace", &self.namespace).field("key", &REDACTED).finish()
    }
}

/// Prints `message` once per `flag` on standard error (a fixed text, never a secret).
pub fn warn_once(flag: &AtomicBool, message: &str) {
    if !flag.swap(true, Ordering::SeqCst) {
        eprintln!("{message}");
    }
}

/// The plaintext header: format byte, createdAt, lastUsedAt, generation.
const HEADER: usize = 1 + 8 + 8 + 16;
const INDEX_UPDATE_ROUNDS: usize = 100_000;
static INDEX_UPDATE_WARNED: AtomicBool = AtomicBool::new(false);
static KEY_PROVIDER_WARNED: AtomicBool = AtomicBool::new(false);

enum Unsealed {
    Open { created: u64, used: u64, generation: [u8; 16], body: Zeroizing<Vec<u8>> },
    /// No key for its `kid` now: a miss, and the entry is kept.
    KeyUnavailable,
    /// Malformed, or failed authentication: deleted.
    Bad,
}

fn envelope_parts(text: &str) -> Option<(String, Vec<u8>, Vec<u8>)> {
    let envelope: Value = serde_json::from_str(text).ok()?;
    if envelope.get("v").and_then(Value::as_u64) != Some(1) {
        return None;
    }
    let kid = envelope.get("kid")?.as_str()?.to_string();
    let nonce = URL_SAFE_NO_PAD.decode(envelope.get("nonce")?.as_str()?).ok()?;
    let ct = URL_SAFE_NO_PAD.decode(envelope.get("ct")?.as_str()?).ok()?;
    if nonce.len() != 12 {
        return None;
    }
    Some((kid, nonce, ct))
}

/// The version a caller sees: the store's version and the entry's generation
/// together, so neither alone can match an entry that was created again.
fn token(store_version: u64, generation: &[u8; 16]) -> u64 {
    let mut hash = Sha256::new();
    hash.update(store_version.to_be_bytes());
    hash.update(generation);
    let digest = hash.finalize();
    let mut out = [0u8; 8];
    out.copy_from_slice(&digest[..8]);
    u64::from_be_bytes(out)
}

/// The sealed cache: a backend, the keys and the lifetimes, in one namespace.
pub struct SealedCache {
    namespace: String,
    backend: Arc<dyn CacheBackend>,
    keys: Arc<dyn CacheKeyProvider>,
    lifetimes: Lifetimes,
    clock: Clock,
}

impl fmt::Debug for SealedCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedCache").field("namespace", &self.namespace).field("lifetimes", &self.lifetimes).field("keys", &REDACTED).finish()
    }
}

fn aad(namespace: &str, slot: &str, kid: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for part in [CACHE_FORMAT, namespace, slot, kid] {
        out.extend_from_slice(&(part.len() as u32).to_be_bytes());
        out.extend_from_slice(part.as_bytes());
    }
    out
}

impl SealedCache {
    pub fn new(namespace: &str, backend: Arc<dyn CacheBackend>, keys: Arc<dyn CacheKeyProvider>, lifetimes: Lifetimes) -> Self {
        Self { namespace: namespace.to_string(), backend, keys, lifetimes, clock: Arc::new(wall_ms) }
    }

    /// Replaces the clock (milliseconds since the epoch), for tests of the lifetimes.
    pub fn with_clock(mut self, clock: Arc<dyn Fn() -> u64 + Send + Sync>) -> Self {
        self.clock = clock;
        self
    }

    pub fn lifetimes(&self) -> Lifetimes {
        self.lifetimes
    }

    pub fn backend(&self) -> &Arc<dyn CacheBackend> {
        &self.backend
    }

    /// The slot of an identifier of a kind (`session`, `sub`, `sid`, ...):
    /// `kind.` and base64url of HMAC-SHA-256 under the index key.
    pub fn slot(&self, kind: &str, id: &str) -> String {
        hmac_slot(&self.keys.index_key(), &self.namespace, kind, id)
    }

    fn seal(&self, slot: &str, generation: &[u8; 16], created_at_ms: u64, last_used_at_ms: u64, body: &[u8]) -> String {
        let (kid, key) = self.keys.current();
        let nonce_bytes = random::<12>();
        let mut plain = Zeroizing::new(Vec::with_capacity(HEADER + body.len()));
        plain.push(1u8);
        plain.extend_from_slice(&created_at_ms.to_be_bytes());
        plain.extend_from_slice(&last_used_at_ms.to_be_bytes());
        plain.extend_from_slice(generation);
        plain.extend_from_slice(body);
        let cipher = Aes256Gcm::new_from_slice(&key[..]).expect("a 32-byte key");
        let nonce = aes_gcm::Nonce::try_from(&nonce_bytes[..]).expect("a 12-byte nonce");
        let aad = aad(&self.namespace, slot, &kid);
        let ct = cipher.encrypt(&nonce, Payload { msg: &plain, aad: &aad }).expect("AES-GCM encryption does not fail");
        json!({"v": 1, "kid": kid, "nonce": URL_SAFE_NO_PAD.encode(&nonce_bytes[..]), "ct": URL_SAFE_NO_PAD.encode(ct)}).to_string()
    }

    fn unseal(&self, slot: &str, text: &str) -> Unsealed {
        let Some((kid, nonce, ct)) = envelope_parts(text) else {
            return Unsealed::Bad;
        };
        let key = match self.keys.by_id(&kid) {
            Ok(Some(key)) => key,
            // An unknown kid (a rolling rotation) or a provider that cannot
            // answer now (a KMS outage): a miss, and the entry stays.
            Ok(None) => return Unsealed::KeyUnavailable,
            Err(e) => {
                warn_once(&KEY_PROVIDER_WARNED, &format!("token cache: the key provider failed ({e}); entries it could not open were kept"));
                return Unsealed::KeyUnavailable;
            }
        };
        let Ok(cipher) = Aes256Gcm::new_from_slice(&key[..]) else {
            return Unsealed::KeyUnavailable;
        };
        let Ok(nonce) = aes_gcm::Nonce::try_from(&nonce[..]) else {
            return Unsealed::Bad;
        };
        let aad = aad(&self.namespace, slot, &kid);
        let Ok(plain) = cipher.decrypt(&nonce, Payload { msg: &ct, aad: &aad }) else {
            return Unsealed::Bad;
        };
        let plain = Zeroizing::new(plain);
        if plain.len() < HEADER || plain[0] != 1 {
            return Unsealed::Bad;
        }
        let mut created = [0u8; 8];
        created.copy_from_slice(&plain[1..9]);
        let mut used = [0u8; 8];
        used.copy_from_slice(&plain[9..17]);
        let mut generation = [0u8; 16];
        generation.copy_from_slice(&plain[17..HEADER]);
        Unsealed::Open { created: u64::from_be_bytes(created), used: u64::from_be_bytes(used), generation, body: Zeroizing::new(plain[HEADER..].to_vec()) }
    }

    fn delete_version(&self, slot: &str, version: u64) {
        if self.backend.compare_and_set(slot, Some(version), None).is_none() {
            self.backend.delete(slot);
        }
    }

    /// Reads a slot: absent, malformed or failing authentication (a legacy
    /// plaintext entry, a moved or altered envelope) or expired is `None`, and
    /// such an entry is deleted. An entry whose key is not available now (an
    /// unknown `kid`, a key provider that failed) is `None` and is kept.
    /// A read more than a minute after the last recorded use writes
    /// `lastUsedAt` back by compare-and-set (a lost race changes nothing).
    pub fn read(&self, slot: &str) -> Option<Opened> {
        self.read_inner(slot, true)
    }

    /// Reads a slot without checking the lifetimes or recording a use (an
    /// entry that does not open is still deleted): for a compare-and-set
    /// that must see the version as it is.
    pub fn peek(&self, slot: &str) -> Option<Opened> {
        self.read_inner(slot, false)
    }

    fn read_inner(&self, slot: &str, check_lifetimes: bool) -> Option<Opened> {
        let (version, text) = self.backend.get(slot)?;
        let (created, used, generation, body) = match self.unseal(slot, &text) {
            Unsealed::Open { created, used, generation, body } => (created, used, generation, body),
            Unsealed::KeyUnavailable => return None,
            Unsealed::Bad => {
                self.delete_version(slot, version);
                return None;
            }
        };
        let opened = |store_version: u64, used: u64, body: Zeroizing<Vec<u8>>| Opened { version: token(store_version, &generation), store_version, generation, created_at_ms: created, last_used_at_ms: used, body };
        if !check_lifetimes {
            return Some(opened(version, used, body));
        }
        let now = (self.clock)();
        let idle = self.lifetimes.idle_sec.saturating_mul(1000);
        let absolute = self.lifetimes.absolute_sec.saturating_mul(1000);
        if (idle > 0 && now.saturating_sub(used) >= idle) || (absolute > 0 && now.saturating_sub(created) >= absolute) {
            self.delete_version(slot, version);
            return None;
        }
        if now.saturating_sub(used) >= LAST_USED_WRITE_INTERVAL_MS {
            let next = self.seal(slot, &generation, created, now, &body);
            if let Some(true) = self.backend.compare_and_set(slot, Some(version), Some(next)) {
                if let Some((new_version, _)) = self.backend.get(slot) {
                    return Some(opened(new_version, now, body));
                }
            }
        }
        Some(opened(version, used, body))
    }

    /// Writes a slot unconditionally. `created_at_ms` `None` is now (a new entry).
    /// Writes a slot unconditionally, as a new entry (a new generation).
    /// `created_at_ms` `None` is now.
    pub fn write(&self, slot: &str, body: &[u8], created_at_ms: Option<u64>) {
        let now = (self.clock)();
        let text = self.seal(slot, &random::<16>(), created_at_ms.unwrap_or(now), now, body);
        self.backend.put(slot, text);
    }

    /// Compare-and-set: writes `body` (or with `None` deletes) only while the
    /// slot still holds the entry `expected` was read from (`Opened::version`,
    /// the store's version and the entry's generation), or with `None` only
    /// while the slot is empty. A rewrite keeps the entry's generation.
    ///
    /// The generation is checked against the entry as it is now and the
    /// store's own compare-and-set is then made on its version, so an entry
    /// deleted and created again between the read and the write is refused
    /// even by a store whose versions start again at 1. A store without
    /// compare-and-set gets get, check, set.
    pub fn replace(&self, slot: &str, expected: Option<u64>, body: Option<&[u8]>, created_at_ms: Option<u64>) -> bool {
        let now = (self.clock)();
        let (store_expected, generation) = match expected {
            None => {
                if self.backend.get(slot).is_some() {
                    return false;
                }
                (None, *random::<16>())
            }
            Some(expected) => {
                let Some(current) = self.peek(slot) else {
                    return false;
                };
                if current.version != expected {
                    return false;
                }
                (Some(current.store_version), current.generation)
            }
        };
        let next = body.map(|body| self.seal(slot, &generation, created_at_ms.unwrap_or(now), now, body));
        if let Some(done) = self.backend.compare_and_set(slot, store_expected, next.clone()) {
            return done;
        }
        let current = self.backend.get(slot).map(|(version, _)| version);
        if current != store_expected {
            return false;
        }
        match next {
            Some(text) => self.backend.put(slot, text),
            None => self.backend.delete(slot),
        }
        true
    }

    pub fn remove(&self, slot: &str) {
        self.backend.delete(slot);
    }

    fn index_members_raw(&self, index_slot: &str) -> (Option<u64>, Vec<String>) {
        match self.read_inner(index_slot, false) {
            None => (None, Vec::new()),
            Some(opened) => {
                let list: Vec<String> = serde_json::from_slice(&opened.body).unwrap_or_default();
                (Some(opened.version), list)
            }
        }
    }

    // A lost compare-and-set means another writer's change landed, so every
    // round makes progress somewhere and the loop retries until its own
    // lands. A small bound (32 at first) dropped members under contention on
    // a loaded machine; the cap now only guards against a store whose
    // compare-and-set never succeeds.
    fn index_update<F: Fn(&mut Vec<String>)>(&self, index_slot: &str, change: F) {
        for round in 0..INDEX_UPDATE_ROUNDS {
            let (version, mut list) = self.index_members_raw(index_slot);
            change(&mut list);
            let body = if list.is_empty() { None } else { Some(Zeroizing::new(serde_json::to_vec(&list).unwrap_or_default())) };
            if self.replace(index_slot, version, body.as_ref().map(|b| &b[..]), None) {
                return;
            }
            if round % 8 == 7 {
                std::thread::yield_now();
            }
        }
        warn_once(&INDEX_UPDATE_WARNED, "token cache: an index update gave up after repeated compare-and-set failures");
    }

    /// Adds `member` (a slot) to the index at `index_slot`. Indexes are not
    /// subject to the lifetimes; a member whose entry is gone is pruned when
    /// the index is read.
    pub fn index_add(&self, index_slot: &str, member: &str) {
        self.index_update(index_slot, |list| {
            if !list.iter().any(|m| m == member) {
                list.push(member.to_string());
                while list.len() > MAX_INDEX_MEMBERS {
                    list.remove(0);
                }
            }
        });
    }

    pub fn index_remove(&self, index_slot: &str, member: &str) {
        self.index_update(index_slot, |list| list.retain(|m| m != member));
    }

    /// The members of an index whose entries still exist in `members` (the
    /// cache the indexed entries are in, which may be this one).
    pub fn index_members(&self, index_slot: &str, members: &SealedCache) -> Vec<String> {
        let (_, list) = self.index_members_raw(index_slot);
        let live: Vec<String> = list.iter().filter(|slot| members.backend.get(slot).is_some()).cloned().collect();
        if live.len() != list.len() {
            let gone: Vec<String> = list.into_iter().filter(|m| !live.contains(m)).collect();
            self.index_update(index_slot, |members| members.retain(|m| !gone.contains(m)));
        }
        live
    }
}

/// A sealed, bounded, in-process index of records (JSON) by id, with facets
/// (`person`, `email`, `idp_session`, ...) to find them by. Ids and facet
/// values are only ever slots (HMACs under a key generated for the index and
/// held in memory); records and facet member lists are sealed. Past
/// `max_entries` the oldest-written record goes. A Shared Signals receiver's
/// session index is one.
pub struct SealedIndex {
    records: Arc<MemoryBackend>,
    sealed: SealedCache,
    facets: SealedCache,
}

impl fmt::Debug for SealedIndex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedIndex").field("entries", &self.records.len()).finish()
    }
}

impl SealedIndex {
    pub fn new(namespace: &str, max_entries: usize) -> Self {
        let keys: Arc<dyn CacheKeyProvider> = Arc::new(MemoryKeyProvider::new());
        let records = Arc::new(MemoryBackend::new(max_entries, 0));
        let facet_store = Arc::new(MemoryBackend::new(max_entries.max(1).saturating_mul(4), 0));
        let off = Lifetimes { idle_sec: 0, absolute_sec: 0 };
        Self {
            records: records.clone(),
            sealed: SealedCache::new(namespace, records, keys.clone(), off),
            facets: SealedCache::new(namespace, facet_store, keys, off),
        }
    }

    fn facet_slot(&self, kind: &str, value: &str) -> String {
        self.facets.slot(&format!("facet-{kind}"), value)
    }

    fn open(&self, slot: &str) -> Option<(u64, Value)> {
        let opened = self.sealed.peek(slot)?;
        let value: Value = serde_json::from_slice(&opened.body).ok()?;
        Some((opened.version, value))
    }

    fn facets_of(entry: &Value) -> Vec<(String, String)> {
        entry.get("f").and_then(Value::as_array).map(|list| {
            list.iter().filter_map(|pair| Some((pair.get(0)?.as_str()?.to_string(), pair.get(1)?.as_str()?.to_string()))).collect()
        }).unwrap_or_default()
    }

    /// Adds or replaces the record under `id`, findable by each non-empty facet.
    pub fn put(&self, id: &str, record: &Value, facets: &[(&str, &str)]) {
        let slot = self.sealed.slot("record", id);
        let wanted: Vec<(String, String)> = facets.iter().filter(|(_, v)| !v.is_empty()).map(|(k, v)| (k.to_string(), v.to_string())).collect();
        if let Some((_, old)) = self.open(&slot) {
            for (kind, value) in Self::facets_of(&old) {
                if !wanted.contains(&(kind.clone(), value.clone())) {
                    self.facets.index_remove(&self.facet_slot(&kind, &value), &slot);
                }
            }
        }
        let body = Zeroizing::new(serde_json::to_vec(&json!({"r": record, "f": wanted})).unwrap_or_default());
        self.sealed.write(&slot, &body, None);
        for (kind, value) in &wanted {
            self.facets.index_add(&self.facet_slot(kind, value), &slot);
        }
    }

    /// The record under `id`.
    pub fn get(&self, id: &str) -> Option<Value> {
        self.open(&self.sealed.slot("record", id)).and_then(|(_, entry)| entry.get("r").cloned())
    }

    pub fn contains(&self, id: &str) -> bool {
        self.get(id).is_some()
    }

    /// Removes the record under `id` and answers it; of concurrent takers
    /// exactly one gets it.
    pub fn take(&self, id: &str) -> Option<Value> {
        let slot = self.sealed.slot("record", id);
        loop {
            let (version, entry) = self.open(&slot)?;
            if self.sealed.replace(&slot, Some(version), None, None) {
                for (kind, value) in Self::facets_of(&entry) {
                    self.facets.index_remove(&self.facet_slot(&kind, &value), &slot);
                }
                return entry.get("r").cloned();
            }
        }
    }

    pub fn remove(&self, id: &str) {
        let _ = self.take(id);
    }

    /// Every record findable by the facet, in no particular order.
    pub fn find(&self, kind: &str, value: &str) -> Vec<Value> {
        if value.is_empty() {
            return Vec::new();
        }
        let facet = self.facet_slot(kind, value);
        self.facets.index_members(&facet, &self.sealed).iter().filter_map(|slot| self.open(slot)).filter_map(|(_, entry)| entry.get("r").cloned()).collect()
    }

    /// Every record, oldest-written first.
    pub fn all(&self) -> Vec<Value> {
        self.records.slots_in_order().iter().filter_map(|slot| self.open(slot)).filter_map(|(_, entry)| entry.get("r").cloned()).collect()
    }

    /// How many records are held.
    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Every stored text, for a test that looks at what is held.
    pub fn raw(&self) -> Vec<String> {
        self.records.slots().iter().filter_map(|slot| self.records.raw(slot)).collect()
    }
}

/// Opt-in process hardening. A library never calls these itself: they change
/// the host process, so only the application may decide to.
pub mod hardening {
    /// Stops this process from writing a core dump (and, on Linux, from being
    /// attached to by a non-root debugger of the same user): `setrlimit
    /// (RLIMIT_CORE, 0)` and `prctl(PR_SET_DUMPABLE, 0)`.
    pub fn disable_core_dumps() -> std::io::Result<()> {
        #[cfg(unix)]
        {
            let limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
            // SAFETY: setrlimit reads the struct passed by pointer and nothing else.
            if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
            #[cfg(target_os = "linux")]
            // SAFETY: PR_SET_DUMPABLE takes integer arguments only.
            if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        }
        #[cfg(not(unix))]
        {
            Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "core dumps are not controlled on this platform"))
        }
    }

    /// Locks every page of this process into memory (`mlockall`), so keys and
    /// tokens are never written to swap. Fails without the privilege or under
    /// a low `RLIMIT_MEMLOCK`; nothing changes then.
    pub fn lock_memory() -> std::io::Result<()> {
        #[cfg(unix)]
        {
            // SAFETY: mlockall takes flags only.
            if unsafe { libc::mlockall(libc::MCL_CURRENT | libc::MCL_FUTURE) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        }
        #[cfg(not(unix))]
        {
            Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "memory locking is not available on this platform"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;
    use std::sync::Barrier;

    fn cache(backend: Arc<MemoryBackend>, keys: Arc<dyn CacheKeyProvider>) -> SealedCache {
        SealedCache::new("test", backend, keys, Lifetimes::default())
    }

    #[test]
    fn an_entry_is_sealed_and_opens_only_in_its_slot() {
        let backend = Arc::new(MemoryBackend::default());
        let c = cache(backend.clone(), Arc::new(MemoryKeyProvider::new()));
        let a = c.slot("session", "sess-a");
        let b = c.slot("session", "sess-b");
        assert!(!a.contains("sess-a"), "a slot is never the raw identifier");
        c.write(&a, b"secret-token-value", None);
        let raw = backend.raw(&a).unwrap();
        assert!(!raw.contains("secret-token-value"));
        let envelope: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(envelope["v"], 1);
        assert_eq!(URL_SAFE_NO_PAD.decode(envelope["nonce"].as_str().unwrap()).unwrap().len(), 12);
        assert_eq!(&c.read(&a).unwrap().body[..], b"secret-token-value");
        // Moved to another slot, it does not open, and is deleted there.
        backend.put(&b, raw.clone());
        assert!(c.read(&b).is_none());
        assert!(backend.raw(&b).is_none());
        // Another namespace does not open it either.
        let other = SealedCache::new("other", backend.clone(), Arc::new(MemoryKeyProvider::new()), Lifetimes::default());
        backend.put(&a, raw);
        assert!(other.read(&a).is_none());
    }

    #[test]
    fn every_write_has_a_fresh_nonce() {
        let backend = Arc::new(MemoryBackend::default());
        let c = cache(backend.clone(), Arc::new(MemoryKeyProvider::new()));
        let slot = c.slot("session", "x");
        let mut seen = std::collections::HashSet::new();
        for _ in 0..200 {
            c.write(&slot, b"same", None);
            let envelope: Value = serde_json::from_str(&backend.raw(&slot).unwrap()).unwrap();
            assert!(seen.insert(envelope["nonce"].as_str().unwrap().to_string()));
        }
    }

    #[test]
    fn a_legacy_or_tampered_entry_is_no_entry_and_is_deleted() {
        let backend = Arc::new(MemoryBackend::default());
        let c = cache(backend.clone(), Arc::new(MemoryKeyProvider::new()));
        let slot = c.slot("session", "x");
        backend.put(&slot, "{\"access_token\":\"plain\"}".into());
        assert!(c.read(&slot).is_none());
        assert!(backend.raw(&slot).is_none());
        c.write(&slot, b"body", None);
        let mut envelope: Value = serde_json::from_str(&backend.raw(&slot).unwrap()).unwrap();
        let mut ct = URL_SAFE_NO_PAD.decode(envelope["ct"].as_str().unwrap()).unwrap();
        ct[0] ^= 1;
        envelope["ct"] = json!(URL_SAFE_NO_PAD.encode(ct));
        backend.put(&slot, envelope.to_string());
        assert!(c.read(&slot).is_none());
        assert!(backend.raw(&slot).is_none());
    }

    /// A key provider over a KMS that can be down, counting its lookups.
    struct FlakyKeys {
        inner: MemoryKeyProvider,
        down: AtomicBool,
        lookups: AtomicU64,
    }

    impl CacheKeyProvider for FlakyKeys {
        fn current(&self) -> (String, CacheKey) {
            self.inner.current()
        }

        fn by_id(&self, kid: &str) -> Result<Option<CacheKey>, String> {
            self.lookups.fetch_add(1, Ordering::SeqCst);
            if self.down.load(Ordering::SeqCst) {
                return Err("the KMS is unreachable".into());
            }
            self.inner.by_id(kid)
        }

        fn index_key(&self) -> CacheKey {
            self.inner.index_key()
        }
    }

    #[test]
    fn a_key_provider_outage_is_a_miss_and_keeps_the_entry() {
        let backend = Arc::new(MemoryBackend::default());
        let keys = Arc::new(FlakyKeys { inner: MemoryKeyProvider::new(), down: AtomicBool::new(false), lookups: AtomicU64::new(0) });
        let c = cache(backend.clone(), keys.clone());
        let slot = c.slot("session", "x");
        c.write(&slot, b"tokens", None);
        keys.down.store(true, Ordering::SeqCst);
        assert!(c.read(&slot).is_none(), "no key now: a miss");
        assert!(c.peek(&slot).is_none());
        assert!(!c.replace(&slot, Some(1), Some(b"other"), None));
        assert!(backend.raw(&slot).is_some(), "the entry is kept through the outage");
        keys.down.store(false, Ordering::SeqCst);
        assert_eq!(&c.read(&slot).unwrap().body[..], b"tokens", "and reads again once the KMS is back");
    }

    #[test]
    fn an_unknown_kid_is_a_miss_and_keeps_the_entry() {
        let backend = Arc::new(MemoryBackend::default());
        let c = cache(backend.clone(), Arc::new(MemoryKeyProvider::new()));
        let other = cache(backend.clone(), Arc::new(MemoryKeyProvider::new()));
        let slot = c.slot("session", "x");
        c.write(&slot, b"tokens", None);
        let theirs = other.slot("session", "x");
        backend.put(&theirs, backend.raw(&slot).unwrap());
        assert!(other.read(&theirs).is_none());
        assert!(backend.raw(&theirs).is_some(), "an entry under a kid this process does not know is kept");
    }

    /// A store whose versions start again at 1 for a slot written after a
    /// delete, as a SQL table's row version might.
    #[derive(Default)]
    struct RestartingVersions {
        rows: Mutex<HashMap<String, (u64, String)>>,
    }

    impl CacheBackend for RestartingVersions {
        fn get(&self, slot: &str) -> Option<(u64, String)> {
            self.rows.lock().unwrap().get(slot).cloned()
        }

        fn put(&self, slot: &str, value: String) {
            let mut rows = self.rows.lock().unwrap();
            let version = rows.get(slot).map(|(v, _)| v + 1).unwrap_or(1);
            rows.insert(slot.to_string(), (version, value));
        }

        fn delete(&self, slot: &str) {
            self.rows.lock().unwrap().remove(slot);
        }

        fn compare_and_set(&self, slot: &str, expected: Option<u64>, next: Option<String>) -> Option<bool> {
            let mut rows = self.rows.lock().unwrap();
            if rows.get(slot).map(|(v, _)| *v) != expected {
                return Some(false);
            }
            match next {
                Some(value) => {
                    let version = expected.map(|v| v + 1).unwrap_or(1);
                    rows.insert(slot.to_string(), (version, value));
                }
                None => {
                    rows.remove(slot);
                }
            }
            Some(true)
        }
    }

    #[test]
    fn a_refresh_never_overwrites_a_session_created_again_in_a_store_whose_versions_restart() {
        let backend = Arc::new(RestartingVersions::default());
        let c = SealedCache::new("test", backend.clone(), Arc::new(MemoryKeyProvider::new()), Lifetimes::default());
        let slot = c.slot("session", "x");
        c.write(&slot, b"first sign-in", None);
        // A refresh reads the session ...
        let read = c.read(&slot).unwrap();
        assert_eq!(backend.get(&slot).unwrap().0, 1);
        // ... it is revoked and the person signs in again: version 1 again.
        c.remove(&slot);
        c.write(&slot, b"second sign-in", None);
        assert_eq!(backend.get(&slot).unwrap().0, 1, "the store's version restarted");
        // ... and the refresh's write-back is refused.
        assert!(!c.replace(&slot, Some(read.version), Some(b"revoked tokens"), None));
        assert_eq!(&c.read(&slot).unwrap().body[..], b"second sign-in");
        // A rewrite of the same entry keeps its generation and still works.
        let now = c.read(&slot).unwrap();
        assert!(c.replace(&slot, Some(now.version), Some(b"rotated"), None));
        assert_eq!(&c.read(&slot).unwrap().body[..], b"rotated");
    }

    #[test]
    fn eviction_at_capacity_opens_nothing() {
        let backend = Arc::new(MemoryBackend::new(100, 0));
        let keys = Arc::new(FlakyKeys { inner: MemoryKeyProvider::new(), down: AtomicBool::new(false), lookups: AtomicU64::new(0) });
        let c = cache(backend.clone(), keys.clone());
        let first = c.slot("session", "0");
        for i in 0..1000 {
            c.write(&c.slot("session", &i.to_string()), b"x", None);
        }
        assert_eq!(keys.lookups.load(Ordering::SeqCst), 0, "no entry was decrypted to make room");
        assert_eq!(backend.len(), 100);
        assert_eq!(backend.stats().evicted, 900);
        assert!(backend.raw(&first).is_none(), "the oldest went first");
        assert!(backend.raw(&c.slot("session", "999")).is_some());
    }

    #[test]
    fn static_keys_rotate_and_two_processes_share_them() {
        let backend = Arc::new(MemoryBackend::default());
        let index = [7u8; 32];
        let old = StaticKeyProvider::new(&index, &[("k1", &[1u8; 32])]).unwrap();
        let new = StaticKeyProvider::new(&index, &[("k2", &[2u8; 32]), ("k1", &[1u8; 32])]).unwrap();
        let one = cache(backend.clone(), Arc::new(old));
        let two = cache(backend.clone(), Arc::new(new));
        let slot = one.slot("session", "s");
        assert_eq!(slot, two.slot("session", "s"), "the index key is stable across rotation");
        one.write(&slot, b"v1", None);
        assert_eq!(&two.read(&slot).unwrap().body[..], b"v1", "an older key still reads");
        two.write(&slot, b"v2", None);
        let envelope: Value = serde_json::from_str(&backend.raw(&slot).unwrap()).unwrap();
        assert_eq!(envelope["kid"], "k2", "writes use the current key");
        assert!(one.read(&slot).is_none(), "a process without k2 cannot read it");
        assert!(backend.raw(&slot).is_some(), "and does not delete it: a rolling rotation");
        assert_eq!(&two.read(&slot).unwrap().body[..], b"v2");
        assert!(StaticKeyProvider::new(&index, &[("k", &[1u8; 16])]).is_err());
        assert!(StaticKeyProvider::new(&[1u8; 8], &[("k", &[1u8; 32])]).is_err());
        let text = StaticKeyProvider::from_text(&URL_SAFE_NO_PAD.encode([7u8; 32]), &[("k1", &URL_SAFE_NO_PAD.encode([1u8; 32]))]).unwrap();
        assert_eq!(cache(backend, Arc::new(text)).slot("session", "s"), slot);
    }

    #[test]
    fn lifetimes_are_checked_at_read() {
        let now = Arc::new(AtomicU64::new(1_000_000));
        let clock = {
            let now = now.clone();
            Arc::new(move || now.load(Ordering::SeqCst))
        };
        let backend = Arc::new(MemoryBackend::default());
        let c = SealedCache::new("t", backend.clone(), Arc::new(MemoryKeyProvider::new()), Lifetimes { idle_sec: 100, absolute_sec: 1000 }).with_clock(clock);
        let slot = c.slot("session", "x");
        c.write(&slot, b"b", None);
        now.fetch_add(99_000, Ordering::SeqCst);
        let first = c.read(&slot).unwrap();
        assert_eq!(first.last_used_at_ms, now.load(Ordering::SeqCst), "a read after a minute records the use");
        now.fetch_add(99_000, Ordering::SeqCst);
        assert!(c.read(&slot).is_some(), "used within the idle timeout");
        now.fetch_add(100_000, Ordering::SeqCst);
        assert!(c.read(&slot).is_none(), "idle too long");
        assert!(backend.raw(&slot).is_none(), "and deleted");
        c.write(&slot, b"b", None);
        for _ in 0..11 {
            now.fetch_add(90_000, Ordering::SeqCst);
            assert!(c.read(&slot).is_some());
        }
        now.fetch_add(90_000, Ordering::SeqCst);
        assert!(c.read(&slot).is_none(), "past the absolute lifetime, however recently used");
        let off = SealedCache::new("t", backend, Arc::new(MemoryKeyProvider::new()), Lifetimes { idle_sec: 0, absolute_sec: 0 });
        let slot = off.slot("session", "y");
        off.write(&slot, b"b", Some(0));
        assert!(off.read(&slot).is_some(), "0 turns both off");
    }

    #[test]
    fn compare_and_set_is_exact_and_never_resurrects() {
        let backend = Arc::new(MemoryBackend::default());
        let c = cache(backend, Arc::new(MemoryKeyProvider::new()));
        let slot = c.slot("session", "x");
        assert!(c.replace(&slot, None, Some(b"one"), None));
        assert!(!c.replace(&slot, None, Some(b"two"), None));
        let v = c.read(&slot).unwrap().version;
        c.remove(&slot);
        assert!(!c.replace(&slot, Some(v), Some(b"stale"), None), "a deleted entry is not written back");
        assert!(c.read(&slot).is_none());
        c.write(&slot, b"again", None);
        assert!(!c.replace(&slot, Some(v), Some(b"stale"), None), "nor over a new entry in the same slot");
    }

    #[test]
    fn concurrency_compare_and_set_admits_one_writer_per_version() {
        let backend = Arc::new(MemoryBackend::default());
        let c = Arc::new(cache(backend, Arc::new(MemoryKeyProvider::new())));
        let slot = c.slot("session", "x");
        for round in 0..50 {
            c.write(&slot, b"base", None);
            let version = c.read(&slot).unwrap().version;
            let barrier = Arc::new(Barrier::new(8));
            let wins: usize = (0..8)
                .map(|i| {
                    let (c, barrier, slot) = (c.clone(), barrier.clone(), slot.clone());
                    std::thread::spawn(move || {
                        barrier.wait();
                        c.replace(&slot, Some(version), Some(format!("{round}-{i}").as_bytes()), None) as usize
                    })
                })
                .collect::<Vec<_>>()
                .into_iter()
                .map(|h| h.join().unwrap())
                .sum();
            assert_eq!(wins, 1, "round {round}");
        }
    }

    #[test]
    fn concurrency_an_index_loses_no_member() {
        let backend = Arc::new(MemoryBackend::default());
        let c = Arc::new(cache(backend, Arc::new(MemoryKeyProvider::new())));
        let index = c.slot("sub", "alice");
        let barrier = Arc::new(Barrier::new(8));
        let handles: Vec<_> = (0..8)
            .map(|t| {
                let (c, barrier, index) = (c.clone(), barrier.clone(), index.clone());
                std::thread::spawn(move || {
                    barrier.wait();
                    for i in 0..25 {
                        let member = c.slot("session", &format!("{t}-{i}"));
                        c.write(&member, b"x", None);
                        c.index_add(&index, &member);
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(c.index_members(&index, &c).len(), 200);
        let gone = c.slot("session", "0-0");
        c.remove(&gone);
        assert_eq!(c.index_members(&index, &c).len(), 199, "a member whose entry is gone is pruned");
    }

    #[test]
    fn a_sealed_index_finds_by_facet_and_holds_nothing_in_the_clear() {
        let index = SealedIndex::new("t", 3);
        index.put("local-1", &json!({"id": "local-1", "person": "alice"}), &[("person", "alice"), ("email", "a@example.com")]);
        index.put("local-2", &json!({"id": "local-2", "person": "alice"}), &[("person", "alice")]);
        index.put("local-3", &json!({"id": "local-3", "person": "bob"}), &[("person", "bob")]);
        assert_eq!(index.find("person", "alice").len(), 2);
        assert_eq!(index.find("email", "a@example.com").len(), 1);
        for raw in index.raw() {
            assert!(!raw.contains("alice") && !raw.contains("local-"));
        }
        // A replaced record leaves its old facets.
        index.put("local-1", &json!({"id": "local-1", "person": "carol"}), &[("person", "carol")]);
        assert_eq!(index.find("person", "alice").len(), 1);
        assert_eq!(index.find("person", "carol").len(), 1);
        assert_eq!(index.take("local-2").unwrap()["id"], "local-2");
        assert!(index.take("local-2").is_none());
        assert!(index.find("person", "alice").is_empty());
        index.put("local-4", &json!({"id": "local-4"}), &[]);
        index.put("local-5", &json!({"id": "local-5"}), &[]);
        assert_eq!(index.len(), 3, "bounded, oldest first");
        assert!(index.get("local-3").is_none());
        let ids: Vec<String> = index.all().iter().map(|r| r["id"].as_str().unwrap().to_string()).collect();
        assert_eq!(ids, vec!["local-1", "local-4", "local-5"]);
    }

    #[test]
    fn concurrency_a_sealed_index_gives_a_record_to_one_taker() {
        let index = Arc::new(SealedIndex::new("t", 10_000));
        for round in 0..50 {
            let id = format!("r{round}");
            index.put(&id, &json!({"id": id}), &[("person", "p")]);
            let barrier = Arc::new(Barrier::new(6));
            let got: usize = (0..6)
                .map(|_| {
                    let (index, barrier, id) = (index.clone(), barrier.clone(), id.clone());
                    std::thread::spawn(move || {
                        barrier.wait();
                        index.take(&id).is_some() as usize
                    })
                })
                .collect::<Vec<_>>()
                .into_iter()
                .map(|h| h.join().unwrap())
                .sum();
            assert_eq!(got, 1);
        }
        assert!(index.find("person", "p").is_empty());
    }

    #[test]
    fn keys_and_bodies_are_redacted() {
        let keys = MemoryKeyProvider::new();
        let text = format!("{keys:?}");
        assert!(text.contains("[redacted]"));
        let (_, key) = keys.current();
        assert!(!text.contains(&hex(&key[..])));
        let s = StaticKeyProvider::new(&[9u8; 32], &[("k", &[3u8; 32])]).unwrap();
        assert!(!format!("{s:?}").contains("3, 3"));
        assert_eq!(redact(""), "");
        assert_eq!(redact("x"), "[redacted]");
    }

    #[test]
    fn the_hardening_helpers_are_opt_in() {
        // Opt-in only, and never called here: they would change the test
        // process. That they exist with these signatures is the check.
        let _: fn() -> std::io::Result<()> = hardening::lock_memory;
        let _: fn() -> std::io::Result<()> = hardening::disable_core_dumps;
    }
}
