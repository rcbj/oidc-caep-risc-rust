---
title: Token cache security
---

# Token cache security

The relying party keeps each completed sign-in (the ID token, its claims, the access token and the refresh token) in a session store, under a session identifier the application chooses. Applications need these tokens, so the cache keeps all of them. What changes is how they are kept. Everything below is in `src/token_cache.rs` and `src/rp.rs`. `token_cache.rs` is the same file in the four Rust client libraries (oidc-caep-risc-rust, gnap-caep-risc-rust, saml2-sp-rust, wsfed-caep-rust).

**A fresh install needs nothing new.** With only the required configuration (issuer, client, redirect URI), the library works as it did before. It needs no key, no external store, no KMS and no Shared Signals transmitter. Every feature that needs something from outside the process is off until the application turns it on.

## Defaults

| Feature | Default | How to change it |
|---|---|---|
| Encrypted entries in the built-in `MemorySessionStore` | **On**, with a random 256-bit key generated when the store is built and held only in memory | Nothing to set |
| Hashed slot keys | **On**: an HMAC-SHA-256 of the session id, or SHA-256 for an application's own store | Nothing to set |
| Idle timeout | **On**, 24 hours (`sessionIdleTimeoutSec` `86400`) | `0` turns it off |
| Absolute lifetime | **On**, 30 days (`sessionAbsoluteLifetimeSec` `2592000`) | `0` turns it off |
| Time to live since the last write (unchanged) | 24 hours (`sessionTtlSec` `86400`) | `0` turns it off |
| Size bound (unchanged) | 10000 entries (`sessionMaxEntries`) | 1 or more |
| Single-flight refresh and compare-and-set write-back | **On** in the built-in stores | An application store gets get, check, set (below) |
| Redaction of tokens and keys in `Debug` | **On** | Nothing to set |
| Wiping key and plaintext buffers (`zeroize`) | **On** | Nothing to set |
| Revocation on Shared Signals events | **On once the application builds a `SignalsReceiver` with `relying_party`**. Without a receiver nothing changes | `ReceiverOptions::revoke_on` |
| A key for a store shared by several processes | **Off** | `EncryptedSessionStore` with a `CacheKeyProvider` |
| Process hardening (no core dumps, locked memory) | **Off** | `hardening::disable_core_dumps()`, `hardening::lock_memory()` |
| DPoP | `auto` (unchanged; it was already the default) | `dpop`: `auto`, `always`, `never` |

## Encrypted entries

Every entry the library's stores hold is an envelope:

```json
{"v": 1, "kid": "<key id>", "nonce": "<12 random bytes, base64url>", "ct": "<AES-256-GCM ciphertext and tag, base64url>", "m": "<sign-in marker, base64url>"}
```

`m` is the sign-in marker: a digest of the entry's write-once generation, kept when the entry is touched or re-sealed and new when it is written again. It is not a secret and is never trusted for a read.

The cipher is RustCrypto's `aes-gcm`, with a fresh random nonce for every write. The additional authenticated data is the UTF-8 of `iya-token-cache/v1`, the store namespace (`oidc-caep-risc/session`), the hashed slot key and the `kid`, each prefixed with its 4-byte big-endian length. An envelope copied to another slot or another namespace does not open. The plaintext carries `createdAt` and `lastUsedAt` with the sign-in.

An entry that is malformed or fails authentication is treated as no session, and it is deleted. That covers a legacy plaintext entry and a tampered or moved envelope. The user signs in again, and the application has no error to handle. An entry whose key is not available is also treated as no session, but it is **kept**. That covers a `kid` this process does not know yet during a rolling rotation, and a key provider that returns an error, such as a KMS outage. The entry can be read again once the key is available.

## Key providers

```rust
pub trait CacheKeyProvider: Send + Sync {
    fn current(&self) -> (String, CacheKey);        // writes use this key
    fn by_id(&self, kid: &str) -> Result<Option<CacheKey>, String>; // reads use the entry's key; Ok(None) unknown, Err unavailable
    fn index_key(&self) -> CacheKey;                // slot hashes; never rotate it
}
```

- **`MemoryKeyProvider`** (the default) generates a random key and a random index key when it is built. They are held only in memory, never exported and never printed. Entries written under them are unreadable to another process and after a restart, which is what a memory store is.
- **`StaticKeyProvider`** (opt-in) is for a store several processes share. Build it with `StaticKeyProvider::new(index_secret, &[("k2", new_secret), ("k1", old_secret)])`, or with `from_text` for base64url text from your configuration or secret store. Every secret is at least 32 bytes. The first key is current. Older keys are still read, so after a rotation an old entry stays readable until it expires. Keep the index secret the same across rotations.
- **A KMS**: implement `CacheKeyProvider` over it in the application. This crate never depends on a KMS or store SDK.

## A store several processes share

Implement `CacheBackend` over your store (Redis, SQL or any other). It stores opaque text by slot, with a version that changes on every write:

```rust
pub trait CacheBackend: Send + Sync {
    fn get(&self, slot: &str) -> Option<(u64, String)>;
    fn put(&self, slot: &str, value: String);
    fn delete(&self, slot: &str);
    fn compare_and_set(&self, slot: &str, expected: Option<u64>, next: Option<String>) -> Option<bool> { None }
}

let store = EncryptedSessionStore::new(Arc::new(MyRedis::new()), Arc::new(StaticKeyProvider::from_text(&index, &[("k1", &key)])?), Lifetimes::default());
rp.set_session_store(Arc::new(store));
```

`compare_and_set` writes only while the slot's version is `expected` (`None` means only while the slot is empty). Without it, the cache falls back to get, check, set, which a concurrent writer can interleave with. `MemoryBackend` implements it, and its versions are never reused. Your store's versions may start again at 1 after a delete. Each entry also carries a random generation, drawn when the entry is created and kept by every rewrite, and the version the cache reports combines the two. So a refresh that read a session that was then revoked and signed in again cannot overwrite the new session. At capacity `MemoryBackend` drops the oldest entry from plaintext, identifier-free metadata (the write order), without opening any entry.

**An application `SessionStore` without a key keeps working.** A store of your own that implements only `get`, `set` and `remove` behaves as before with two differences. It is handed `token_cache::sha256_slot(...)` of each session id (`RelyingParty::session_store_key`), never the id itself. The relying party also writes one warning on standard error, naming `EncryptedSessionStore`. Its entries are not encrypted.

**Upgrading changes slot keys.** Sessions already in a persistent application store are under the raw session id, so each of those users signs in once again after the upgrade.

## Hashed slot keys and indexes

A store never sees a session id. The slot is `session.` followed by the base64url HMAC-SHA-256, under the index key, of the format, the namespace, the kind and the id. The library also records each sign-in under its person (`sub`) and its provider session (`sid`, and the person with the `sid`). The index slots are hashed the same way and their member lists are sealed. A Shared Signals event uses these indexes to reach every process that shares the store. A member whose entry is gone is pruned when its index is read.

## Lifetimes

Each entry carries `createdAt` and `lastUsedAt`, and every read checks them against `sessionIdleTimeoutSec` (default 24 hours) and `sessionAbsoluteLifetimeSec` (default 30 days). `0` turns either one off. An expired entry is deleted and reported as no session. There are no timers. A read writes `lastUsedAt` back at most once a minute, by compare-and-set, so reads stay cheap. A refresh keeps the entry's `createdAt`, so the absolute lifetime runs from the sign-in. For `EncryptedSessionStore`, pass `Lifetimes { idle_sec, absolute_sec }`.

## Refresh

- **Single-flight per session** inside the process. One refresh runs at a time, and concurrent callers wait and read its result.
- **Compare-and-set write-back** against the version that was read. A refresh never brings back an entry that was deleted while it ran (a sign-out or a revocation, in this process or another one). It also never overwrites a new sign-in, or another process's refresh, under the same id.
- **A rotation race.** When the provider answers `invalid_grant` for the refresh token just sent, the store is read again for up to `REFRESH_RACE_GRACE_MS` (1 second). If another process already rotated the token, its tokens are used. Otherwise the entry is deleted and the user is signed out.

## Revocation on Shared Signals

A `SignalsReceiver` built with `relying_party` removes the affected entries through the store, so every process sharing it sees the removal. It also keeps what it already did (`end_on`, `on_end` and the sessions it tracks). `ReceiverOptions::revoke_on` defaults to `default_revoking_events()`:

| Event | What is removed |
|---|---|
| CAEP `session-revoked` | The provider session named by `sid`, and only the person's when the event names the person too. Otherwise every session of the person |
| CAEP `credential-change`, `token-claims-change` | Every session of the person. The next request refreshes or signs in again |
| RISC `sessions-revoked`, `account-disabled`, `account-purged`, `credential-compromise`, `identifier-changed` | Every session of the person |

`identifier-changed` is acted on when the stream delivers it. Add it to `events_requested` to ask for it. `RelyingParty::remove_sessions_of_subject`, `remove_sessions_of_sid` and `remove_sessions_of_subject_sid` do the same removals for the application. They return `Result<usize, String>`. When a removal fails (a store or key error), the receiver does not acknowledge the SET, so the transmitter delivers it again. The rules for that:

- **Callbacks after removals.** The library's own removals run first, then `onEndSessions`. A callback that panics is logged and the SET is acknowledged. If a removal fails after others succeeded, the callback hears now of the sessions already removed (a panic is logged and swallowed), and the SET is left for redelivery.
- **A pass goes on.** A removal pass continues past an entry it cannot read (an unknown key id) and reports the error once at the end.
- **The redelivery bound.** A SET whose removal keeps failing stays unacknowledged for 15 minutes from its first failure. After that it is refused, and its removal (event, subject, cutoff) goes on a local retry list of at most 10,000 entries (the oldest is dropped, with a log line). The list is retried at each poll, at most 100 entries or 2 seconds per poll, in rotation (a tried entry that fails moves to the back); the list going past the budget is logged once. The first-failure map is bounded at 10,000; a SET evicted from it that fails again is past the bound. So is a SET issued more than 15 minutes ago (now − `iat`), whatever the map remembers.
- **An entry this process cannot open.** Within the bound it is not deleted: the removal fails and the SET is redelivered. Past the bound, the retry deletes only the entries captured at the first failure that still carry the same sign-in marker, by compare-and-set. A newer sign-in is kept. An unreadable entry that was not on the person's list at the first failure is a newer sign-in, kept, and not a failure. If the list itself could not be read then, nothing was captured: the retry waits until a delivery or retry can read the list, and that first readable listing becomes the capture. A removal still on the retry list once the redelivery bound, the absolute session lifetime and 60 seconds have passed since its first failure is dropped, logged once: every session it could still end has expired by then.
- **A sign-out never fails on a key problem.** `remove_session` deletes the slot without opening it.
- **What a retried removal ends.** Only sessions signed in at or before min(the SET's `iat`, its first failure) plus 60 seconds. The sign-in time is kept across refreshes, inside the sealed record. A session whose sign-in time is unknown (an application store that does not record it) counts as covered. `SessionStore::index_session` and `remove_indexed` return `Result` too, and a sign-in whose session cannot be indexed is refused, not kept unlisted.

## Redaction

`Login`, `Access`, `Transaction` and `EndSessionOptions` print `[redacted]` in place of every token, the code verifier, the nonce and the session id. The key providers, `SealedCache`, `EncryptedSessionStore` and `MemorySessionStore` never print a key. The library's error messages carry no token, secret or key.


## Indexes, bounds and versions

- An index list (person, session or grant to entries) is never read as empty, and never overwritten, while its key is unavailable. The operation reports `KeyUnavailable` instead.
- An entry is listed in its indexes before it is written. A listed member whose entry does not exist yet is not pruned for 60 seconds. So a failure part-way leaves a listed entry that does not exist, never a stored entry that an event cannot find.
- At the size bound, an entry past its expiry goes first, then the oldest-written. The choice is made from plaintext, identifier-free metadata, without opening any entry. A sealed index removes an entry together with its index rows, and a live entry's index row is never dropped to make room.
- Versions are below 2^53, so they survive JSON, and they are never reused.
- Base64url is canonical: a padded or otherwise non-canonical envelope is malformed.
- An account-wide event that names `{user, session}` ends every session of the person. Only CAEP `session-revoked` is narrowed to the session it names. An email is matched only when verified: the library keeps a person's email only when `email_verified` is the boolean `true`, and an email an application passes to `track` must be a verified one. An account-wide event that names only a session ends every session at that provider session and every session of the people who own one there, whether this receiver tracks them or another process signed them in (their subjects are read from the store's `sid` index).
- A SET ends only sessions signed in at or before min(its `iat`, its arrival) plus 60 seconds, so a late SET does not end a newer sign-in. The sign-in time is kept when a session is tracked again or refreshed, and is sealed with the record; a session whose sign-in time is unknown counts as covered. An `iat` that is not a finite, positive time is treated as absent (the arrival is used). A bare opaque subject is the person's `sub`.

## What an agent keeps

An [`Agent`](agents.md) keeps two more kinds of entry, both short-lived, in a cache of its own (`src/agent/cache.rs`). They are sealed the same way, in the namespace `oidc-caep-risc/agent`, so an entry of one cache never opens in the other.

- **The access token for one service**, for at most 15 minutes (`AgentOptions::keep_sec`) and never past its own lifetime.
- **An identity assertion whose transaction waits for a person**, until it is spent or expires.

The access token of an approved transaction is good for one call and is never kept. An entry's slot is derived from the sign-in it came from, so when that session ends or is replaced, nothing leads to the entry any more. By default the entries are in this process's memory under a random key. `AgentOptions::store` takes a shared backend with its keys.

## Accepted limits

- **Seals per key.** Every write is AES-256-GCM under a fresh random 96-bit nonce, which is safe for about 2^32 seals under one key. A sign-in's last-used time is written back at most once a minute (`LAST_USED_WRITE_INTERVAL_MS`), so a busy store shared under one `StaticKeyProvider` key re-seals every active entry each minute. Rotate `current()` (put a new key first) well before a key has sealed 2^32 entries; the process key of the default provider lives only as long as the process.
- **Replay of an old envelope.** Someone who can write to the store can put back an envelope it read earlier, and it opens, because it was sealed under a key still read: the AEAD binds an envelope to its namespace, slot and key, not to a moment. That can bring a removed session back. It is bounded by the absolute lifetime, which is sealed inside the envelope and checked at every read. Protect write access to the store; this is an accepted limit of the design.

## Wiping, and process hardening

Keys are `Zeroizing<[u8; 32]>`, so they are wiped when dropped. The serialized sign-in, every decrypted plaintext and the refresh token sent are `Zeroizing` too. The `String` fields of `Login` are the application's, and the library does not wipe them.

`token_cache::hardening` is **opt-in**. The library never calls it, because it changes the host process:

- `disable_core_dumps()` calls `setrlimit(RLIMIT_CORE, 0)` and, on Linux, `prctl(PR_SET_DUMPABLE, 0)`.
- `lock_memory()` calls `mlockall(MCL_CURRENT | MCL_FUTURE)`. It needs the privilege or a large enough `RLIMIT_MEMLOCK`.
