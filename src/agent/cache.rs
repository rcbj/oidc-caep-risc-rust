// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//! What an agent keeps between calls, all of it short-lived: the access token
//! for one service, and an identity assertion whose transaction waits for a
//! person. Sealed like the sign-ins (`token_cache.rs`), in a namespace of its
//! own. An entry's slot names the sign-in it came from, so once that session
//! ended or was replaced there is nothing left that leads to the entry.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use zeroize::Zeroizing;

use super::IdentityAssertion;
use crate::rp::Access;
use crate::token_cache::{CacheBackend, CacheKeyProvider, Lifetimes, MemoryBackend, MemoryKeyProvider, SealedCache};
use crate::value::{as_f64, map_str, JsonMap};

pub const AGENT_NAMESPACE: &str = "oidc-caep-risc/agent";
pub(crate) const MAX_ENTRIES: usize = 10_000;

/// A token is used while it has more than this many seconds left.
pub(crate) const MARGIN_SEC: f64 = 30.0;
/// An assertion is spent at once, so it needs less.
pub(crate) const ASSERTION_MARGIN_SEC: f64 = 10.0;

pub(crate) struct AgentCache {
    backend: Arc<dyn CacheBackend>,
    keys: Arc<dyn CacheKeyProvider>,
    longest_sec: u64,
    reader: SealedCache,
}

impl AgentCache {
    pub(crate) fn new(shared: Option<(Arc<dyn CacheBackend>, Arc<dyn CacheKeyProvider>)>, longest_sec: u64) -> Self {
        let (backend, keys) = shared.unwrap_or_else(|| (Arc::new(MemoryBackend::new(MAX_ENTRIES, longest_sec)), Arc::new(MemoryKeyProvider::new())));
        let reader = Self::sealed(&backend, &keys, longest_sec);
        Self { backend, keys, longest_sec, reader }
    }

    fn sealed(backend: &Arc<dyn CacheBackend>, keys: &Arc<dyn CacheKeyProvider>, life_sec: u64) -> SealedCache {
        SealedCache::new(AGENT_NAMESPACE, backend.clone(), keys.clone(), Lifetimes { idle_sec: 0, absolute_sec: life_sec })
    }

    pub(crate) fn slot(&self, kind: &str, id: &str) -> String {
        self.reader.slot(kind, id)
    }

    fn read(&self, slot: &str, margin: f64) -> Option<JsonMap> {
        let opened = self.reader.read(slot)?;
        let entry: Value = serde_json::from_slice(&opened.body).ok()?;
        let entry = entry.as_object()?.clone();
        if entry.get("expires_at").and_then(as_f64).is_none_or(|at| at - super::now_sec() <= margin) {
            return None;
        }
        Some(entry)
    }

    // The store is told the entry's own end, so it drops it then.
    fn write(&self, slot: &str, expires_at: Option<f64>, margin: f64, entry: Value) {
        let left = expires_at.map_or(0.0, |at| at - super::now_sec());
        if left <= margin || self.longest_sec == 0 {
            return;
        }
        let life = (left.ceil() as u64).min(self.longest_sec);
        let body = Zeroizing::new(serde_json::to_vec(&entry).unwrap_or_default());
        Self::sealed(&self.backend, &self.keys, life).write(slot, &body, None);
    }

    pub(crate) fn access(&self, slot: &str) -> Option<Access> {
        let entry = self.read(slot, MARGIN_SEC)?;
        Some(Access { access_token: map_str(&entry, "token"), token_type: map_str(&entry, "token_type"), expires_at: entry.get("expires_at").and_then(as_f64), scope: map_str(&entry, "scope") })
    }

    pub(crate) fn keep_access(&self, slot: &str, access: &Access) {
        self.write(slot, access.expires_at, MARGIN_SEC, json!({"token": access.access_token, "token_type": access.token_type, "scope": access.scope, "expires_at": access.expires_at}));
    }

    pub(crate) fn assertion(&self, slot: &str) -> Option<IdentityAssertion> {
        let entry = self.read(slot, ASSERTION_MARGIN_SEC)?;
        IdentityAssertion::read(&map_str(&entry, "token")).ok()
    }

    pub(crate) fn keep_assertion(&self, slot: &str, assertion: &IdentityAssertion) {
        self.write(slot, Some(assertion.expires_at), ASSERTION_MARGIN_SEC, json!({"token": assertion.token, "expires_at": assertion.expires_at}));
    }

    pub(crate) fn forget(&self, slot: &str) {
        self.backend.delete(slot);
    }
}

/// One lock per slot with a request in flight, so callers who want the same
/// token cause one request and nobody else waits.
#[derive(Default)]
pub(crate) struct Flights(Mutex<HashMap<String, Arc<Mutex<()>>>>);

impl Flights {
    pub(crate) fn alone<T>(&self, slot: &str, work: impl FnOnce() -> T) -> T {
        let flight = Arc::clone(self.0.lock().unwrap_or_else(|e| e.into_inner()).entry(slot.to_string()).or_default());
        // Dropped on every way out, a panic included.
        struct Leave<'a>(&'a Flights, &'a str, Option<Arc<Mutex<()>>>);
        impl Drop for Leave<'_> {
            fn drop(&mut self) {
                let mut held = self.0 .0.lock().unwrap_or_else(|e| e.into_inner());
                self.2.take();
                if held.get(self.1).is_some_and(|flight| Arc::strong_count(flight) == 1) {
                    held.remove(self.1);
                }
            }
        }
        let leave = Leave(self, slot, Some(flight));
        let _one = leave.2.as_ref().map(|flight| flight.lock().unwrap_or_else(|e| e.into_inner()));
        work()
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.0.lock().unwrap().len()
    }
}
