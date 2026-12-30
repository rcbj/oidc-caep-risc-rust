// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

pub mod agent;
#[cfg(feature = "tokio")]
mod async_api;
mod b64;
mod config;
mod cryptotable;
mod discovery;
mod dpop;
mod error;
mod hpke_kems;
mod http;
mod http_url;
mod idtoken;
mod jwe;
mod joseprovider;
mod keys;
#[cfg(feature = "pep")]
pub mod pep;
mod pkce;
mod rp;
mod sigalg;
mod sigsign;
mod ssf;
mod tlsprovider;
pub mod token_cache;
mod value;

pub use agent::{Agent, AgentError, AgentErrorKind, AgentOptions, AgentTransaction, ActingFor, Approval, ApprovalWait, CancelWait, Demand, Service, ServiceClient};
pub use b64::{b64url_decode, b64url_encode};
pub use config::{apply_defaults, check_redirect, is_loopback, read_config_file, resolve_config, Resolved};
pub use discovery::DEFAULT_SCOPES;
pub use dpop::{Dpop, DPOP_ALG, DPOP_ED448_REFUSED};
pub use error::OidcError;
pub use idtoken::{hash_claim, validate_id_token};
pub use jwe::{generate_key as generate_encryption_key, public_jwk as public_encryption_jwk, DECRYPT_FAILED, JWE_ALGORITHMS, JWE_CBC as JWE_CBC_ENCRYPTION, JWE_GCM as JWE_GCM_ENCRYPTION};
pub use sigsign::{SigningKey, SIGNING_ALGORITHMS};
pub use keys::{ASYMMETRIC as JWS_ALGORITHMS, SYMMETRIC as ID_TOKEN_HMAC_ALGORITHMS};
pub use pkce::{code_challenge_s256, random_token};
pub use rp::{Access, AuthorizeOptions, EncryptedSessionStore, EndSessionOptions, Login, MemorySessionStore, SESSION_NAMESPACE, RelyingParty, SessionStore, SessionStoreStats, Transaction, DEFAULT_SESSION_MAX_ENTRIES, DEFAULT_SESSION_TTL_SEC, SESSION_REFRESH_MARGIN_SEC};
pub use ssf::{default_revoking_events, subject_of, verify_compact_jws, Event, ReceiverHealth, ReceiverOptions, SignalEvent, SignalsReceiver};
pub use token_cache::{hardening, CacheBackend, CacheKeyProvider, Lifetimes, MemoryBackend, MemoryKeyProvider, StaticKeyProvider, DEFAULT_ABSOLUTE_LIFETIME_SEC, DEFAULT_IDLE_TIMEOUT_SEC};
pub use value::JsonMap;

#[cfg(all(test, feature = "local"))]
mod authzen_test;
// The demo's PEP routes, driven in process: src/demo_pep_test.rs includes
// demo/main.rs, which names this crate as an application does.
#[cfg(all(test, feature = "local"))]
extern crate self as oidc_caep_risc;
#[cfg(all(test, feature = "local"))]
mod demo_pep_test;
#[cfg(all(test, feature = "pep"))]
mod pep_test;
#[cfg(test)]
mod concurrency_test;
#[cfg(test)]
mod provider_concurrency_test;
#[cfg(test)]
mod strict_base64_test;
#[cfg(test)]
mod outbound_test;
#[cfg(test)]
mod profile_test;
#[cfg(test)]
mod proxy_gaps_test;
#[cfg(test)]
mod sig_interop_test;
#[cfg(test)]
mod subjects_test;
#[cfg(test)]
mod suite;
#[cfg(test)]
mod trust_chain_test;
