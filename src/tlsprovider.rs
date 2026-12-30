// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//! The one rustls `CryptoProvider` every TLS connection of this library is
//! built on: aws-lc-rs, named on each configuration rather than taken from
//! the process default, so an application that also links another provider
//! (ring, say) neither changes it nor makes a build of it fail.
//!
//! Key exchange prefers the hybrid X25519MLKEM768 (ML-KEM-768 with X25519,
//! draft-ietf-tls-ecdhe-mlkem) and still offers X25519, then the NIST curves,
//! so a server without the hybrid group is reached as before.

use rustls::crypto::{aws_lc_rs, CryptoProvider};
use std::sync::{Arc, OnceLock};

/// The provider, built once: ureq pools connections per provider, so every
/// configuration shares this one `Arc`.
pub fn provider() -> Arc<CryptoProvider> {
    static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    PROVIDER
        .get_or_init(|| {
            let mut provider = aws_lc_rs::default_provider();
            provider.kx_groups = vec![
                aws_lc_rs::kx_group::X25519MLKEM768,
                aws_lc_rs::kx_group::X25519,
                aws_lc_rs::kx_group::SECP256R1,
                aws_lc_rs::kx_group::SECP384R1,
            ];
            Arc::new(provider)
        })
        .clone()
}

#[cfg(test)]
mod tests {
    use super::provider;
    use rustls::NamedGroup;

    #[test]
    fn the_hybrid_group_is_offered_first_and_x25519_still_offered() {
        let groups: Vec<NamedGroup> = provider().kx_groups.iter().map(|group| group.name()).collect();
        assert_eq!(groups.first(), Some(&NamedGroup::X25519MLKEM768), "{groups:?}");
        assert_eq!(groups.get(1), Some(&NamedGroup::X25519), "{groups:?}");
    }

    #[test]
    fn every_caller_shares_one_provider() {
        assert!(std::sync::Arc::ptr_eq(&provider(), &provider()));
    }
}
