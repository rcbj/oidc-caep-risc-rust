// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

use crate::error::OidcError;
use crate::value::JsonMap;

/// A client signing key (`private_key_jwt`, DPoP): any type `sigsign` signs with.
pub type PrivateKey = crate::sigsign::SigningKey;

/// Every asymmetric JWS algorithm this crate verifies (ID tokens, signed UserInfo, SETs):
/// RSA, ECDSA on P-256/P-384/P-521/secp256k1, EdDSA on Ed25519 and Ed448, ML-DSA,
/// SLH-DSA and the composite ML-DSA algorithms (src/sigalg.rs).
pub const ASYMMETRIC: &[&str] = crate::sigalg::JWS_ASYMMETRIC;

/// The HMAC algorithms an ID token may use when the application names one.
pub const SYMMETRIC: &[&str] = &["HS256", "HS384", "HS512"];

/// The algorithms a Security Event Token may be signed with.
pub const SUPPORTED_JWS: &[&str] = ASYMMETRIC;

/// The JWK `kty` an algorithm's key has.
pub fn kty_for(alg: &str) -> Option<&'static str> {
    crate::sigalg::key_type(alg)
}

/// Reads a private key (PEM: PKCS #8, SEC 1 or PKCS #1; or a private JWK as JSON)
/// and checks it fits `alg` when one is named. Returns the key and the JWK's
/// `kid`, if it had one.
pub fn load_private_key(text: &str, alg: &str) -> Result<(PrivateKey, Option<String>), OidcError> {
    let key = PrivateKey::from_text(text).map_err(|err| OidcError::new("config", format!("the private key could not be read: {err}")))?;
    if !alg.is_empty() {
        key.check_alg(alg).map_err(|err| OidcError::new("config", format!("privateKeyAlg: {err}")))?;
    }
    let kid = if text.trim_start().starts_with('{') {
        serde_json::from_str::<serde_json::Value>(text.trim()).ok().and_then(|v| v.get("kid").and_then(|k| k.as_str()).map(str::to_string))
    } else {
        None
    };
    Ok((key, kid))
}

/// A compact JWS of `claims` under `header`, by the algorithm table's
/// provider (`joseprovider.rs`): josekit serializes it, and signs it unless
/// the algorithm is one of this crate's own (`sigsign.rs`).
pub fn sign_jws(key: &PrivateKey, alg: &str, header: &serde_json::Value, claims: &serde_json::Value) -> Result<String, OidcError> {
    crate::joseprovider::sign_compact(key, alg, header, claims).map_err(|err| OidcError::new("protocol", format!("the client assertion could not be signed: {err}")))
}

/// Verifies a compact JWS with one public JWK, by the algorithm table's
/// provider. The key's type, curve and (for AKP keys) `alg` must be the
/// algorithm's: an RSA key never verifies an ES256 signature, and an Ed448
/// key verifies only EdDSA. RSA under 2048 bits never verifies.
pub fn verify_signature(jwk: &JsonMap, alg: &str, token: &str) -> bool {
    if kty_for(alg) == Some("RSA") && rsa_bytes(jwk) * 8 < crate::sigalg::RSA_MIN_BITS {
        return false;
    }
    crate::joseprovider::verify_compact(token, jwk, alg)
}

/// The size of an RSA JWK's modulus in whole octets, as `RsaPublicKey::size`.
fn rsa_bytes(jwk: &JsonMap) -> usize {
    let n = jwk.get("n").and_then(|v| v.as_str()).and_then(|v| crate::b64url_decode(v, "n").ok()).unwrap_or_default();
    n.iter().skip_while(|b| **b == 0).count()
}

/// Verifies an HMAC-signed compact JWS (HS256/384/512) with the secret's
/// octets, by josekit. The caller refuses a secret shorter than the hash.
pub fn verify_hmac(secret: &[u8], alg: &str, token: &str) -> bool {
    crate::joseprovider::verify_compact_hmac(token, secret, alg)
}
