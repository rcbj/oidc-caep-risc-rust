// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

use hmac::{Hmac, KeyInit, Mac};
use sha2::{Sha256, Sha384, Sha512};

use crate::error::OidcError;
use crate::value::JsonMap;

type HmacSha256 = Hmac<Sha256>;
type HmacSha384 = Hmac<Sha384>;
type HmacSha512 = Hmac<Sha512>;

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

fn hash_name(alg: &str) -> &'static str {
    if alg.contains("384") {
        "sha384"
    } else if alg.contains("512") {
        "sha512"
    } else {
        "sha256"
    }
}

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

pub fn sign_jws(key: &PrivateKey, alg: &str, input: &[u8]) -> Result<Vec<u8>, OidcError> {
    key.sign(alg, input).map_err(|err| OidcError::new("protocol", format!("the client assertion could not be signed: {err}")))
}

/// Verifies a JWS signature with one public JWK. The key's type, curve and (for AKP
/// keys) `alg` must be the algorithm's: an RSA key never verifies an ES256 signature,
/// and an Ed448 key verifies only EdDSA.
pub fn verify_signature(jwk: &JsonMap, alg: &str, input: &[u8], signature: &[u8]) -> bool {
    crate::sigalg::verify_jwk(jwk, alg, input, signature)
}

pub fn verify_hmac(secret: &[u8], alg: &str, input: &[u8], signature: &[u8]) -> bool {
    let check = |mac: Vec<u8>| mac.len() == signature.len() && mac.iter().zip(signature).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0;
    match hash_name(alg) {
        "sha384" => HmacSha384::new_from_slice(secret).map(|mut mac| { mac.update(input); check(mac.finalize().into_bytes().to_vec()) }).unwrap_or(false),
        "sha512" => HmacSha512::new_from_slice(secret).map(|mut mac| { mac.update(input); check(mac.finalize().into_bytes().to_vec()) }).unwrap_or(false),
        _ => HmacSha256::new_from_slice(secret).map(|mut mac| { mac.update(input); check(mac.finalize().into_bytes().to_vec()) }).unwrap_or(false),
    }
}
