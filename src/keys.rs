// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

use hmac::{Hmac, KeyInit, Mac};
use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::pkcs8::DecodePrivateKey;
use rsa::signature::{RandomizedSigner, SignatureEncoding};
use rsa::RsaPrivateKey;
use sha2::{Sha256, Sha384, Sha512};

use crate::error::OidcError;
use crate::value::JsonMap;

type HmacSha256 = Hmac<Sha256>;
type HmacSha384 = Hmac<Sha384>;
type HmacSha512 = Hmac<Sha512>;

#[derive(Clone)]
pub enum PrivateKey {
    Rsa(RsaPrivateKey),
}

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

pub fn load_private_key(pem_text: &str, alg: &str) -> Result<PrivateKey, OidcError> {
    if !matches!(alg, "RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512") {
        return Err(OidcError::new("config", format!("the private key could not be read as {alg}: unsupported algorithm")));
    }
    let key = RsaPrivateKey::from_pkcs8_pem(pem_text)
        .or_else(|_| RsaPrivateKey::from_pkcs1_pem(pem_text))
        .map_err(|err| OidcError::new("config", format!("the private key could not be read as {alg}: {err}")))?;
    Ok(PrivateKey::Rsa(key))
}

pub fn sign_jws(key: &PrivateKey, alg: &str, input: &[u8]) -> Result<Vec<u8>, OidcError> {
    let PrivateKey::Rsa(private) = key;
    let mut rng = rand::rng();
    let bytes = if alg.starts_with("RS") {
        match hash_name(alg) {
            "sha384" => rsa::pkcs1v15::SigningKey::<Sha384>::new(private.clone()).sign_with_rng(&mut rng, input).to_vec(),
            "sha512" => rsa::pkcs1v15::SigningKey::<Sha512>::new(private.clone()).sign_with_rng(&mut rng, input).to_vec(),
            _ => rsa::pkcs1v15::SigningKey::<Sha256>::new(private.clone()).sign_with_rng(&mut rng, input).to_vec(),
        }
    } else if alg.starts_with("PS") {
        match hash_name(alg) {
            "sha384" => rsa::pss::SigningKey::<Sha384>::new(private.clone()).sign_with_rng(&mut rng, input).to_vec(),
            "sha512" => rsa::pss::SigningKey::<Sha512>::new(private.clone()).sign_with_rng(&mut rng, input).to_vec(),
            _ => rsa::pss::SigningKey::<Sha256>::new(private.clone()).sign_with_rng(&mut rng, input).to_vec(),
        }
    } else {
        return Err(OidcError::new("protocol", "the client assertion could not be signed: unsupported algorithm"));
    };
    Ok(bytes)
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
