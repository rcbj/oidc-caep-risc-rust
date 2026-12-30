// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//! The JOSE provider: josekit, with this crate's own code behind josekit's
//! public traits for the algorithms josekit does not have.
//!
//! josekit parses and serializes every compact JWS and JWE, whichever
//! provider holds the algorithm (`cryptotable.rs`): the parts, the header,
//! the `alg` it must carry, the signing input, the content decryption. A
//! `Standard` row uses josekit's own RustCrypto signers, verifiers and
//! decrypters. An `Iya` row uses [`IyaVerifier`] and [`IyaSigner`] (josekit's
//! `JwsVerifier`/`JwsSigner` over `sigalg.rs` and `sigsign.rs`: ML-DSA,
//! SLH-DSA, the composites and the `Ed25519` name) and [`IyaDecrypter`]
//! (josekit's `JweDecrypter` handing over the content key `jwe.rs` derived for
//! ML-KEM or HPKE key encryption). Integrated HPKE has no `enc` and is opened
//! by `jwe.rs` alone, dispatched there before josekit is asked. Moving a row
//! needs no change here beyond the match that names josekit's algorithm.
//!
//! The policy (which algorithms, which keys may be tried, RSA of 2048 bits or
//! more, the HMAC secret floor, `crit` and `zip` refused, CBC only with the
//! switch, the one JWE error) is the callers' and is applied before this
//! module is asked.

use std::borrow::Cow;

use josekit::jwe::{JweAlgorithm, JweContentEncryption, JweDecrypter, JweHeader};
use josekit::jwk::Jwk;
use josekit::jws::{JwsAlgorithm, JwsHeader, JwsSigner, JwsVerifier};
use josekit::JoseError;
use serde_json::{Map, Value};

use crate::cryptotable::{self, Kind, Provider};
use crate::sigalg;
use crate::sigsign::SigningKey;

/// The key members josekit is given: the key material only. The key was
/// chosen by the caller (`kid`, `use`, `alg`), so those are not handed on to
/// be checked a second time under other rules.
const KEY_MEMBERS: &[&str] = &["kty", "crv", "n", "e", "d", "p", "q", "dp", "dq", "qi", "x", "y"];

fn material(jwk: &Map<String, Value>) -> Option<Jwk> {
    let mut out = Map::new();
    for name in KEY_MEMBERS {
        if let Some(value) = jwk.get(*name) {
            out.insert((*name).to_string(), value.clone());
        }
    }
    Jwk::from_map(out).ok()
}

// ---------------------------------------------------------------------------
// JWS verification.

/// Whether `token` (a compact JWS) verifies with the public `jwk` under `alg`.
pub(crate) fn verify_compact(token: &str, jwk: &Map<String, Value>, alg: &str) -> bool {
    let Some(row) = cryptotable::row(Kind::Jws, alg) else { return false };
    match row.provider {
        Provider::Standard => match standard_verifier(jwk, row.id) {
            Some(verifier) => josekit::jws::deserialize_compact(token, &*verifier).is_ok(),
            None => false,
        },
        Provider::Iya => {
            let verifier = IyaVerifier { alg: IyaAlgorithm(row.id), jwk: jwk.clone() };
            josekit::jws::deserialize_compact(token, &verifier).is_ok()
        }
    }
}

/// Whether `token` verifies with the HMAC `secret` under HS256/384/512. The
/// caller has refused a secret shorter than the hash (RFC 7518 section 3.2).
pub(crate) fn verify_compact_hmac(token: &str, secret: &[u8], alg: &str) -> bool {
    if cryptotable::provider(Kind::Jws, alg) != Some(Provider::Standard) {
        return false;
    }
    use josekit::jws::{HS256, HS384, HS512};
    let verifier: Box<dyn JwsVerifier> = match alg {
        "HS256" => match HS256.verifier_from_bytes(secret) {
            Ok(v) => Box::new(v),
            Err(_) => return false,
        },
        "HS384" => match HS384.verifier_from_bytes(secret) {
            Ok(v) => Box::new(v),
            Err(_) => return false,
        },
        "HS512" => match HS512.verifier_from_bytes(secret) {
            Ok(v) => Box::new(v),
            Err(_) => return false,
        },
        _ => return false,
    };
    josekit::jws::deserialize_compact(token, &*verifier).is_ok()
}

/// Whether `sig` over `data` (a JWS signing input) verifies with `jwk`
/// under `alg`, through the provider `cryptotable.rs` names: the tests' way
/// to check a signature of any algorithm.
#[cfg(test)]
pub(crate) fn verify_raw(jwk: &Map<String, Value>, alg: &str, data: &[u8], sig: &[u8]) -> bool {
    let Some(row) = cryptotable::row(Kind::Jws, alg) else { return false };
    match row.provider {
        Provider::Standard => standard_verifier(jwk, row.id).is_some_and(|verifier| verifier.verify(data, sig).is_ok()),
        Provider::Iya => sigalg::verify_jwk(jwk, row.id, data, sig),
    }
}

fn standard_verifier(jwk: &Map<String, Value>, alg: &str) -> Option<Box<dyn JwsVerifier>> {
    let key = material(jwk)?;
    use josekit::jws::{EdDSA, ES256, ES256K, ES384, ES512, PS256, PS384, PS512, RS256, RS384, RS512};
    let verifier: Box<dyn JwsVerifier> = match alg {
        "RS256" => Box::new(RS256.verifier_from_jwk(&key).ok()?),
        "RS384" => Box::new(RS384.verifier_from_jwk(&key).ok()?),
        "RS512" => Box::new(RS512.verifier_from_jwk(&key).ok()?),
        "PS256" => Box::new(PS256.verifier_from_jwk(&key).ok()?),
        "PS384" => Box::new(PS384.verifier_from_jwk(&key).ok()?),
        "PS512" => Box::new(PS512.verifier_from_jwk(&key).ok()?),
        "ES256" => Box::new(ES256.verifier_from_jwk(&key).ok()?),
        "ES384" => Box::new(ES384.verifier_from_jwk(&key).ok()?),
        "ES512" => Box::new(ES512.verifier_from_jwk(&key).ok()?),
        "ES256K" => Box::new(ES256K.verifier_from_jwk(&key).ok()?),
        "EdDSA" => Box::new(EdDSA.verifier_from_jwk(&key).ok()?),
        _ => return None,
    };
    Some(verifier)
}

/// An `Iya` row's name, as josekit's `JwsAlgorithm` and `JweAlgorithm`.
#[derive(Clone, Debug)]
struct IyaAlgorithm(&'static str);

impl JwsAlgorithm for IyaAlgorithm {
    fn name(&self) -> &str {
        self.0
    }

    fn box_clone(&self) -> Box<dyn JwsAlgorithm> {
        Box::new(self.clone())
    }
}

impl JweAlgorithm for IyaAlgorithm {
    fn name(&self) -> &str {
        self.0
    }

    fn box_clone(&self) -> Box<dyn JweAlgorithm> {
        Box::new(self.clone())
    }
}

/// josekit's `JwsVerifier` over this crate's own verification.
#[derive(Clone, Debug)]
struct IyaVerifier {
    alg: IyaAlgorithm,
    jwk: Map<String, Value>,
}

impl JwsVerifier for IyaVerifier {
    fn algorithm(&self) -> &dyn JwsAlgorithm {
        &self.alg
    }

    fn key_id(&self) -> Option<&str> {
        None
    }

    fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), JoseError> {
        if sigalg::verify_jwk(&self.jwk, self.alg.0, message, signature) {
            Ok(())
        } else {
            Err(JoseError::InvalidSignature(anyhow::anyhow!("the signature does not verify")))
        }
    }

    fn box_clone(&self) -> Box<dyn JwsVerifier> {
        Box::new(self.clone())
    }
}

// ---------------------------------------------------------------------------
// JWS signing.

/// A compact JWS of `claims` under `header` (whose `alg` josekit sets to the
/// signer's), signed with `key` and `alg`. The caller has checked that the
/// key fits the algorithm and that the peer accepts it.
pub(crate) fn sign_compact(key: &SigningKey, alg: &str, header: &Value, claims: &Value) -> Result<String, String> {
    key.check_alg(alg)?;
    let row = cryptotable::row(Kind::Jws, alg).ok_or_else(|| format!("{alg} is not an algorithm this library signs with"))?;
    let header = JwsHeader::from_map(header.as_object().cloned().unwrap_or_default()).map_err(|e| e.to_string())?;
    let payload = serde_json::to_vec(claims).map_err(|e| e.to_string())?;
    let signer: Box<dyn JwsSigner> = match row.provider {
        Provider::Standard => standard_signer(key, row.id)?,
        Provider::Iya => Box::new(IyaSigner { alg: IyaAlgorithm(row.id), key: key.clone() }),
    };
    josekit::jws::serialize_compact(&payload, &header, &*signer).map_err(|e| e.to_string())
}

fn standard_signer(key: &SigningKey, alg: &str) -> Result<Box<dyn JwsSigner>, String> {
    let jwk = material(&key.private_jwk(None)).ok_or("the key cannot be given to josekit")?;
    use josekit::jws::{EdDSA, ES256, ES256K, ES384, ES512, PS256, PS384, PS512, RS256, RS384, RS512};
    let e = |e: JoseError| e.to_string();
    Ok(match alg {
        "RS256" => Box::new(RS256.signer_from_jwk(&jwk).map_err(e)?),
        "RS384" => Box::new(RS384.signer_from_jwk(&jwk).map_err(e)?),
        "RS512" => Box::new(RS512.signer_from_jwk(&jwk).map_err(e)?),
        "PS256" => Box::new(PS256.signer_from_jwk(&jwk).map_err(e)?),
        "PS384" => Box::new(PS384.signer_from_jwk(&jwk).map_err(e)?),
        "PS512" => Box::new(PS512.signer_from_jwk(&jwk).map_err(e)?),
        "ES256" => Box::new(ES256.signer_from_jwk(&jwk).map_err(e)?),
        "ES384" => Box::new(ES384.signer_from_jwk(&jwk).map_err(e)?),
        "ES512" => Box::new(ES512.signer_from_jwk(&jwk).map_err(e)?),
        "ES256K" => Box::new(ES256K.signer_from_jwk(&jwk).map_err(e)?),
        "EdDSA" => Box::new(EdDSA.signer_from_jwk(&jwk).map_err(e)?),
        _ => return Err(format!("{alg} has no josekit signer")),
    })
}

/// josekit's `JwsSigner` over this crate's own signing (`sigsign.rs`).
#[derive(Clone)]
struct IyaSigner {
    alg: IyaAlgorithm,
    key: SigningKey,
}

impl std::fmt::Debug for IyaSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IyaSigner").field("alg", &self.alg).finish_non_exhaustive()
    }
}

impl JwsSigner for IyaSigner {
    fn algorithm(&self) -> &dyn JwsAlgorithm {
        &self.alg
    }

    fn key_id(&self) -> Option<&str> {
        None
    }

    fn signature_len(&self) -> usize {
        // Only sizes josekit's buffer; the signature is what sigsign makes.
        0
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, JoseError> {
        self.key.sign(self.alg.0, message).map_err(|e| JoseError::InvalidKeyFormat(anyhow::anyhow!(e)))
    }

    fn box_clone(&self) -> Box<dyn JwsSigner> {
        Box::new(self.clone())
    }
}

// ---------------------------------------------------------------------------
// JWE decryption.

/// Whether a JWE protected header passes josekit's checks of the registered
/// members (string types, base64url `x5t`/`apu`/`apv`, a `jwk` that is a JWK), which every
/// JWE josekit decrypts gets anyway; `jwe.rs` asks it for every token, so
/// Integrated HPKE, which josekit does not open, is held to the same rules.
pub(crate) fn jwe_header_ok(header: &Map<String, Value>) -> bool {
    JweHeader::from_map(header.clone()).is_ok()
}

/// Decrypts a compact JWE whose `alg` is a `Standard` row with one private
/// `jwk`, by josekit. `None` for any failure (the caller has one error).
pub(crate) fn decrypt_compact(token: &str, jwk: &Map<String, Value>, alg: &str) -> Option<Vec<u8>> {
    if cryptotable::provider(Kind::JweAlg, alg) != Some(Provider::Standard) {
        return None;
    }
    let key = material(jwk)?;
    use josekit::jwe::{ECDH_ES, ECDH_ES_A128KW, ECDH_ES_A192KW, ECDH_ES_A256KW, RSA_OAEP_256};
    let decrypter: Box<dyn JweDecrypter> = match alg {
        "RSA-OAEP-256" => Box::new(RSA_OAEP_256.decrypter_from_jwk(&key).ok()?),
        "ECDH-ES" => Box::new(ECDH_ES.decrypter_from_jwk(&key).ok()?),
        "ECDH-ES+A128KW" => Box::new(ECDH_ES_A128KW.decrypter_from_jwk(&key).ok()?),
        "ECDH-ES+A192KW" => Box::new(ECDH_ES_A192KW.decrypter_from_jwk(&key).ok()?),
        "ECDH-ES+A256KW" => Box::new(ECDH_ES_A256KW.decrypter_from_jwk(&key).ok()?),
        _ => return None,
    };
    josekit::jwe::deserialize_compact(token, &*decrypter).ok().map(|(plain, _)| plain)
}

/// Decrypts a compact JWE whose `alg` is an `Iya` row with `enc` (ML-KEM,
/// HPKE key encryption) by josekit, with the content key this crate derived.
pub(crate) fn decrypt_compact_with_cek(token: &str, alg: &str, cek: Vec<u8>) -> Option<Vec<u8>> {
    let row = cryptotable::row(Kind::JweAlg, alg)?;
    if row.provider != Provider::Iya {
        return None;
    }
    let decrypter = IyaDecrypter { alg: IyaAlgorithm(row.id), cek };
    josekit::jwe::deserialize_compact(token, &decrypter).ok().map(|(plain, _)| plain)
}

/// josekit's `JweDecrypter` handing over a content key this crate derived.
#[derive(Clone)]
struct IyaDecrypter {
    alg: IyaAlgorithm,
    cek: Vec<u8>,
}

impl std::fmt::Debug for IyaDecrypter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IyaDecrypter").field("alg", &self.alg).finish_non_exhaustive()
    }
}

impl JweDecrypter for IyaDecrypter {
    fn algorithm(&self) -> &dyn JweAlgorithm {
        &self.alg
    }

    fn key_id(&self) -> Option<&str> {
        None
    }

    fn decrypt(&self, _encrypted_key: Option<&[u8]>, _cencryption: &dyn JweContentEncryption, _header: &JweHeader) -> Result<Cow<'_, [u8]>, JoseError> {
        Ok(Cow::Borrowed(&self.cek))
    }

    fn box_clone(&self) -> Box<dyn JweDecrypter> {
        Box::new(self.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_jwe_header_with_a_mistyped_registered_member_is_refused() {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/tests/outbound/jwe/HPKE-0.json");
        let vector: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let protected = vector["jwe"].as_str().unwrap().split('.').next().unwrap();
        let header: Map<String, Value> = serde_json::from_slice(&crate::b64url_decode(protected, "header").unwrap()).unwrap();
        assert!(jwe_header_ok(&header), "the Integrated HPKE vector's header passes");
        for (name, value) in [("kid", Value::from(5)), ("apu", Value::from("not base64url!")), ("cty", Value::Bool(true))] {
            let mut bad = header.clone();
            bad.insert(name.into(), value);
            assert!(!jwe_header_ok(&bad), "{name}");
        }
    }
}
