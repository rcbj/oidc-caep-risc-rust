// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//! Signature verification for every asymmetric algorithm iya-sts signs with:
//! JWS (RFC 7515/7518, RFC 8037, RFC 8812, RFC 9964, FIPS 204/205 and the
//! JOSE composite ML-DSA drafts -03 and -07) and the XML Signature methods
//! (RFC 9231 and draft-eastlake-rfc9231bis-xmlsec-uris).
//!
//! Every function answers `true` only when the signature verifies; a key or
//! signature of the wrong shape is a failed verification, never a panic.
//! The algorithm always comes from the verifier's allow-list and must match
//! the key's own type, curve and (for AKP keys) `alg`.

#![allow(dead_code)]

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rsa::traits::PublicKeyParts;
use rsa::RsaPublicKey;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256, Sha384, Sha512};
use signature::Verifier;

/// The smallest RSA modulus accepted, in bits.
pub const RSA_MIN_BITS: usize = 2048;

/// Every asymmetric JWS `alg` this module verifies, in the order a library
/// lists them. `Ed25519` is the curve-specific EdDSA name some peers send.
pub const JWS_ASYMMETRIC: &[&str] = &[
    "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "ES256K", "EdDSA", "Ed25519",
    "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-128s",
    "ML-DSA-44-ES256", "ML-DSA-65-ES256", "ML-DSA-65-ES384", "ML-DSA-87-ES384",
    "ML-DSA-44-Ed25519", "ML-DSA-65-Ed25519", "ML-DSA-87-Ed448",
];

/// The JWK `kty` an algorithm's key must have.
pub fn key_type(alg: &str) -> Option<&'static str> {
    Some(match alg {
        "RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512" => "RSA",
        "ES256" | "ES384" | "ES512" | "ES256K" => "EC",
        "EdDSA" | "Ed25519" => "OKP",
        "HS256" | "HS384" | "HS512" => "oct",
        _ if akp(alg).is_some() => "AKP",
        _ => return None,
    })
}

/// The comma-separated list for error messages.
pub fn listed(algs: &[&str]) -> String {
    algs.join(", ")
}

fn b64u(value: &str) -> Option<Vec<u8>> {
    if !value.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_') {
        return None;
    }
    URL_SAFE_NO_PAD.decode(value).ok()
}

fn member(jwk: &Map<String, Value>, name: &str) -> Option<Vec<u8>> {
    jwk.get(name).and_then(|value| value.as_str()).and_then(b64u)
}

fn text<'a>(jwk: &'a Map<String, Value>, name: &str) -> &'a str {
    jwk.get(name).and_then(|value| value.as_str()).unwrap_or("")
}

/// Verify a JWS signature over `data` (the ASCII signing input) with one
/// public JWK. HMAC is not handled here.
pub fn verify_jwk(jwk: &Map<String, Value>, alg: &str, data: &[u8], sig: &[u8]) -> bool {
    let Some(kty) = key_type(alg) else { return false };
    if kty == "oct" || text(jwk, "kty") != kty {
        return false;
    }
    match kty {
        "RSA" => {
            let (Some(n), Some(e)) = (member(jwk, "n"), member(jwk, "e")) else { return false };
            let Ok(key) = RsaPublicKey::new(rsa::BoxedUint::from_be_slice_vartime(&n), rsa::BoxedUint::from_be_slice_vartime(&e)) else { return false };
            let (hash, pss) = match alg {
                "RS256" => (Hash::Sha256, false),
                "RS384" => (Hash::Sha384, false),
                "RS512" => (Hash::Sha512, false),
                "PS256" => (Hash::Sha256, true),
                "PS384" => (Hash::Sha384, true),
                _ => (Hash::Sha512, true),
            };
            rsa_verify(&key, hash, pss, data, sig)
        }
        "EC" => {
            let curve = match (alg, text(jwk, "crv")) {
                ("ES256", "P-256") => Curve::P256,
                ("ES384", "P-384") => Curve::P384,
                ("ES512", "P-521") => Curve::P521,
                ("ES256K", "secp256k1") => Curve::K256,
                _ => return false,
            };
            let (Some(x), Some(y)) = (member(jwk, "x"), member(jwk, "y")) else { return false };
            let size = curve.field();
            if x.len() != size || y.len() != size || sig.len() != 2 * size {
                return false;
            }
            let mut point = vec![0x04];
            point.extend_from_slice(&x);
            point.extend_from_slice(&y);
            ecdsa_verify(curve, &point, curve.hash(), data, sig, false)
        }
        "OKP" => {
            let Some(x) = member(jwk, "x") else { return false };
            match (alg, text(jwk, "crv")) {
                ("EdDSA" | "Ed25519", "Ed25519") => ed25519_verify(&x, data, sig),
                ("EdDSA", "Ed448") => ed448_verify(&x, data, sig),
                _ => false,
            }
        }
        "AKP" => {
            // RFC 9964: the key is bound to one algorithm by its required `alg`.
            if text(jwk, "alg") != alg {
                return false;
            }
            let Some(public) = member(jwk, "pub") else { return false };
            match akp(alg) {
                Some(Akp::MlDsa(level)) => mldsa_verify(level, &public, data, &[], sig),
                Some(Akp::SlhDsa(set)) => slhdsa_verify(set, &public, data, sig),
                Some(Akp::Composite(comp)) => composite_verify(&comp, &public, data, sig),
                None => false,
            }
        }
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// Primitives.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hash {
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    pub fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            Hash::Sha256 => Sha256::digest(data).to_vec(),
            Hash::Sha384 => Sha384::digest(data).to_vec(),
            Hash::Sha512 => Sha512::digest(data).to_vec(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Curve {
    P256,
    P384,
    P521,
    K256,
}

impl Curve {
    pub fn field(self) -> usize {
        match self {
            Curve::P256 | Curve::K256 => 32,
            Curve::P384 => 48,
            Curve::P521 => 66,
        }
    }
    fn hash(self) -> Hash {
        match self {
            Curve::P256 | Curve::K256 => Hash::Sha256,
            Curve::P384 => Hash::Sha384,
            Curve::P521 => Hash::Sha512,
        }
    }
}

/// RSASSA-PKCS1-v1_5, or RSASSA-PSS with MGF1 of the same hash and a salt
/// of the hash's length. Keys under [`RSA_MIN_BITS`] are refused.
pub fn rsa_verify(key: &RsaPublicKey, hash: Hash, pss: bool, data: &[u8], sig: &[u8]) -> bool {
    if key.size() * 8 < RSA_MIN_BITS {
        return false;
    }
    if pss {
        let Ok(sig) = rsa::pss::Signature::try_from(sig) else { return false };
        return match hash {
            Hash::Sha256 => rsa::pss::VerifyingKey::<Sha256>::new(key.clone()).verify(data, &sig).is_ok(),
            Hash::Sha384 => rsa::pss::VerifyingKey::<Sha384>::new(key.clone()).verify(data, &sig).is_ok(),
            Hash::Sha512 => rsa::pss::VerifyingKey::<Sha512>::new(key.clone()).verify(data, &sig).is_ok(),
        };
    }
    let Ok(sig) = rsa::pkcs1v15::Signature::try_from(sig) else { return false };
    match hash {
        Hash::Sha256 => rsa::pkcs1v15::VerifyingKey::<Sha256>::new(key.clone()).verify(data, &sig).is_ok(),
        Hash::Sha384 => rsa::pkcs1v15::VerifyingKey::<Sha384>::new(key.clone()).verify(data, &sig).is_ok(),
        Hash::Sha512 => rsa::pkcs1v15::VerifyingKey::<Sha512>::new(key.clone()).verify(data, &sig).is_ok(),
    }
}

/// ECDSA over `data` hashed with `hash`. `point` is the uncompressed SEC1
/// point. `sig` is the fixed-width `r || s`; with `der_too` a DER
/// `Ecdsa-Sig-Value` is tried first and `r || s` only for a value exactly
/// twice the field width. Either `s` (low or high) is accepted, as plain
/// ECDSA does: secp256k1's crate would otherwise refuse a high `s`, which
/// RFC 8812 permits and other signers produce.
pub fn ecdsa_verify(curve: Curve, point: &[u8], hash: Hash, data: &[u8], sig: &[u8], der_too: bool) -> bool {
    use signature::hazmat::PrehashVerifier;
    let digest = hash.digest(data);
    let raw = sig.len() == 2 * curve.field();
    macro_rules! run {
        ($m:ident) => {{
            let Ok(key) = $m::ecdsa::VerifyingKey::from_sec1_bytes(point) else { return false };
            if der_too {
                if let Ok(parsed) = $m::ecdsa::Signature::from_der(sig) {
                    if key.verify_prehash(&digest, &parsed.normalize_s()).is_ok() {
                        return true;
                    }
                }
            }
            if !raw {
                return false;
            }
            let Ok(parsed) = $m::ecdsa::Signature::from_slice(sig) else { return false };
            key.verify_prehash(&digest, &parsed.normalize_s()).is_ok()
        }};
    }
    match curve {
        Curve::P256 => run!(p256),
        Curve::P384 => run!(p384),
        Curve::P521 => run!(p521),
        Curve::K256 => run!(k256),
    }
}

/// PureEdDSA on Ed25519 (RFC 8032).
pub fn ed25519_verify(public: &[u8], data: &[u8], sig: &[u8]) -> bool {
    let Ok(public) = <[u8; 32]>::try_from(public) else { return false };
    let Ok(key) = ed25519_dalek::VerifyingKey::from_bytes(&public) else { return false };
    let Ok(sig) = ed25519_dalek::Signature::from_slice(sig) else { return false };
    key.verify(data, &sig).is_ok()
}

/// PureEdDSA on Ed448 with an empty context (RFC 8032).
pub fn ed448_verify(public: &[u8], data: &[u8], sig: &[u8]) -> bool {
    let Ok(public) = <[u8; 57]>::try_from(public) else { return false };
    let Ok(key) = ed448_goldilocks::VerifyingKey::from_bytes(&public) else { return false };
    if sig.len() != 114 {
        return false;
    }
    let Ok(sig) = ed448_goldilocks::Signature::from_slice(sig) else { return false };
    key.verify_raw(&sig, data).is_ok()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MlDsa {
    L44,
    L65,
    L87,
}

impl MlDsa {
    pub fn public_len(self) -> usize {
        match self {
            MlDsa::L44 => 1312,
            MlDsa::L65 => 1952,
            MlDsa::L87 => 2592,
        }
    }
    pub fn signature_len(self) -> usize {
        match self {
            MlDsa::L44 => 2420,
            MlDsa::L65 => 3309,
            MlDsa::L87 => 4627,
        }
    }
}

/// Pure ML-DSA (FIPS 204 ML-DSA.Verify) with the context string `ctx`.
pub fn mldsa_verify(level: MlDsa, public: &[u8], data: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    if public.len() != level.public_len() || sig.len() != level.signature_len() {
        return false;
    }
    macro_rules! run {
        ($p:ty) => {{
            let Ok(encoded) = ml_dsa::EncodedVerifyingKey::<$p>::try_from(public) else { return false };
            let key = ml_dsa::VerifyingKey::<$p>::decode(&encoded);
            let Ok(sig) = ml_dsa::Signature::<$p>::try_from(sig) else { return false };
            key.verify_with_context(data, ctx, &sig)
        }};
    }
    match level {
        MlDsa::L44 => run!(ml_dsa::MlDsa44),
        MlDsa::L65 => run!(ml_dsa::MlDsa65),
        MlDsa::L87 => run!(ml_dsa::MlDsa87),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlhDsa {
    Sha2_128s,
    Shake128s,
}

/// Pure SLH-DSA (FIPS 205 slh_verify) with an empty context.
pub fn slhdsa_verify(set: SlhDsa, public: &[u8], data: &[u8], sig: &[u8]) -> bool {
    if public.len() != 32 || sig.len() != 7856 {
        return false;
    }
    macro_rules! run {
        ($p:ty) => {{
            let Ok(key) = slh_dsa::VerifyingKey::<$p>::try_from(public) else { return false };
            let Ok(sig) = slh_dsa::Signature::<$p>::try_from(sig) else { return false };
            key.try_verify_with_context(data, &[], &sig).is_ok()
        }};
    }
    match set {
        SlhDsa::Sha2_128s => run!(slh_dsa::Sha2_128s),
        SlhDsa::Shake128s => run!(slh_dsa::Shake128s),
    }
}

// ---------------------------------------------------------------------------
// AKP algorithms: ML-DSA, SLH-DSA and composite ML-DSA.

#[derive(Clone, Copy, Debug)]
pub enum Trad {
    Ecdsa(Curve),
    Ed25519,
    Ed448,
}

#[derive(Clone, Copy, Debug)]
pub enum PreHash {
    Sha256,
    Sha512,
    Shake256x64,
}

#[derive(Clone, Copy, Debug)]
pub struct Composite {
    pub ml_dsa: MlDsa,
    pub trad: Trad,
    pub prehash: PreHash,
    pub label: &'static str,
}

#[derive(Clone, Copy, Debug)]
enum Akp {
    MlDsa(MlDsa),
    SlhDsa(SlhDsa),
    Composite(Composite),
}

fn akp(alg: &str) -> Option<Akp> {
    let comp = |ml_dsa, trad, prehash, label| Some(Akp::Composite(Composite { ml_dsa, trad, prehash, label }));
    match alg {
        "ML-DSA-44" => Some(Akp::MlDsa(MlDsa::L44)),
        "ML-DSA-65" => Some(Akp::MlDsa(MlDsa::L65)),
        "ML-DSA-87" => Some(Akp::MlDsa(MlDsa::L87)),
        "SLH-DSA-SHA2-128s" => Some(Akp::SlhDsa(SlhDsa::Sha2_128s)),
        "SLH-DSA-SHAKE-128s" => Some(Akp::SlhDsa(SlhDsa::Shake128s)),
        "ML-DSA-44-ES256" => comp(MlDsa::L44, Trad::Ecdsa(Curve::P256), PreHash::Sha256, "COMPSIG-MLDSA44-ECDSA-P256-SHA256"),
        "ML-DSA-65-ES256" => comp(MlDsa::L65, Trad::Ecdsa(Curve::P256), PreHash::Sha512, "COMPSIG-MLDSA65-ECDSA-P256-SHA512"),
        "ML-DSA-65-ES384" => comp(MlDsa::L65, Trad::Ecdsa(Curve::P384), PreHash::Sha512, "COMPSIG-MLDSA65-ECDSA-P384-SHA512"),
        "ML-DSA-87-ES384" => comp(MlDsa::L87, Trad::Ecdsa(Curve::P384), PreHash::Sha512, "COMPSIG-MLDSA87-ECDSA-P384-SHA512"),
        "ML-DSA-44-Ed25519" => comp(MlDsa::L44, Trad::Ed25519, PreHash::Sha512, "COMPSIG-MLDSA44-Ed25519-SHA512"),
        "ML-DSA-65-Ed25519" => comp(MlDsa::L65, Trad::Ed25519, PreHash::Sha512, "COMPSIG-MLDSA65-Ed25519-SHA512"),
        "ML-DSA-87-Ed448" => comp(MlDsa::L87, Trad::Ed448, PreHash::Shake256x64, "COMPSIG-MLDSA87-Ed448-SHAKE256"),
        _ => None,
    }
}

/// The composite descriptor for a JOSE composite `alg`.
pub fn composite(alg: &str) -> Option<Composite> {
    match akp(alg) {
        Some(Akp::Composite(comp)) => Some(comp),
        _ => None,
    }
}

const COMPOSITE_PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";

/// M' = Prefix || Label || len(ctx) = 0x00 || PH(M) (RFC 10073 with the
/// empty application context both JOSE drafts fix).
pub fn composite_message(comp: &Composite, message: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(COMPOSITE_PREFIX.len() + comp.label.len() + 65);
    out.extend_from_slice(COMPOSITE_PREFIX);
    out.extend_from_slice(comp.label.as_bytes());
    out.push(0x00);
    match comp.prehash {
        PreHash::Sha256 => out.extend_from_slice(&Sha256::digest(message)),
        PreHash::Sha512 => out.extend_from_slice(&Sha512::digest(message)),
        PreHash::Shake256x64 => {
            use shake::{ExtendableOutput, Update, XofReader};
            let mut xof = shake::Shake256::default();
            xof.update(message);
            let mut reader = xof.finalize_xof();
            let mut digest = [0u8; 64];
            reader.read(&mut digest);
            out.extend_from_slice(&digest);
        }
    }
    out
}

/// Both halves must verify. The ECDSA half takes either encoding: the -07
/// public key `0x04 || x || y` or the -03 `x || y`, and a DER signature or
/// the -03 fixed-width `r || s`.
pub fn composite_verify(comp: &Composite, public: &[u8], data: &[u8], sig: &[u8]) -> bool {
    let (ml_pub, ml_sig) = (comp.ml_dsa.public_len(), comp.ml_dsa.signature_len());
    if public.len() <= ml_pub || sig.len() <= ml_sig {
        return false;
    }
    let (ml_public, trad_public) = public.split_at(ml_pub);
    let (ml_signature, trad_signature) = sig.split_at(ml_sig);
    let shaped = match comp.trad {
        Trad::Ecdsa(curve) => {
            let field = curve.field();
            let point_ok = trad_public.len() == 2 * field || (trad_public.len() == 2 * field + 1 && trad_public[0] == 0x04);
            point_ok && (8..=2 * field + 8).contains(&trad_signature.len())
        }
        Trad::Ed25519 => trad_public.len() == 32 && trad_signature.len() == 64,
        Trad::Ed448 => trad_public.len() == 57 && trad_signature.len() == 114,
    };
    if !shaped {
        return false;
    }
    let message = composite_message(comp, data);
    if !mldsa_verify(comp.ml_dsa, ml_public, &message, comp.label.as_bytes(), ml_signature) {
        return false;
    }
    match comp.trad {
        Trad::Ecdsa(curve) => {
            let point = if trad_public.len() == 2 * curve.field() {
                let mut point = vec![0x04];
                point.extend_from_slice(trad_public);
                point
            } else {
                trad_public.to_vec()
            };
            ecdsa_verify(curve, &point, curve.hash(), &message, trad_signature, true)
        }
        Trad::Ed25519 => ed25519_verify(trad_public, &message, trad_signature),
        Trad::Ed448 => ed448_verify(trad_public, &message, trad_signature),
    }
}
