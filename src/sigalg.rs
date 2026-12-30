// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//! The signature algorithms this crate verifies itself: the rows
//! `cryptotable.rs` marks `Iya` (the JWS `Ed25519` name, ML-DSA, SLH-DSA and
//! the JOSE composite ML-DSA drafts -03 and -07). Every other algorithm is
//! the standard libraries' (josekit for JWS, bergshamra for XML Signature),
//! and [`verify_jwk`] refuses it. This module also holds the algorithm names
//! and parameters the signer (`sigsign.rs`) and the wrappers share.
//!
//! Every function answers `true` only when the signature verifies; a key or
//! signature of the wrong shape is a failed verification, never a panic.
//! The algorithm always comes from the verifier's allow-list and must match
//! the key's own type, curve and (for AKP keys) `alg`.

#![allow(dead_code)]

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256, Sha384, Sha512};
use signature::Verifier;

/// The smallest RSA modulus accepted, in bits.
pub const RSA_MIN_BITS: usize = 2048;

/// Every asymmetric JWS `alg` this crate accepts, in the order a library
/// lists them, whichever provider verifies it. `Ed25519` is the
/// curve-specific EdDSA name some peers send.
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
/// public JWK, for an algorithm `cryptotable.rs` gives to this crate. Any
/// other algorithm is refused: josekit verifies those (`joseprovider.rs`).
pub fn verify_jwk(jwk: &Map<String, Value>, alg: &str, data: &[u8], sig: &[u8]) -> bool {
    use crate::cryptotable::{provider, Kind, Provider};
    if provider(Kind::Jws, alg) != Some(Provider::Iya) {
        return false;
    }
    let Some(kty) = key_type(alg) else { return false };
    if text(jwk, "kty") != kty {
        return false;
    }
    match kty {
        "OKP" => {
            let Some(x) = member(jwk, "x") else { return false };
            alg == "Ed25519" && text(jwk, "crv") == "Ed25519" && ed25519_verify(&x, data, sig)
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
}

/// The ECDSA half of a composite: `point` is the uncompressed SEC1 point
/// on P-256 or P-384 and `message` is M', hashed with the curve's hash by
/// josekit's ES256 or ES384 verifier. `sig` is a DER `Ecdsa-Sig-Value`, or
/// the fixed-width `r || s` for a value exactly twice the field width. josekit
/// accepts either `s` (low or high), as plain ECDSA does.
fn composite_ecdsa_verify(curve: Curve, point: &[u8], message: &[u8], sig: &[u8]) -> bool {
    use josekit::jws::{JwsVerifier, ES256, ES384};
    let field = curve.field();
    if point.len() != 2 * field + 1 || point[0] != 0x04 {
        return false;
    }
    let crv = match curve {
        Curve::P256 => "P-256",
        Curve::P384 => "P-384",
        _ => return false,
    };
    let mut map = Map::new();
    map.insert("kty".into(), Value::from("EC"));
    map.insert("crv".into(), Value::from(crv));
    map.insert("x".into(), Value::from(URL_SAFE_NO_PAD.encode(&point[1..=field])));
    map.insert("y".into(), Value::from(URL_SAFE_NO_PAD.encode(&point[field + 1..])));
    let Ok(jwk) = josekit::jwk::Jwk::from_map(map) else { return false };
    let verifier: Box<dyn JwsVerifier> = match curve {
        Curve::P256 => match ES256.verifier_from_jwk(&jwk) {
            Ok(verifier) => Box::new(verifier),
            Err(_) => return false,
        },
        _ => match ES384.verifier_from_jwk(&jwk) {
            Ok(verifier) => Box::new(verifier),
            Err(_) => return false,
        },
    };
    if let Some(raw) = der_ecdsa_signature(sig, field) {
        if verifier.verify(message, &raw).is_ok() {
            return true;
        }
    }
    sig.len() == 2 * field && verifier.verify(message, sig).is_ok()
}

/// The fixed-width `r || s` of a DER `Ecdsa-Sig-Value` (SEC 1 C.5), or `None`
/// unless it is exactly SEQUENCE { INTEGER r, INTEGER s } in minimal
/// definite-length DER with r and s positive and at most `field` octets.
fn der_ecdsa_signature(der: &[u8], field: usize) -> Option<Vec<u8>> {
    fn element(input: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
        let (&first, rest) = input.split_first()?;
        if first != tag {
            return None;
        }
        let (&len, rest) = rest.split_first()?;
        let (len, rest) = match len {
            0..=0x7f => (len as usize, rest),
            0x81 => {
                let (&long, rest) = rest.split_first()?;
                if long < 0x80 {
                    return None;
                }
                (long as usize, rest)
            }
            _ => return None,
        };
        (rest.len() >= len).then(|| rest.split_at(len))
    }
    fn place(int: &[u8], slot: &mut [u8]) -> Option<()> {
        let (&first, _) = int.split_first()?;
        if first & 0x80 != 0 || (first == 0 && int.len() > 1 && int[1] & 0x80 == 0) {
            return None;
        }
        let value = if first == 0 { &int[1..] } else { int };
        if value.is_empty() || value.len() > slot.len() {
            return None;
        }
        let at = slot.len() - value.len();
        slot[at..].copy_from_slice(value);
        Some(())
    }
    let (body, rest) = element(der, 0x30)?;
    if !rest.is_empty() {
        return None;
    }
    let (r, body) = element(body, 0x02)?;
    let (s, body) = element(body, 0x02)?;
    if !body.is_empty() {
        return None;
    }
    let mut out = vec![0u8; 2 * field];
    place(r, &mut out[..field])?;
    place(s, &mut out[field..])?;
    Some(out)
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
            composite_ecdsa_verify(curve, &point, &message, trad_signature)
        }
        Trad::Ed25519 => ed25519_verify(trad_public, &message, trad_signature),
        Trad::Ed448 => ed448_verify(trad_public, &message, trad_signature),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cryptotable::{Kind, Provider, TABLE};
    use josekit::jwk::alg::ed::EdCurve;
    use josekit::jwk::{Jwk, KeyPair};
    use josekit::jws::{EdDSA, JwsSigner, JwsVerifier, ES256, ES256K, ES384, ES512, HS256, HS384, HS512, PS256, PS384, PS512, RS256, RS384, RS512};

    /// A key pair josekit makes for a standard JWS algorithm, and josekit's
    /// signer and verifier for it.
    fn standard(alg: &str) -> (Jwk, Box<dyn JwsSigner>, Box<dyn JwsVerifier>) {
        let pair: Jwk = match alg {
            "RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512" => RS256.generate_key_pair(2048).unwrap().to_jwk_key_pair(),
            "ES256" => ES256.generate_key_pair().unwrap().to_jwk_key_pair(),
            "ES384" => ES384.generate_key_pair().unwrap().to_jwk_key_pair(),
            "ES512" => ES512.generate_key_pair().unwrap().to_jwk_key_pair(),
            "ES256K" => ES256K.generate_key_pair().unwrap().to_jwk_key_pair(),
            "EdDSA" => EdDSA.generate_key_pair(EdCurve::Ed25519).unwrap().to_jwk_key_pair(),
            // A shared secret: the "public" half is the key itself.
            "HS256" | "HS384" | "HS512" => Jwk::generate_oct_key(64).unwrap(),
            other => panic!("{other} is a standard JWS row with no key here: add one"),
        };
        // One RSA key serves all six RSA rows, so neither half names an alg.
        let mut pair: Map<String, Value> = pair.into();
        pair.remove("alg");
        let mut public = pair.clone();
        for member in ["d", "p", "q", "dp", "dq", "qi"] {
            public.remove(member);
        }
        let pair = Jwk::from_map(pair).unwrap();
        let public = Jwk::from_map(public).unwrap();
        macro_rules! both {
            ($a:expr) => {
                (Box::new($a.signer_from_jwk(&pair).unwrap()) as Box<dyn JwsSigner>, Box::new($a.verifier_from_jwk(&public).unwrap()) as Box<dyn JwsVerifier>)
            };
        }
        let (signer, verifier) = match alg {
            "RS256" => both!(RS256),
            "RS384" => both!(RS384),
            "RS512" => both!(RS512),
            "PS256" => both!(PS256),
            "PS384" => both!(PS384),
            "PS512" => both!(PS512),
            "ES256" => both!(ES256),
            "ES384" => both!(ES384),
            "ES512" => both!(ES512),
            "ES256K" => both!(ES256K),
            "HS256" => both!(HS256),
            "HS384" => both!(HS384),
            "HS512" => both!(HS512),
            _ => both!(EdDSA),
        };
        (public, signer, verifier)
    }

    #[test]
    fn this_crate_refuses_every_algorithm_the_table_gives_to_a_standard_library() {
        let standard_rows: Vec<&str> = TABLE.iter().filter(|row| row.kind == Kind::Jws && row.provider == Provider::Standard).map(|row| row.id).collect();
        assert!(!standard_rows.is_empty());
        for alg in &standard_rows {
            let (public, signer, verifier) = standard(alg);
            let data = format!("signing input for {alg}");
            let sig = signer.sign(data.as_bytes()).unwrap();
            // The signature is good: josekit verifies it.
            verifier.verify(data.as_bytes(), &sig).unwrap();
            // This crate's own verifier does not, under any name it accepts.
            for name in JWS_ASYMMETRIC {
                if crate::cryptotable::provider(Kind::Jws, name) == Some(Provider::Standard) {
                    assert!(!verify_jwk(public.as_ref(), name, data.as_bytes(), &sig), "{name} verified a {alg} signature");
                }
            }
        }
        // Every algorithm this crate accepts has a provider.
        for alg in JWS_ASYMMETRIC {
            assert!(crate::cryptotable::provider(Kind::Jws, alg).is_some(), "{alg} has no row");
        }
    }

    #[test]
    fn the_ed25519_name_is_still_this_crates_and_eddsa_is_not() {
        let (public, signer, _) = standard("EdDSA");
        let sig = signer.sign(b"m").unwrap();
        assert!(verify_jwk(public.as_ref(), "Ed25519", b"m", &sig));
        assert!(!verify_jwk(public.as_ref(), "Ed25519", b"other", &sig));
        assert!(!verify_jwk(public.as_ref(), "EdDSA", b"m", &sig));
    }

    #[test]
    fn a_composite_ecdsa_signature_must_be_minimal_der_or_exactly_r_and_s() {
        let raw = der_ecdsa_signature(&[0x30, 6, 0x02, 1, 1, 0x02, 1, 2], 32).unwrap();
        assert_eq!(raw[31], 1);
        assert_eq!(raw[63], 2);
        assert_eq!(raw.len(), 64);
        // A leading zero that is not needed, a negative integer, trailing
        // bytes, a long length form for a short length, an integer wider
        // than the field.
        assert!(der_ecdsa_signature(&[0x30, 7, 0x02, 2, 0, 1, 0x02, 1, 2], 32).is_none());
        assert!(der_ecdsa_signature(&[0x30, 6, 0x02, 1, 0x81, 0x02, 1, 2], 32).is_none());
        assert!(der_ecdsa_signature(&[0x30, 6, 0x02, 1, 1, 0x02, 1, 2, 0], 32).is_none());
        assert!(der_ecdsa_signature(&[0x30, 0x81, 6, 0x02, 1, 1, 0x02, 1, 2], 32).is_none());
        let mut wide = vec![0x30, 37, 0x02, 33];
        wide.extend(std::iter::repeat_n(0x11, 33));
        wide.extend([0x02, 1, 2]);
        assert!(der_ecdsa_signature(&wide, 32).is_none());
    }
}
