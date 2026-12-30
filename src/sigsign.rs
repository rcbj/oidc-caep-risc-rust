// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//! Signing with every asymmetric JWS algorithm iya-sts accepts from a client:
//! RS256/384/512, PS256/384/512, ES256/384/512, ES256K, EdDSA (Ed25519 and
//! Ed448), ML-DSA-44/65/87 (FIPS 204), SLH-DSA-SHA2-128s and SLH-DSA-SHAKE-128s
//! (FIPS 205) and the seven JOSE composite ML-DSA algorithms. The wire formats
//! are the ones `sigalg.rs` verifies (sig-interop-vectors/SPEC.md section 1):
//! ECDSA as `r || s`, ML-DSA and SLH-DSA pure with an empty context, hedged;
//! composites over M' with the Label as the ML-DSA context, the four ECDSA
//! composites in the -07 encoding (`0x04 || x || y` public key, DER signature
//! half).
//!
//! Keys load from PEM (PKCS #8 `PRIVATE KEY`, SEC 1 `EC PRIVATE KEY`, PKCS #1
//! `RSA PRIVATE KEY`) or from a private JWK (RSA, EC, OKP, AKP). The curve of
//! an EC key is read from its OID, never guessed from its size; RSA keys
//! under 2048 bits and X25519/X448 (key-agreement) keys are refused at load.
//!
//! Shared word for word by the Rust client libraries that sign (oidc, gnap,
//! saml2-sp): change them together.

#![allow(dead_code)]

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use rsa::traits::{PrivateKeyParts, PublicKeyParts};
use rsa::{BoxedUint, PrivateKey as RsaPrivateKey};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256, Sha384, Sha512};
use signature::{Keypair, SignatureEncoding, Signer};

use crate::sigalg::{composite as composite_of, composite_message, Composite, Curve, MlDsa, SlhDsa, Trad, RSA_MIN_BITS};

/// Every algorithm [`SigningKey::sign`] produces.
pub const SIGNING_ALGORITHMS: &[&str] = &[
    "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "ES256K", "EdDSA",
    "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-128s",
    "ML-DSA-44-ES256", "ML-DSA-65-ES256", "ML-DSA-65-ES384", "ML-DSA-87-ES384",
    "ML-DSA-44-Ed25519", "ML-DSA-65-Ed25519", "ML-DSA-87-Ed448",
];

const RSA_ALGS: &[&str] = &["RS256", "RS384", "RS512", "PS256", "PS384", "PS512"];

/// An EC private key on a named curve.
#[derive(Clone)]
pub enum EcKey {
    P256(p256::ecdsa::SigningKey),
    P384(p384::ecdsa::SigningKey),
    P521(p521::ecdsa::SigningKey),
    K256(k256::ecdsa::SigningKey),
}

/// The ML-DSA private key, kept as its 32-octet seed (RFC 9964 `priv`).
#[derive(Clone)]
pub struct MlDsaKey {
    pub level: MlDsa,
    pub seed: [u8; 32],
}

/// The SLH-DSA private key: SK.seed || SK.prf || PK.seed || PK.root (64 octets).
#[derive(Clone)]
pub struct SlhDsaKey {
    pub set: SlhDsa,
    pub secret: Vec<u8>,
}

/// The traditional half of a composite key.
#[derive(Clone)]
pub enum TradKey {
    Ec(EcKey),
    Ed25519(ed25519_dalek::SigningKey),
    Ed448(Box<ed448_goldilocks::SigningKey>),
}

#[derive(Clone)]
pub struct CompositeKey {
    pub alg: &'static str,
    pub comp: Composite,
    pub ml_dsa: MlDsaKey,
    pub trad: TradKey,
}

/// A private signing key of any supported type.
#[derive(Clone)]
pub enum SigningKey {
    Rsa(Box<RsaPrivateKey>),
    Ec(EcKey),
    Ed25519(ed25519_dalek::SigningKey),
    Ed448(Box<ed448_goldilocks::SigningKey>),
    MlDsa(MlDsaKey),
    SlhDsa(SlhDsaKey),
    Composite(Box<CompositeKey>),
}

fn b64u(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

fn b64u_member(jwk: &Map<String, Value>, name: &str) -> Result<Vec<u8>, String> {
    let text = jwk.get(name).and_then(Value::as_str).ok_or_else(|| format!("the JWK has no \"{name}\""))?;
    if !text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        return Err(format!("the JWK's \"{name}\" is not base64url"));
    }
    URL_SAFE_NO_PAD.decode(text).map_err(|_| format!("the JWK's \"{name}\" is not base64url"))
}

fn random<const N: usize>() -> [u8; N] {
    use rand::RngExt;
    let mut out = [0u8; N];
    rand::rng().fill(&mut out[..]);
    out
}

// ---------------------------------------------------------------------------
// A minimal DER reader: just enough for PKCS #8, SEC 1 and PKCS #1 envelopes.

/// One TLV: (tag, contents, the octets after it).
pub fn der_next(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (first as usize, rest)
    } else {
        let count = (first & 0x7f) as usize;
        if count == 0 || count > 4 || rest.len() < count {
            return None;
        }
        let mut len = 0usize;
        for &b in &rest[..count] {
            len = (len << 8) | b as usize;
        }
        (len, &rest[count..])
    };
    if rest.len() < len {
        return None;
    }
    Some((tag, &rest[..len], &rest[len..]))
}

/// The dotted form of a DER OBJECT IDENTIFIER's contents.
pub fn oid_text(content: &[u8]) -> String {
    let mut parts: Vec<u64> = Vec::new();
    let mut value = 0u64;
    for (i, &b) in content.iter().enumerate() {
        value = (value << 7) | (b & 0x7f) as u64;
        if b & 0x80 == 0 {
            if parts.is_empty() {
                let first = if value < 40 { 0 } else if value < 80 { 1 } else { 2 };
                parts.push(first);
                parts.push(value - first * 40);
            } else {
                parts.push(value);
            }
            value = 0;
        } else if i == content.len() - 1 {
            return String::new();
        }
    }
    parts.iter().map(u64::to_string).collect::<Vec<_>>().join(".")
}

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len < 0x100 {
        vec![0x81, len as u8]
    } else if len < 0x10000 {
        vec![0x82, (len >> 8) as u8, len as u8]
    } else {
        vec![0x83, (len >> 16) as u8, (len >> 8) as u8, len as u8]
    }
}

pub fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend(der_len(content.len()));
    out.extend_from_slice(content);
    out
}

fn oid_der(dotted: &str) -> Vec<u8> {
    let parts: Vec<u64> = dotted.split('.').filter_map(|p| p.parse().ok()).collect();
    let mut out = vec![(parts[0] * 40 + parts[1]) as u8];
    for &part in &parts[2..] {
        let mut stack = vec![(part & 0x7f) as u8];
        let mut rest = part >> 7;
        while rest > 0 {
            stack.push(((rest & 0x7f) as u8) | 0x80);
            rest >>= 7;
        }
        stack.reverse();
        out.extend(stack);
    }
    der_tlv(0x06, &out)
}

/// The base64 body of every PEM block, with its label.
pub fn pem_blocks(text: &str) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let mut label: Option<String> = None;
    let mut body = String::new();
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("-----BEGIN ") {
            label = Some(rest.trim_end_matches('-').to_string());
            body.clear();
        } else if line.starts_with("-----END ") {
            if let Some(name) = label.take() {
                if let Ok(bytes) = STANDARD.decode(body.as_bytes()) {
                    out.push((name, bytes));
                }
            }
        } else if label.is_some() && !line.contains(':') {
            body.push_str(line);
        }
    }
    out
}

pub fn pem_encode(label: &str, der: &[u8]) -> String {
    let text = STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in text.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

// ---------------------------------------------------------------------------
// Curves and key material.

fn curve_from_oid(oid: &str) -> Result<Curve, String> {
    match oid {
        "1.2.840.10045.3.1.7" => Ok(Curve::P256),
        "1.3.132.0.34" => Ok(Curve::P384),
        "1.3.132.0.35" => Ok(Curve::P521),
        "1.3.132.0.10" => Ok(Curve::K256),
        other => Err(format!("the EC key's curve ({other}) is not supported: use P-256, P-384, P-521 or secp256k1")),
    }
}

fn curve_oid(curve: Curve) -> &'static str {
    match curve {
        Curve::P256 => "1.2.840.10045.3.1.7",
        Curve::P384 => "1.3.132.0.34",
        Curve::P521 => "1.3.132.0.35",
        Curve::K256 => "1.3.132.0.10",
    }
}

fn curve_from_crv(crv: &str) -> Result<Curve, String> {
    match crv {
        "P-256" => Ok(Curve::P256),
        "P-384" => Ok(Curve::P384),
        "P-521" => Ok(Curve::P521),
        "secp256k1" => Ok(Curve::K256),
        other => Err(format!("the EC key's curve ({other}) is not supported: use P-256, P-384, P-521 or secp256k1")),
    }
}

fn crv_name(curve: Curve) -> &'static str {
    match curve {
        Curve::P256 => "P-256",
        Curve::P384 => "P-384",
        Curve::P521 => "P-521",
        Curve::K256 => "secp256k1",
    }
}

impl EcKey {
    pub fn from_scalar(curve: Curve, d: &[u8]) -> Result<Self, String> {
        let bad = || "the EC private key is not valid for its curve".to_string();
        if d.len() != curve.field() {
            return Err(bad());
        }
        Ok(match curve {
            Curve::P256 => EcKey::P256(p256::ecdsa::SigningKey::from_slice(d).map_err(|_| bad())?),
            Curve::P384 => EcKey::P384(p384::ecdsa::SigningKey::from_slice(d).map_err(|_| bad())?),
            Curve::P521 => EcKey::P521(p521::ecdsa::SigningKey::from_slice(d).map_err(|_| bad())?),
            Curve::K256 => EcKey::K256(k256::ecdsa::SigningKey::from_slice(d).map_err(|_| bad())?),
        })
    }

    pub fn generate(curve: Curve) -> Self {
        use p256::elliptic_curve::Generate;
        match curve {
            Curve::P256 => EcKey::P256(p256::ecdsa::SigningKey::generate()),
            Curve::P384 => EcKey::P384(p384::ecdsa::SigningKey::generate()),
            Curve::P521 => EcKey::P521(p521::ecdsa::SigningKey::generate()),
            Curve::K256 => EcKey::K256(k256::ecdsa::SigningKey::generate()),
        }
    }

    pub fn curve(&self) -> Curve {
        match self {
            EcKey::P256(_) => Curve::P256,
            EcKey::P384(_) => Curve::P384,
            EcKey::P521(_) => Curve::P521,
            EcKey::K256(_) => Curve::K256,
        }
    }

    pub fn scalar(&self) -> Vec<u8> {
        match self {
            EcKey::P256(k) => k.to_bytes().to_vec(),
            EcKey::P384(k) => k.to_bytes().to_vec(),
            EcKey::P521(k) => k.to_bytes().to_vec(),
            EcKey::K256(k) => k.to_bytes().to_vec(),
        }
    }

    /// The uncompressed SEC 1 point `0x04 || x || y`.
    pub fn point(&self) -> Vec<u8> {
        match self {
            EcKey::P256(k) => k.verifying_key().to_sec1_point(false).as_bytes().to_vec(),
            EcKey::P384(k) => k.verifying_key().to_sec1_point(false).as_bytes().to_vec(),
            EcKey::P521(k) => k.verifying_key().to_sec1_point(false).as_bytes().to_vec(),
            EcKey::K256(k) => k.verifying_key().to_sec1_point(false).as_bytes().to_vec(),
        }
    }

    /// ECDSA with `hash` over `data`: the fixed-width `r || s`, or DER.
    pub fn sign_hash(&self, hash: crate::sigalg::Hash, data: &[u8], der: bool) -> Result<Vec<u8>, String> {
        use signature::hazmat::PrehashSigner;
        let digest = hash.digest(data);
        let fail = |_| "the ECDSA signature could not be made".to_string();
        macro_rules! run {
            ($m:ident, $k:expr) => {{
                let sig: $m::ecdsa::Signature = $k.sign_prehash(&digest).map_err(fail)?;
                if der { sig.to_der().as_bytes().to_vec() } else { sig.to_bytes().to_vec() }
            }};
        }
        Ok(match self {
            EcKey::P256(k) => run!(p256, k),
            EcKey::P384(k) => run!(p384, k),
            EcKey::P521(k) => run!(p521, k),
            EcKey::K256(k) => run!(k256, k),
        })
    }

    /// RFC 5915 `ECPrivateKey` with the curve OID and (unless `bare`) the public key.
    pub fn sec1_der(&self, with_public: bool) -> Vec<u8> {
        let mut body = der_tlv(0x02, &[1]);
        body.extend(der_tlv(0x04, &self.scalar()));
        body.extend(der_tlv(0xa0, &oid_der(curve_oid(self.curve()))));
        if with_public {
            let mut bits = vec![0u8];
            bits.extend(self.point());
            body.extend(der_tlv(0xa1, &der_tlv(0x03, &bits)));
        }
        der_tlv(0x30, &body)
    }
}

/// The scalar and curve of an RFC 5915 `ECPrivateKey`. `curve` is the curve
/// named outside it (PKCS #8 parameters), if any.
fn parse_ec_private_key(der: &[u8], curve: Option<Curve>) -> Result<EcKey, String> {
    let bad = || "the EC private key is not a valid ECPrivateKey".to_string();
    let (tag, body, _) = der_next(der).ok_or_else(bad)?;
    if tag != 0x30 {
        return Err(bad());
    }
    let (_, _version, rest) = der_next(body).ok_or_else(bad)?;
    let (tag, scalar, mut rest) = der_next(rest).ok_or_else(bad)?;
    if tag != 0x04 {
        return Err(bad());
    }
    let mut named = curve;
    while let Some((tag, content, after)) = der_next(rest) {
        if tag == 0xa0 {
            let (otag, oid, _) = der_next(content).ok_or_else(bad)?;
            if otag != 0x06 {
                return Err(bad());
            }
            let inner = curve_from_oid(&oid_text(oid))?;
            if named.is_some_and(|c| c != inner) {
                return Err("the EC private key names two different curves".into());
            }
            named = Some(inner);
        }
        rest = after;
    }
    let curve = named.ok_or_else(|| "the EC private key does not name its curve".to_string())?;
    EcKey::from_scalar(curve, scalar)
}

fn mldsa_from_alg(alg: &str) -> Option<MlDsa> {
    match alg {
        "ML-DSA-44" => Some(MlDsa::L44),
        "ML-DSA-65" => Some(MlDsa::L65),
        "ML-DSA-87" => Some(MlDsa::L87),
        _ => None,
    }
}

fn mldsa_alg(level: MlDsa) -> &'static str {
    match level {
        MlDsa::L44 => "ML-DSA-44",
        MlDsa::L65 => "ML-DSA-65",
        MlDsa::L87 => "ML-DSA-87",
    }
}

fn mldsa_oid(level: MlDsa) -> &'static str {
    match level {
        MlDsa::L44 => "2.16.840.1.101.3.4.3.17",
        MlDsa::L65 => "2.16.840.1.101.3.4.3.18",
        MlDsa::L87 => "2.16.840.1.101.3.4.3.19",
    }
}

fn slhdsa_from_alg(alg: &str) -> Option<SlhDsa> {
    match alg {
        "SLH-DSA-SHA2-128s" => Some(SlhDsa::Sha2_128s),
        "SLH-DSA-SHAKE-128s" => Some(SlhDsa::Shake128s),
        _ => None,
    }
}

fn slhdsa_alg(set: SlhDsa) -> &'static str {
    match set {
        SlhDsa::Sha2_128s => "SLH-DSA-SHA2-128s",
        SlhDsa::Shake128s => "SLH-DSA-SHAKE-128s",
    }
}

fn slhdsa_oid(set: SlhDsa) -> &'static str {
    match set {
        SlhDsa::Sha2_128s => "2.16.840.1.101.3.4.3.20",
        SlhDsa::Shake128s => "2.16.840.1.101.3.4.3.26",
    }
}

/// The JOSE composite names and their X.509 OIDs (RFC 10073).
const COMPOSITE_OIDS: &[(&str, &str)] = &[
    ("ML-DSA-44-ES256", "1.3.6.1.5.5.7.6.40"),
    ("ML-DSA-65-ES256", "1.3.6.1.5.5.7.6.45"),
    ("ML-DSA-65-ES384", "1.3.6.1.5.5.7.6.46"),
    ("ML-DSA-87-ES384", "1.3.6.1.5.5.7.6.49"),
    ("ML-DSA-44-Ed25519", "1.3.6.1.5.5.7.6.39"),
    ("ML-DSA-65-Ed25519", "1.3.6.1.5.5.7.6.48"),
    ("ML-DSA-87-Ed448", "1.3.6.1.5.5.7.6.51"),
];

fn static_alg(alg: &str) -> Option<&'static str> {
    SIGNING_ALGORITHMS.iter().copied().find(|a| *a == alg)
}

impl MlDsaKey {
    fn public(&self) -> Vec<u8> {
        macro_rules! run {
            ($p:ty) => {{
                let key = ml_dsa::SigningKey::<$p>::from_seed(&self.seed.into());
                key.verifying_key().encode().to_vec()
            }};
        }
        match self.level {
            MlDsa::L44 => run!(ml_dsa::MlDsa44),
            MlDsa::L65 => run!(ml_dsa::MlDsa65),
            MlDsa::L87 => run!(ml_dsa::MlDsa87),
        }
    }

    /// Hedged pure ML-DSA with the context `ctx`.
    fn sign(&self, data: &[u8], ctx: &[u8]) -> Result<Vec<u8>, String> {
        let mut rng = rand::rng();
        macro_rules! run {
            ($p:ty) => {{
                let key = ml_dsa::SigningKey::<$p>::from_seed(&self.seed.into());
                let sig = key.expanded_key().sign_randomized(data, ctx, &mut rng).map_err(|_| "the ML-DSA signature could not be made".to_string())?;
                sig.encode().to_vec()
            }};
        }
        Ok(match self.level {
            MlDsa::L44 => run!(ml_dsa::MlDsa44),
            MlDsa::L65 => run!(ml_dsa::MlDsa65),
            MlDsa::L87 => run!(ml_dsa::MlDsa87),
        })
    }
}

impl SlhDsaKey {
    /// From the 64-octet FIPS 205 private key, or the 48-octet SK.seed || SK.prf || PK.seed.
    fn new(set: SlhDsa, bytes: &[u8]) -> Result<Self, String> {
        macro_rules! run {
            ($p:ty) => {{
                match bytes.len() {
                    64 => slh_dsa::SigningKey::<$p>::try_from(bytes).map(|k| k.to_bytes().to_vec()).map_err(|_| "the SLH-DSA private key is not valid".to_string())?,
                    48 => slh_dsa::SigningKey::<$p>::slh_keygen_internal(&bytes[..16], &bytes[16..32], &bytes[32..48]).to_bytes().to_vec(),
                    _ => return Err("the SLH-DSA private key must be 64 octets (or the 48-octet seeds)".into()),
                }
            }};
        }
        let secret = match set {
            SlhDsa::Sha2_128s => run!(slh_dsa::Sha2_128s),
            SlhDsa::Shake128s => run!(slh_dsa::Shake128s),
        };
        Ok(Self { set, secret })
    }

    fn public(&self) -> Vec<u8> {
        self.secret[32..].to_vec()
    }

    fn sign(&self, data: &[u8]) -> Result<Vec<u8>, String> {
        let rand = random::<16>();
        macro_rules! run {
            ($p:ty) => {{
                let key = slh_dsa::SigningKey::<$p>::try_from(&self.secret[..]).map_err(|_| "the SLH-DSA private key is not valid".to_string())?;
                let sig = key.try_sign_with_context(data, &[], Some(&rand)).map_err(|_| "the SLH-DSA signature could not be made".to_string())?;
                signature::SignatureEncoding::to_vec(&sig)
            }};
        }
        Ok(match self.set {
            SlhDsa::Sha2_128s => run!(slh_dsa::Sha2_128s),
            SlhDsa::Shake128s => run!(slh_dsa::Shake128s),
        })
    }
}

impl TradKey {
    fn public(&self) -> Vec<u8> {
        match self {
            TradKey::Ec(key) => key.point(),
            TradKey::Ed25519(key) => key.verifying_key().to_bytes().to_vec(),
            TradKey::Ed448(key) => key.verifying_key().as_ref().to_vec(),
        }
    }

    /// The private half as -07 stores it: `ECPrivateKey` (curve OID, no
    /// public key) for ECDSA, the RFC 8032 key for EdDSA.
    fn private(&self) -> Vec<u8> {
        match self {
            TradKey::Ec(key) => key.sec1_der(false),
            TradKey::Ed25519(key) => key.to_bytes().to_vec(),
            TradKey::Ed448(key) => key.to_bytes().to_vec(),
        }
    }
}

impl CompositeKey {
    /// The composite private key: the 32-octet ML-DSA seed, then the
    /// traditional key (-07: an `ECPrivateKey`; -03: the bare scalar; EdDSA:
    /// the RFC 8032 key).
    fn from_private(alg: &'static str, bytes: &[u8]) -> Result<Self, String> {
        let comp = composite_of(alg).ok_or_else(|| format!("{alg} is not a composite algorithm"))?;
        if bytes.len() <= 32 {
            return Err(format!("the {alg} private key is too short"));
        }
        let (seed, trad) = bytes.split_at(32);
        let ml_dsa = MlDsaKey { level: comp.ml_dsa, seed: seed.try_into().unwrap_or([0; 32]) };
        let trad = match comp.trad {
            Trad::Ecdsa(curve) => {
                if trad.len() == curve.field() {
                    TradKey::Ec(EcKey::from_scalar(curve, trad)?)
                } else {
                    let key = parse_ec_private_key(trad, Some(curve))?;
                    TradKey::Ec(key)
                }
            }
            Trad::Ed25519 => {
                let key: [u8; 32] = trad.try_into().map_err(|_| format!("the {alg} Ed25519 half must be 32 octets"))?;
                TradKey::Ed25519(ed25519_dalek::SigningKey::from_bytes(&key))
            }
            Trad::Ed448 => {
                if trad.len() != 57 {
                    return Err(format!("the {alg} Ed448 half must be 57 octets"));
                }
                TradKey::Ed448(Box::new(ed448_goldilocks::SigningKey::try_from(trad).map_err(|_| format!("the {alg} Ed448 half is not valid"))?))
            }
        };
        Ok(Self { alg, comp, ml_dsa, trad })
    }

    fn generate(alg: &'static str) -> Result<Self, String> {
        let comp = composite_of(alg).ok_or_else(|| format!("{alg} is not a composite algorithm"))?;
        let ml_dsa = MlDsaKey { level: comp.ml_dsa, seed: random::<32>() };
        let trad = match comp.trad {
            Trad::Ecdsa(curve) => TradKey::Ec(EcKey::generate(curve)),
            Trad::Ed25519 => TradKey::Ed25519(ed25519_dalek::SigningKey::from_bytes(&random::<32>())),
            Trad::Ed448 => TradKey::Ed448(Box::new(ed448_goldilocks::SigningKey::try_from(&random::<57>()[..]).map_err(|_| "Ed448 key generation failed".to_string())?)),
        };
        Ok(Self { alg, comp, ml_dsa, trad })
    }

    fn private(&self) -> Vec<u8> {
        let mut out = self.ml_dsa.seed.to_vec();
        out.extend(self.trad.private());
        out
    }

    /// ML-DSA public key || traditional public key (-07: `0x04 || x || y`).
    fn public(&self) -> Vec<u8> {
        let mut out = self.ml_dsa.public();
        out.extend(self.trad.public());
        out
    }

    fn sign(&self, data: &[u8]) -> Result<Vec<u8>, String> {
        let message = composite_message(&self.comp, data);
        let mut out = self.ml_dsa.sign(&message, self.comp.label.as_bytes())?;
        let trad = match &self.trad {
            TradKey::Ec(key) => {
                let hash = match key.curve() {
                    Curve::P384 => crate::sigalg::Hash::Sha384,
                    _ => crate::sigalg::Hash::Sha256,
                };
                key.sign_hash(hash, &message, true)?
            }
            TradKey::Ed25519(key) => key.sign(&message).to_bytes().to_vec(),
            TradKey::Ed448(key) => key.sign_raw(&message).to_bytes().to_vec(),
        };
        out.extend(trad);
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// The signing key.

impl SigningKey {
    /// Reads a private key in PEM: PKCS #8 `PRIVATE KEY` (RSA, EC, Ed25519,
    /// Ed448, ML-DSA, SLH-DSA, composite ML-DSA), SEC 1 `EC PRIVATE KEY` or
    /// PKCS #1 `RSA PRIVATE KEY`; or a private JWK given as JSON text.
    pub fn from_text(text: &str) -> Result<Self, String> {
        let trimmed = text.trim();
        if trimmed.starts_with('{') {
            let value: Value = serde_json::from_str(trimmed).map_err(|_| "the private key is neither PEM nor a JWK".to_string())?;
            let map = value.as_object().ok_or_else(|| "the private key JWK is not an object".to_string())?;
            return Self::from_jwk(map);
        }
        Self::from_pem(trimmed)
    }

    pub fn from_pem(pem: &str) -> Result<Self, String> {
        let blocks = pem_blocks(pem);
        let (label, der) = blocks.into_iter().find(|(label, _)| label.ends_with("PRIVATE KEY")).ok_or_else(|| "no PRIVATE KEY block in the PEM".to_string())?;
        match label.as_str() {
            "PRIVATE KEY" => Self::from_pkcs8(&der),
            "EC PRIVATE KEY" => Ok(SigningKey::Ec(parse_ec_private_key(&der, None)?)),
            "RSA PRIVATE KEY" => {
                use rsa::pkcs1::DecodeRsaPrivateKey;
                let key = RsaPrivateKey::from_pkcs1_der(&der).map_err(|_| "the RSA private key could not be read".to_string())?;
                Self::rsa(key)
            }
            other => Err(format!("a {other} PEM block is not a supported private key")),
        }
    }

    fn rsa(key: RsaPrivateKey) -> Result<Self, String> {
        if key.size() * 8 < RSA_MIN_BITS {
            return Err(format!("the RSA key is {} bits; at least {RSA_MIN_BITS} are required", key.size() * 8));
        }
        Ok(SigningKey::Rsa(Box::new(key)))
    }

    /// A PKCS #8 `PrivateKeyInfo` (or `OneAsymmetricKey`).
    pub fn from_pkcs8(der: &[u8]) -> Result<Self, String> {
        let bad = || "the private key is not a valid PKCS #8 PrivateKeyInfo".to_string();
        let (tag, body, _) = der_next(der).ok_or_else(bad)?;
        if tag != 0x30 {
            return Err(bad());
        }
        let (_, _version, rest) = der_next(body).ok_or_else(bad)?;
        let (tag, algid, rest) = der_next(rest).ok_or_else(bad)?;
        if tag != 0x30 {
            return Err(bad());
        }
        let (tag, oid, params) = der_next(algid).ok_or_else(bad)?;
        if tag != 0x06 {
            return Err(bad());
        }
        let (tag, private, _) = der_next(rest).ok_or_else(bad)?;
        if tag != 0x04 {
            return Err(bad());
        }
        let oid = oid_text(oid);
        match oid.as_str() {
            "1.2.840.113549.1.1.1" => {
                use rsa::pkcs8::DecodePrivateKey;
                let key = RsaPrivateKey::from_pkcs8_der(der).map_err(|_| "the RSA private key could not be read".to_string())?;
                Self::rsa(key)
            }
            "1.2.840.113549.1.1.10" => Err("an RSASSA-PSS-only key is not supported: use an rsaEncryption RSA key".into()),
            "1.2.840.10045.2.1" => {
                let curve = match der_next(params) {
                    Some((0x06, curve_oid, _)) => Some(curve_from_oid(&oid_text(curve_oid))?),
                    _ => None,
                };
                Ok(SigningKey::Ec(parse_ec_private_key(private, curve)?))
            }
            "1.3.101.112" | "1.3.101.113" => {
                let (tag, raw, _) = der_next(private).ok_or_else(bad)?;
                if tag != 0x04 {
                    return Err(bad());
                }
                if oid == "1.3.101.112" {
                    let raw: [u8; 32] = raw.try_into().map_err(|_| "the Ed25519 private key must be 32 octets".to_string())?;
                    Ok(SigningKey::Ed25519(ed25519_dalek::SigningKey::from_bytes(&raw)))
                } else {
                    Self::ed448(raw)
                }
            }
            "1.3.101.110" | "1.3.101.111" => Err(format!("the key is {}, a key-agreement key, not a signing key", if oid.ends_with("110") { "X25519" } else { "X448" })),
            _ => {
                if let Some(level) = [MlDsa::L44, MlDsa::L65, MlDsa::L87].into_iter().find(|l| mldsa_oid(*l) == oid) {
                    return Ok(SigningKey::MlDsa(MlDsaKey { level, seed: mldsa_seed_from_pkcs8(private)? }));
                }
                if let Some(set) = [SlhDsa::Sha2_128s, SlhDsa::Shake128s].into_iter().find(|s| slhdsa_oid(*s) == oid) {
                    let raw = match der_next(private) {
                        Some((0x04, inner, rest)) if rest.is_empty() && (inner.len() == 64 || inner.len() == 48) => inner,
                        _ => private,
                    };
                    return Ok(SigningKey::SlhDsa(SlhDsaKey::new(set, raw)?));
                }
                if let Some((alg, _)) = COMPOSITE_OIDS.iter().find(|(_, o)| *o == oid) {
                    let alg = static_alg(alg).unwrap_or("");
                    return Ok(SigningKey::Composite(Box::new(CompositeKey::from_private(alg, private)?)));
                }
                Err(format!("a private key of type {oid} is not supported for signing"))
            }
        }
    }

    fn ed448(raw: &[u8]) -> Result<Self, String> {
        if raw.len() != 57 {
            return Err("the Ed448 private key must be 57 octets".into());
        }
        Ok(SigningKey::Ed448(Box::new(ed448_goldilocks::SigningKey::try_from(raw).map_err(|_| "the Ed448 private key is not valid".to_string())?)))
    }

    /// A private JWK: RSA (`n`, `e`, `d`, `p`, `q`), EC (`crv`, `d`), OKP
    /// (`crv` Ed25519 or Ed448, `d`) or AKP (`alg`, `priv`).
    pub fn from_jwk(jwk: &Map<String, Value>) -> Result<Self, String> {
        let kty = jwk.get("kty").and_then(Value::as_str).unwrap_or("");
        let key = match kty {
            "RSA" => {
                let num = |name: &str| b64u_member(jwk, name).map(|b| BoxedUint::from_be_slice_vartime(&b));
                let key = RsaPrivateKey::from_components(num("n")?, num("e")?, num("d")?, vec![num("p")?, num("q")?]).map_err(|_| "the RSA private JWK is not a valid key".to_string())?;
                Self::rsa(key)?
            }
            "EC" => {
                let curve = curve_from_crv(jwk.get("crv").and_then(Value::as_str).unwrap_or(""))?;
                SigningKey::Ec(EcKey::from_scalar(curve, &b64u_member(jwk, "d")?)?)
            }
            "OKP" => match jwk.get("crv").and_then(Value::as_str).unwrap_or("") {
                "Ed25519" => {
                    let d: [u8; 32] = b64u_member(jwk, "d")?.try_into().map_err(|_| "the Ed25519 private key must be 32 octets".to_string())?;
                    SigningKey::Ed25519(ed25519_dalek::SigningKey::from_bytes(&d))
                }
                "Ed448" => Self::ed448(&b64u_member(jwk, "d")?)?,
                crv @ ("X25519" | "X448") => return Err(format!("the key is {crv}, a key-agreement key, not a signing key")),
                other => return Err(format!("an OKP key on {other} is not supported for signing")),
            },
            "AKP" => {
                let alg = jwk.get("alg").and_then(Value::as_str).unwrap_or("");
                let priv_ = b64u_member(jwk, "priv")?;
                let key = Self::akp(alg, &priv_)?;
                if let Some(public) = jwk.get("pub").and_then(Value::as_str) {
                    if public != b64u(&key.public_bytes()) {
                        return Err("the AKP JWK's \"pub\" is not the public key of its \"priv\"".into());
                    }
                }
                key
            }
            other => return Err(format!("a JWK of kty {other:?} is not a supported signing key")),
        };
        if let Some(alg) = jwk.get("alg").and_then(Value::as_str) {
            key.check_alg(alg)?;
        }
        Ok(key)
    }

    fn akp(alg: &str, private: &[u8]) -> Result<Self, String> {
        if let Some(level) = mldsa_from_alg(alg) {
            let seed: [u8; 32] = private.try_into().map_err(|_| format!("the {alg} \"priv\" must be the 32-octet seed"))?;
            return Ok(SigningKey::MlDsa(MlDsaKey { level, seed }));
        }
        if let Some(set) = slhdsa_from_alg(alg) {
            return Ok(SigningKey::SlhDsa(SlhDsaKey::new(set, private)?));
        }
        if let Some(name) = static_alg(alg).filter(|a| composite_of(a).is_some()) {
            return Ok(SigningKey::Composite(Box::new(CompositeKey::from_private(name, private)?)));
        }
        Err(format!("an AKP key for {alg:?} is not a supported signing key"))
    }

    /// A new key for `alg` (RSA keys are 3072 bits).
    pub fn generate(alg: &str) -> Result<Self, String> {
        let mut rng = rand::rng();
        Ok(match alg {
            "RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512" => SigningKey::Rsa(Box::new(RsaPrivateKey::new(&mut rng, 3072).map_err(|_| "RSA key generation failed".to_string())?)),
            "ES256" => SigningKey::Ec(EcKey::generate(Curve::P256)),
            "ES384" => SigningKey::Ec(EcKey::generate(Curve::P384)),
            "ES512" => SigningKey::Ec(EcKey::generate(Curve::P521)),
            "ES256K" => SigningKey::Ec(EcKey::generate(Curve::K256)),
            "EdDSA" | "Ed25519" => SigningKey::Ed25519(ed25519_dalek::SigningKey::from_bytes(&random::<32>())),
            "Ed448" => Self::ed448(&random::<57>())?,
            _ => {
                if let Some(level) = mldsa_from_alg(alg) {
                    SigningKey::MlDsa(MlDsaKey { level, seed: random::<32>() })
                } else if let Some(set) = slhdsa_from_alg(alg) {
                    SigningKey::SlhDsa(SlhDsaKey::new(set, &random::<48>())?)
                } else if let Some(name) = static_alg(alg).filter(|a| composite_of(a).is_some()) {
                    SigningKey::Composite(Box::new(CompositeKey::generate(name)?))
                } else {
                    return Err(format!("cannot make a signing key for {alg}"));
                }
            }
        })
    }

    /// The algorithms this key can sign with, the default first.
    pub fn algorithms(&self) -> Vec<&'static str> {
        match self {
            SigningKey::Rsa(_) => RSA_ALGS.to_vec(),
            SigningKey::Ec(key) => vec![match key.curve() {
                Curve::P256 => "ES256",
                Curve::P384 => "ES384",
                Curve::P521 => "ES512",
                Curve::K256 => "ES256K",
            }],
            SigningKey::Ed25519(_) | SigningKey::Ed448(_) => vec!["EdDSA"],
            SigningKey::MlDsa(key) => vec![mldsa_alg(key.level)],
            SigningKey::SlhDsa(key) => vec![slhdsa_alg(key.set)],
            SigningKey::Composite(key) => vec![key.alg],
        }
    }

    pub fn default_alg(&self) -> &'static str {
        self.algorithms()[0]
    }

    /// A short name for the key type in error messages.
    pub fn describe(&self) -> String {
        match self {
            SigningKey::Rsa(key) => format!("an RSA-{} key", key.size() * 8),
            SigningKey::Ec(key) => format!("an EC {} key", crv_name(key.curve())),
            SigningKey::Ed25519(_) => "an Ed25519 key".into(),
            SigningKey::Ed448(_) => "an Ed448 key".into(),
            _ => format!("an AKP {} key", self.default_alg()),
        }
    }

    pub fn is_ed448(&self) -> bool {
        matches!(self, SigningKey::Ed448(_))
    }

    /// The key fits `alg`, or an error naming both.
    pub fn check_alg(&self, alg: &str) -> Result<(), String> {
        if self.algorithms().contains(&alg) {
            Ok(())
        } else {
            Err(format!("{alg} does not fit {} (it signs {})", self.describe(), self.algorithms().join(", ")))
        }
    }

    /// The JWS signature over `data` (the ASCII signing input).
    pub fn sign(&self, alg: &str, data: &[u8]) -> Result<Vec<u8>, String> {
        self.check_alg(alg)?;
        let mut rng = rand::rng();
        match self {
            SigningKey::Rsa(key) => {
                use signature::RandomizedSigner;
                let key = (**key).clone();
                Ok(match alg {
                    "RS256" => rsa::pkcs1v15::SigningKey::<Sha256>::new(key).sign_with_rng(&mut rng, data).to_vec(),
                    "RS384" => rsa::pkcs1v15::SigningKey::<Sha384>::new(key).sign_with_rng(&mut rng, data).to_vec(),
                    "RS512" => rsa::pkcs1v15::SigningKey::<Sha512>::new(key).sign_with_rng(&mut rng, data).to_vec(),
                    "PS256" => rsa::pss::SigningKey::<Sha256>::new(key).sign_with_rng(&mut rng, data).to_vec(),
                    "PS384" => rsa::pss::SigningKey::<Sha384>::new(key).sign_with_rng(&mut rng, data).to_vec(),
                    _ => rsa::pss::SigningKey::<Sha512>::new(key).sign_with_rng(&mut rng, data).to_vec(),
                })
            }
            SigningKey::Ec(key) => {
                let hash = match key.curve() {
                    Curve::P256 | Curve::K256 => crate::sigalg::Hash::Sha256,
                    Curve::P384 => crate::sigalg::Hash::Sha384,
                    Curve::P521 => crate::sigalg::Hash::Sha512,
                };
                key.sign_hash(hash, data, false)
            }
            SigningKey::Ed25519(key) => Ok(key.sign(data).to_bytes().to_vec()),
            SigningKey::Ed448(key) => Ok(key.sign_raw(data).to_bytes().to_vec()),
            SigningKey::MlDsa(key) => key.sign(data, &[]),
            SigningKey::SlhDsa(key) => key.sign(data),
            SigningKey::Composite(key) => key.sign(data),
        }
    }

    /// The raw public key of an AKP key (`pub`), or the SEC 1 point / RFC
    /// 8032 key of the others; the RSA modulus for RSA.
    pub fn public_bytes(&self) -> Vec<u8> {
        match self {
            SigningKey::Rsa(key) => key.n().to_be_bytes_trimmed_vartime().to_vec(),
            SigningKey::Ec(key) => key.point(),
            SigningKey::Ed25519(key) => key.verifying_key().to_bytes().to_vec(),
            SigningKey::Ed448(key) => key.verifying_key().as_ref().to_vec(),
            SigningKey::MlDsa(key) => key.public(),
            SigningKey::SlhDsa(key) => key.public(),
            SigningKey::Composite(key) => key.public(),
        }
    }

    /// The public JWK: only the members RFC 7638 names, plus `alg` (which
    /// AKP keys require).
    pub fn public_jwk(&self) -> Map<String, Value> {
        let mut out = Map::new();
        let mut put = |k: &str, v: String| {
            out.insert(k.into(), Value::String(v));
        };
        match self {
            SigningKey::Rsa(key) => {
                put("kty", "RSA".into());
                put("n", b64u(&key.n().to_be_bytes_trimmed_vartime()));
                put("e", b64u(&key.e().to_be_bytes_trimmed_vartime()));
            }
            SigningKey::Ec(key) => {
                let point = key.point();
                let field = key.curve().field();
                put("kty", "EC".into());
                put("crv", crv_name(key.curve()).into());
                put("x", b64u(&point[1..1 + field]));
                put("y", b64u(&point[1 + field..]));
            }
            SigningKey::Ed25519(_) | SigningKey::Ed448(_) => {
                put("kty", "OKP".into());
                put("crv", if self.is_ed448() { "Ed448".into() } else { "Ed25519".into() });
                put("x", b64u(&self.public_bytes()));
            }
            _ => {
                put("kty", "AKP".into());
                put("alg", self.default_alg().into());
                put("pub", b64u(&self.public_bytes()));
            }
        }
        out
    }

    /// The private JWK (with `kid` when given), for storing a generated key.
    pub fn private_jwk(&self, kid: Option<&str>) -> Map<String, Value> {
        let mut out = self.public_jwk();
        let mut put = |k: &str, v: Vec<u8>| {
            out.insert(k.into(), Value::String(b64u(&v)));
        };
        match self {
            SigningKey::Rsa(key) => {
                put("d", key.d().to_be_bytes_trimmed_vartime().to_vec());
                let primes = key.primes();
                if primes.len() >= 2 {
                    put("p", primes[0].to_be_bytes_trimmed_vartime().to_vec());
                    put("q", primes[1].to_be_bytes_trimmed_vartime().to_vec());
                }
                if let (Some(dp), Some(dq)) = (key.dp(), key.dq()) {
                    put("dp", dp.to_be_bytes_trimmed_vartime().to_vec());
                    put("dq", dq.to_be_bytes_trimmed_vartime().to_vec());
                }
                if let Some(qi) = key.crt_coefficient() {
                    put("qi", qi.to_be_bytes_trimmed_vartime().to_vec());
                }
            }
            SigningKey::Ec(key) => put("d", key.scalar()),
            SigningKey::Ed25519(key) => put("d", key.to_bytes().to_vec()),
            SigningKey::Ed448(key) => put("d", key.to_bytes().to_vec()),
            SigningKey::MlDsa(key) => put("priv", key.seed.to_vec()),
            SigningKey::SlhDsa(key) => put("priv", key.secret.clone()),
            SigningKey::Composite(key) => put("priv", key.private()),
        }
        if let Some(kid) = kid {
            out.insert("kid".into(), Value::String(kid.to_string()));
        }
        out
    }

    /// RFC 7638 JWK thumbprint, SHA-256, base64url. AKP keys: `alg`, `kty`, `pub`.
    pub fn thumbprint(&self) -> String {
        jwk_thumbprint(&self.public_jwk())
    }

    /// The key as PKCS #8 PEM.
    pub fn to_pkcs8_pem(&self) -> String {
        let (oid, params, private): (&str, Option<&str>, Vec<u8>) = match self {
            SigningKey::Rsa(key) => {
                use rsa::pkcs8::EncodePrivateKey;
                if let Ok(doc) = key.to_pkcs8_der() {
                    return pem_encode("PRIVATE KEY", doc.as_bytes());
                }
                return String::new();
            }
            SigningKey::Ec(key) => ("1.2.840.10045.2.1", Some(curve_oid(key.curve())), key.sec1_der(true)),
            SigningKey::Ed25519(key) => ("1.3.101.112", None, der_tlv(0x04, &key.to_bytes())),
            SigningKey::Ed448(key) => ("1.3.101.113", None, der_tlv(0x04, &key.to_bytes())),
            SigningKey::MlDsa(key) => (mldsa_oid(key.level), None, der_tlv(0x80, &key.seed)),
            SigningKey::SlhDsa(key) => (slhdsa_oid(key.set), None, key.secret.clone()),
            SigningKey::Composite(key) => (COMPOSITE_OIDS.iter().find(|(a, _)| *a == key.alg).map(|(_, o)| *o).unwrap_or(""), None, key.private()),
        };
        let mut algid = oid_der(oid);
        if let Some(params) = params {
            algid.extend(oid_der(params));
        }
        let mut body = der_tlv(0x02, &[0]);
        body.extend(der_tlv(0x30, &algid));
        body.extend(der_tlv(0x04, &private));
        pem_encode("PRIVATE KEY", &der_tlv(0x30, &body))
    }
}

/// The seed of an RFC 9881 ML-DSA private key (`seed`, or `both`); the
/// expanded-only form cannot be signed with here and is refused.
fn mldsa_seed_from_pkcs8(private: &[u8]) -> Result<[u8; 32], String> {
    let bad = || "the ML-DSA private key is not an RFC 9881 seed or seed-and-expanded key".to_string();
    let (tag, content, _) = der_next(private).ok_or_else(bad)?;
    let seed = match tag {
        0x80 => content,
        0x30 => {
            let (tag, seed, _) = der_next(content).ok_or_else(bad)?;
            if tag != 0x04 {
                return Err(bad());
            }
            seed
        }
        0x04 => return Err("an expanded-only ML-DSA private key is not supported: give the seed (RFC 9881 seed or both)".into()),
        _ => return Err(bad()),
    };
    seed.try_into().map_err(|_| bad())
}

/// RFC 7638 thumbprint of a public JWK (RSA, EC, OKP, AKP).
pub fn jwk_thumbprint(jwk: &Map<String, Value>) -> String {
    let get = |name: &str| jwk.get(name).and_then(Value::as_str).unwrap_or("");
    let canonical = match get("kty") {
        "RSA" => format!("{{\"e\":\"{}\",\"kty\":\"RSA\",\"n\":\"{}\"}}", get("e"), get("n")),
        "EC" => format!("{{\"crv\":\"{}\",\"kty\":\"EC\",\"x\":\"{}\",\"y\":\"{}\"}}", get("crv"), get("x"), get("y")),
        "OKP" => format!("{{\"crv\":\"{}\",\"kty\":\"OKP\",\"x\":\"{}\"}}", get("crv"), get("x")),
        "AKP" => format!("{{\"alg\":\"{}\",\"kty\":\"AKP\",\"pub\":\"{}\"}}", get("alg"), get("pub")),
        _ => return String::new(),
    };
    b64u(&Sha256::digest(canonical.as_bytes()))
}

/// One key per algorithm for the whole test run (RSA-3072 generation is slow
/// in a debug build). Every RSA algorithm shares the one RSA key.
#[cfg(test)]
pub(crate) fn test_key(alg: &str) -> SigningKey {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};
    static KEYS: OnceLock<Mutex<HashMap<String, SigningKey>>> = OnceLock::new();
    let name = if RSA_ALGS.contains(&alg) { "RSA" } else { alg };
    let mut keys = KEYS.get_or_init(|| Mutex::new(HashMap::new())).lock().unwrap();
    keys.entry(name.to_string()).or_insert_with(|| SigningKey::generate(alg).unwrap()).clone()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_algorithm_signs_and_the_verifier_accepts_it() {
        for alg in SIGNING_ALGORITHMS {
            let key = test_key(alg);
            let data = format!("signing input for {alg}");
            let sig = key.sign(alg, data.as_bytes()).unwrap();
            let jwk = key.public_jwk();
            assert!(crate::joseprovider::verify_raw(&jwk, alg, data.as_bytes(), &sig), "{alg} did not verify");
            assert!(!crate::joseprovider::verify_raw(&jwk, alg, b"other", &sig), "{alg} verified other data");
            // Round trip through the private JWK and PKCS #8.
            let again = SigningKey::from_jwk(&key.private_jwk(Some("k"))).unwrap();
            assert_eq!(again.public_jwk(), jwk, "{alg} JWK round trip");
            let again = SigningKey::from_pem(&key.to_pkcs8_pem()).unwrap();
            assert_eq!(again.public_jwk(), jwk, "{alg} PKCS #8 round trip");
        }
    }

    #[test]
    fn ecdsa_composites_use_the_07_encoding() {
        for alg in ["ML-DSA-44-ES256", "ML-DSA-65-ES256", "ML-DSA-65-ES384", "ML-DSA-87-ES384"] {
            let key = SigningKey::generate(alg).unwrap();
            let comp = composite_of(alg).unwrap();
            let Trad::Ecdsa(curve) = comp.trad else { unreachable!() };
            let public = key.public_bytes();
            let trad = &public[comp.ml_dsa.public_len()..];
            assert_eq!(trad.len(), 2 * curve.field() + 1, "{alg}");
            assert_eq!(trad[0], 0x04);
            let sig = key.sign(alg, b"m").unwrap();
            let half = &sig[comp.ml_dsa.signature_len()..];
            assert_eq!(half[0], 0x30, "{alg} traditional half is DER");
        }
    }

    #[test]
    fn rsa_under_2048_bits_and_key_agreement_keys_are_refused() {
        let mut rng = rand::rng();
        let small = RsaPrivateKey::new(&mut rng, 1024).unwrap();
        use rsa::pkcs8::EncodePrivateKey;
        let pem = small.to_pkcs8_pem(rsa::pkcs8::LineEnding::LF).unwrap();
        let err = SigningKey::from_pem(&pem).err().unwrap();
        assert!(err.contains("2048"), "{err}");
        let x25519 = serde_json::json!({"kty": "OKP", "crv": "X25519", "x": "AA", "d": b64u(&[1u8; 32])});
        let err = SigningKey::from_jwk(x25519.as_object().unwrap()).err().unwrap();
        assert!(err.contains("key-agreement"), "{err}");
        // PKCS #8 X25519 (RFC 8410).
        let mut body = der_tlv(0x02, &[0]);
        body.extend(der_tlv(0x30, &oid_der("1.3.101.110")));
        body.extend(der_tlv(0x04, &der_tlv(0x04, &[7u8; 32])));
        let err = SigningKey::from_pkcs8(&der_tlv(0x30, &body)).err().unwrap();
        assert!(err.contains("X25519"), "{err}");
    }

    #[test]
    fn the_curve_comes_from_the_oid_never_the_size() {
        // A secp256k1 key is ES256K, not ES256.
        let key = SigningKey::generate("ES256K").unwrap();
        let again = SigningKey::from_pem(&key.to_pkcs8_pem()).unwrap();
        assert_eq!(again.algorithms(), vec!["ES256K"]);
        assert!(again.check_alg("ES256").is_err());
        // brainpoolP256r1 (1.3.36.3.3.2.8.1.1.7) is refused, though it is 256 bits.
        let mut ec = der_tlv(0x02, &[1]);
        ec.extend(der_tlv(0x04, &[5u8; 32]));
        let mut algid = oid_der("1.2.840.10045.2.1");
        algid.extend(oid_der("1.3.36.3.3.2.8.1.1.7"));
        let mut body = der_tlv(0x02, &[0]);
        body.extend(der_tlv(0x30, &algid));
        body.extend(der_tlv(0x04, &der_tlv(0x30, &ec)));
        let err = SigningKey::from_pkcs8(&der_tlv(0x30, &body)).err().unwrap();
        assert!(err.contains("1.3.36.3.3.2.8.1.1.7"), "{err}");
    }

    #[test]
    fn an_akp_jwk_with_the_wrong_pub_is_refused() {
        let key = SigningKey::generate("ML-DSA-44").unwrap();
        let other = SigningKey::generate("ML-DSA-44").unwrap();
        let mut jwk = key.private_jwk(None);
        jwk.insert("pub".into(), other.public_jwk()["pub"].clone());
        assert!(SigningKey::from_jwk(&jwk).is_err());
    }
}
