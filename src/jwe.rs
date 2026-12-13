// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//! JWE decryption (RFC 7516, compact serialization) of what a provider
//! encrypts to this client: ID Tokens and UserInfo responses.
//!
//! Key management (`alg`):
//! - RSA-OAEP-256 (RFC 7518 section 4.3), RSA keys of 2048 bits or more (RSA-OAEP
//!   with SHA-1 and RSA1_5 are refused);
//! - ECDH-ES, ECDH-ES+A128KW/A192KW/A256KW (RFC 7518 section 4.6), EC P-256/384/521;
//! - ML-KEM-512/768/1024 direct and ML-KEM-512+A128KW, -768+A192KW,
//!   -1024+A256KW (draft-ietf-jose-pqc-kem-05 as iya-sts reads it: the `ek`
//!   header, KMAC256 with AlgorithmID = `enc` (direct) or `alg` (key wrap),
//!   no PartyU/PartyV, a 64-octet `d || z` private seed);
//! - HPKE-0 to HPKE-16, Integrated and `-KE` (draft-ietf-jose-hpke-encrypt-22,
//!   hybrids from draft-reddy-cose-jose-pqc-hybrid-hpke-11).
//!
//! Content encryption (`enc`): A128GCM, A192GCM, A256GCM; A128CBC-HS256,
//! A192CBC-HS384, A256CBC-HS512 only with `allow_cbc`. `zip`, `crit` and
//! RSA1_5 are refused. Every failure after the header is read is the one
//! error [`DECRYPT_FAILED`], whatever went wrong (no padding or key oracle).

use aes_gcm::aead::{Aead, KeyInit, Payload};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hmac::{Hmac, Mac};
use p256::elliptic_curve::sec1::ToSec1Point;
use rsa::traits::PublicKeyParts;
use rsa::{BoxedUint, PrivateKey as RsaPrivateKey};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256, Sha384, Sha512};

/// The one message for every decryption failure.
pub const DECRYPT_FAILED: &str = "the encrypted token could not be decrypted";

/// Every key-management algorithm this module decrypts.
pub const JWE_ALGORITHMS: &[&str] = &[
    "RSA-OAEP-256", "ECDH-ES", "ECDH-ES+A128KW", "ECDH-ES+A192KW", "ECDH-ES+A256KW",
    "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", "ML-KEM-512+A128KW", "ML-KEM-768+A192KW", "ML-KEM-1024+A256KW",
    "HPKE-0", "HPKE-1", "HPKE-2", "HPKE-3", "HPKE-4", "HPKE-5", "HPKE-6", "HPKE-7", "HPKE-8", "HPKE-9",
    "HPKE-10", "HPKE-11", "HPKE-12", "HPKE-13", "HPKE-14", "HPKE-15", "HPKE-16",
    "HPKE-0-KE", "HPKE-1-KE", "HPKE-2-KE", "HPKE-3-KE", "HPKE-5-KE", "HPKE-7-KE", "HPKE-8-KE", "HPKE-9-KE",
    "HPKE-10-KE", "HPKE-11-KE", "HPKE-12-KE", "HPKE-13-KE", "HPKE-14-KE", "HPKE-15-KE", "HPKE-16-KE",
];

/// Content encryption always accepted.
pub const JWE_GCM: &[&str] = &["A128GCM", "A192GCM", "A256GCM"];
/// Content encryption accepted only with `allow_cbc`.
pub const JWE_CBC: &[&str] = &["A128CBC-HS256", "A192CBC-HS384", "A256CBC-HS512"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JweError(pub String);

fn failed() -> JweError {
    JweError(DECRYPT_FAILED.into())
}

fn b64u(text: &str) -> Option<Vec<u8>> {
    if !text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        return None;
    }
    URL_SAFE_NO_PAD.decode(text).ok()
}

fn enc_b64u(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

fn member(jwk: &Map<String, Value>, name: &str) -> Option<Vec<u8>> {
    jwk.get(name).and_then(Value::as_str).and_then(b64u)
}

fn text<'a>(jwk: &'a Map<String, Value>, name: &str) -> &'a str {
    jwk.get(name).and_then(Value::as_str).unwrap_or("")
}

/// The CEK length an `enc` needs.
fn cek_len(enc: &str) -> Option<usize> {
    Some(match enc {
        "A128GCM" => 16,
        "A192GCM" => 24,
        "A256GCM" => 32,
        "A128CBC-HS256" => 32,
        "A192CBC-HS384" => 48,
        "A256CBC-HS512" => 64,
        _ => return None,
    })
}

/// The JOSE HPKE number and whether it is the `-KE` form.
fn hpke_number(alg: &str) -> Option<(u8, bool)> {
    let rest = alg.strip_prefix("HPKE-")?;
    let (num, ke) = match rest.strip_suffix("-KE") {
        Some(num) => (num, true),
        None => (rest, false),
    };
    let n: u8 = num.parse().ok()?;
    if n > 16 || (ke && (n == 4 || n == 6)) || num.starts_with('0') && num.len() > 1 {
        return None;
    }
    Some((n, ke))
}

/// The recipient key shape an HPKE suite needs: (kty, crv) for classical, None for AKP.
fn hpke_key_shape(n: u8) -> Option<(&'static str, &'static str)> {
    match n {
        0 | 7 => Some(("EC", "P-256")),
        1 => Some(("EC", "P-384")),
        2 => Some(("EC", "P-521")),
        3 | 4 => Some(("OKP", "X25519")),
        5 | 6 => Some(("OKP", "X448")),
        _ => None,
    }
}

fn mlkem_level(alg: &str) -> Option<(u16, bool)> {
    match alg {
        "ML-KEM-512" => Some((512, false)),
        "ML-KEM-768" => Some((768, false)),
        "ML-KEM-1024" => Some((1024, false)),
        "ML-KEM-512+A128KW" => Some((512, true)),
        "ML-KEM-768+A192KW" => Some((768, true)),
        "ML-KEM-1024+A256KW" => Some((1024, true)),
        _ => None,
    }
}

/// Whether `jwk` (a private key) can open a JWE with `alg`.
pub fn key_fits(jwk: &Map<String, Value>, alg: &str, header: &Map<String, Value>) -> bool {
    let kty = text(jwk, "kty");
    let key_alg = text(jwk, "alg");
    if !matches!(text(jwk, "use"), "" | "enc") {
        return false;
    }
    if kty == "AKP" {
        return key_alg == alg;
    }
    if !key_alg.is_empty() && key_alg != alg {
        return false;
    }
    match alg {
        "RSA-OAEP-256" => kty == "RSA",
        "ECDH-ES" | "ECDH-ES+A128KW" | "ECDH-ES+A192KW" | "ECDH-ES+A256KW" => {
            let epk_crv = header.get("epk").and_then(Value::as_object).map(|e| text(e, "crv")).unwrap_or("");
            kty == "EC" && text(jwk, "crv") == epk_crv
        }
        _ => match hpke_number(alg).and_then(|(n, _)| hpke_key_shape(n)) {
            Some((want_kty, want_crv)) => kty == want_kty && text(jwk, "crv") == want_crv,
            None => false,
        },
    }
}

// ---------------------------------------------------------------------------
// KDFs.

fn left_encode(x: u64) -> Vec<u8> {
    let bytes = x.to_be_bytes();
    let skip = bytes.iter().take_while(|b| **b == 0).count().min(7);
    let mut out = vec![(8 - skip) as u8];
    out.extend_from_slice(&bytes[skip..]);
    out
}

fn right_encode(x: u64) -> Vec<u8> {
    let bytes = x.to_be_bytes();
    let skip = bytes.iter().take_while(|b| **b == 0).count().min(7);
    let mut out = bytes[skip..].to_vec();
    out.push((8 - skip) as u8);
    out
}

/// KMAC256(K, X, L, S) of NIST SP 800-185, `out_len` octets.
pub fn kmac256(key: &[u8], data: &[u8], out_len: usize, custom: &[u8]) -> Vec<u8> {
    use cshake::digest::{ExtendableOutput, Update, XofReader};
    const RATE: usize = 136;
    let mut h = cshake::CShake256::new_with_function_name(b"KMAC", custom);
    let mut padded = left_encode(RATE as u64);
    padded.extend(left_encode(key.len() as u64 * 8));
    padded.extend_from_slice(key);
    while padded.len() % RATE != 0 {
        padded.push(0);
    }
    h.update(&padded);
    h.update(data);
    h.update(&right_encode(out_len as u64 * 8));
    let mut out = vec![0u8; out_len];
    h.finalize_xof().read(&mut out);
    out
}

/// The KMAC input X of draft-ietf-jose-pqc-kem-05 as iya-sts builds it.
pub fn mlkem_kdf_input(algorithm_id: &str, out_len: usize) -> Vec<u8> {
    let mut x = (algorithm_id.len() as u32).to_be_bytes().to_vec();
    x.extend_from_slice(algorithm_id.as_bytes());
    x.extend_from_slice(&((out_len * 8) as u32).to_be_bytes());
    x
}

/// RFC 7518 section 4.6.2 Concat KDF with SHA-256.
fn concat_kdf(z: &[u8], algorithm_id: &str, apu: &[u8], apv: &[u8], out_len: usize) -> Vec<u8> {
    let mut other = Vec::new();
    for field in [algorithm_id.as_bytes(), apu, apv] {
        other.extend_from_slice(&(field.len() as u32).to_be_bytes());
        other.extend_from_slice(field);
    }
    other.extend_from_slice(&((out_len * 8) as u32).to_be_bytes());
    let mut out = Vec::new();
    let mut counter = 1u32;
    while out.len() < out_len {
        let mut h = Sha256::new();
        h.update(counter.to_be_bytes());
        h.update(z);
        h.update(&other);
        out.extend_from_slice(&h.finalize());
        counter += 1;
    }
    out.truncate(out_len);
    out
}

fn aes_kw_unwrap(kek: &[u8], wrapped: &[u8]) -> Option<Vec<u8>> {
    if wrapped.len() < 24 || wrapped.len() % 8 != 0 {
        return None;
    }
    let mut buf = vec![0u8; wrapped.len() - 8];
    let out = match kek.len() {
        16 => aes_kw::KwAes128::new_from_slice(kek).ok()?.unwrap_key(wrapped, &mut buf).ok()?.to_vec(),
        24 => aes_kw::KwAes192::new_from_slice(kek).ok()?.unwrap_key(wrapped, &mut buf).ok()?.to_vec(),
        32 => aes_kw::KwAes256::new_from_slice(kek).ok()?.unwrap_key(wrapped, &mut buf).ok()?.to_vec(),
        _ => return None,
    };
    Some(out)
}

// ---------------------------------------------------------------------------
// Content decryption.

fn constant_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn decrypt_content(enc: &str, cek: &[u8], iv: &[u8], ciphertext: &[u8], tag: &[u8], aad: &[u8]) -> Option<Vec<u8>> {
    if cek_len(enc)? != cek.len() {
        return None;
    }
    match enc {
        "A128GCM" | "A192GCM" | "A256GCM" => {
            if iv.len() != 12 || tag.len() != 16 {
                return None;
            }
            let mut msg = ciphertext.to_vec();
            msg.extend_from_slice(tag);
            let nonce = aes_gcm::Nonce::try_from(iv).ok()?;
            let payload = Payload { msg: &msg, aad };
            match enc {
                "A128GCM" => aes_gcm::Aes128Gcm::new_from_slice(cek).ok()?.decrypt(&nonce, payload).ok(),
                "A192GCM" => aes_gcm::AesGcm::<aes::Aes192, aes_gcm::aead::consts::U12>::new_from_slice(cek).ok()?.decrypt(&nonce, payload).ok(),
                _ => aes_gcm::Aes256Gcm::new_from_slice(cek).ok()?.decrypt(&nonce, payload).ok(),
            }
        }
        _ => {
            // RFC 7518 section 5.2: MAC_KEY || ENC_KEY, tag = first half of the HMAC.
            let half = cek.len() / 2;
            let (mac_key, enc_key) = cek.split_at(half);
            if iv.len() != 16 || tag.len() != half || ciphertext.is_empty() || ciphertext.len() % 16 != 0 {
                return None;
            }
            let al = ((aad.len() as u64) * 8).to_be_bytes();
            let mac = |data: &[&[u8]]| -> Option<Vec<u8>> {
                macro_rules! run {
                    ($h:ty) => {{
                        let mut m = <Hmac<$h> as hmac::KeyInit>::new_from_slice(mac_key).ok()?;
                        for d in data {
                            m.update(d);
                        }
                        m.finalize().into_bytes().to_vec()
                    }};
                }
                Some(match half {
                    16 => run!(Sha256),
                    24 => run!(Sha384),
                    _ => run!(Sha512),
                })
            };
            let full = mac(&[aad, iv, ciphertext, &al])?;
            if !constant_eq(&full[..half], tag) {
                return None;
            }
            use cbc::cipher::{BlockModeDecrypt, KeyIvInit};
            let mut buf = ciphertext.to_vec();
            let plain = match half {
                16 => cbc::Decryptor::<aes::Aes128>::new_from_slices(enc_key, iv).ok()?.decrypt_padded::<cbc::cipher::block_padding::Pkcs7>(&mut buf).ok()?.to_vec(),
                24 => cbc::Decryptor::<aes::Aes192>::new_from_slices(enc_key, iv).ok()?.decrypt_padded::<cbc::cipher::block_padding::Pkcs7>(&mut buf).ok()?.to_vec(),
                _ => cbc::Decryptor::<aes::Aes256>::new_from_slices(enc_key, iv).ok()?.decrypt_padded::<cbc::cipher::block_padding::Pkcs7>(&mut buf).ok()?.to_vec(),
            };
            Some(plain)
        }
    }
}

// ---------------------------------------------------------------------------
// Key material.

fn rsa_private(jwk: &Map<String, Value>) -> Option<RsaPrivateKey> {
    let num = |name: &str| member(jwk, name).map(|b| BoxedUint::from_be_slice_vartime(&b));
    let key = RsaPrivateKey::from_components(num("n")?, num("e")?, num("d")?, vec![num("p")?, num("q")?]).ok()?;
    if key.size() * 8 < crate::sigalg::RSA_MIN_BITS {
        return None;
    }
    Some(key)
}

fn mlkem_seed(jwk: &Map<String, Value>) -> Option<[u8; 64]> {
    member(jwk, "priv")?.try_into().ok()
}

fn mlkem_decaps(level: u16, seed: &[u8; 64], ct: &[u8]) -> Option<Vec<u8>> {
    use ml_kem::{Decapsulate, FromSeed};
    macro_rules! run {
        ($p:ty, $len:expr) => {{
            if ct.len() != $len {
                return None;
            }
            let (dk, _) = <$p>::from_seed(&(*seed).into());
            dk.decapsulate_slice(ct).ok()?.to_vec()
        }};
    }
    Some(match level {
        512 => run!(ml_kem::MlKem512, 768),
        768 => run!(ml_kem::MlKem768, 1088),
        _ => run!(ml_kem::MlKem1024, 1568),
    })
}

fn ecdh(jwk: &Map<String, Value>, epk: &Map<String, Value>) -> Option<Vec<u8>> {
    if text(epk, "kty") != "EC" || text(epk, "crv") != text(jwk, "crv") {
        return None;
    }
    let d = member(jwk, "d")?;
    let mut point = vec![0x04];
    point.extend(member(epk, "x")?);
    point.extend(member(epk, "y")?);
    macro_rules! run {
        ($m:ident) => {{
            let secret = $m::SecretKey::from_slice(&d).ok()?;
            let public = $m::PublicKey::from_sec1_bytes(&point).ok()?;
            let shared = $m::ecdh::diffie_hellman(secret.to_nonzero_scalar(), public.as_affine());
            shared.raw_secret_bytes().to_vec()
        }};
    }
    Some(match text(jwk, "crv") {
        "P-256" => run!(p256),
        "P-384" => run!(p384),
        "P-521" => run!(p521),
        _ => return None,
    })
}

/// The private key octets the `hpke` crate reads for suite `n`.
fn hpke_private(jwk: &Map<String, Value>, n: u8) -> Option<Vec<u8>> {
    if hpke_key_shape(n).is_some() {
        member(jwk, "d")
    } else {
        member(jwk, "priv")
    }
}

fn hpke_open_with<A, K, M>(sk: &[u8], enc: &[u8], info: &[u8], aad: &[u8], ct: &[u8]) -> Option<Vec<u8>>
where
    A: hpke::aead::Aead,
    K: hpke::kdf::Kdf,
    M: hpke::Kem,
{
    use hpke::Deserializable;
    let sk = M::PrivateKey::from_bytes(sk).ok()?;
    let enc = M::EncappedKey::from_bytes(enc).ok()?;
    let mut ctx = hpke::setup_receiver::<A, K, M>(&hpke::OpModeR::Base, &sk, &enc, info).ok()?;
    ctx.open(ct, aad).ok()
}

/// HPKE base-mode single-shot open for JOSE suite `n`.
fn hpke_open(n: u8, sk: &[u8], enc: &[u8], info: &[u8], aad: &[u8], ct: &[u8]) -> Option<Vec<u8>> {
    use crate::hpke_kems::{MlKem512, X448HkdfSha512};
    use hpke::aead::{AesGcm128, AesGcm256, ChaCha20Poly1305};
    use hpke::kdf::{HkdfSha256, HkdfSha384, HkdfSha512, KdfShake256};
    use hpke::kem::{DhP256HkdfSha256, DhP384HkdfSha384, DhP521HkdfSha512, MlKem1024, MlKem1024P384, MlKem768, MlKem768P256, X25519HkdfSha256, XWing};
    match n {
        0 => hpke_open_with::<AesGcm128, HkdfSha256, DhP256HkdfSha256>(sk, enc, info, aad, ct),
        1 => hpke_open_with::<AesGcm256, HkdfSha384, DhP384HkdfSha384>(sk, enc, info, aad, ct),
        2 => hpke_open_with::<AesGcm256, HkdfSha512, DhP521HkdfSha512>(sk, enc, info, aad, ct),
        3 => hpke_open_with::<AesGcm128, HkdfSha256, X25519HkdfSha256>(sk, enc, info, aad, ct),
        4 => hpke_open_with::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(sk, enc, info, aad, ct),
        5 => hpke_open_with::<AesGcm256, HkdfSha512, X448HkdfSha512>(sk, enc, info, aad, ct),
        6 => hpke_open_with::<ChaCha20Poly1305, HkdfSha512, X448HkdfSha512>(sk, enc, info, aad, ct),
        7 => hpke_open_with::<AesGcm256, HkdfSha256, DhP256HkdfSha256>(sk, enc, info, aad, ct),
        8 => hpke_open_with::<AesGcm256, KdfShake256, MlKem768P256>(sk, enc, info, aad, ct),
        9 => hpke_open_with::<ChaCha20Poly1305, KdfShake256, MlKem768P256>(sk, enc, info, aad, ct),
        10 => hpke_open_with::<AesGcm256, KdfShake256, XWing>(sk, enc, info, aad, ct),
        11 => hpke_open_with::<ChaCha20Poly1305, KdfShake256, XWing>(sk, enc, info, aad, ct),
        12 => hpke_open_with::<AesGcm256, KdfShake256, MlKem1024P384>(sk, enc, info, aad, ct),
        13 => hpke_open_with::<ChaCha20Poly1305, KdfShake256, MlKem1024P384>(sk, enc, info, aad, ct),
        14 => hpke_open_with::<AesGcm128, KdfShake256, MlKem512>(sk, enc, info, aad, ct),
        15 => hpke_open_with::<AesGcm256, KdfShake256, MlKem768>(sk, enc, info, aad, ct),
        16 => hpke_open_with::<AesGcm256, KdfShake256, MlKem1024>(sk, enc, info, aad, ct),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Decryption.

/// A parsed compact JWE.
pub struct Parsed {
    pub header: Map<String, Value>,
    protected: String,
    encrypted_key: Vec<u8>,
    iv: Vec<u8>,
    ciphertext: Vec<u8>,
    tag: Vec<u8>,
}

pub fn is_compact_jwe(token: &str) -> bool {
    token.split('.').count() == 5
}

/// Reads the five segments and the protected header, and refuses what this
/// library never opens (`zip`, `crit`, an algorithm or enc it does not do,
/// CBC without `allow_cbc`). These answers depend on the header alone.
pub fn parse(token: &str, allow_cbc: bool) -> Result<Parsed, JweError> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 5 {
        return Err(JweError("the token is not a compact JWE".into()));
    }
    let malformed = || JweError("the JWE is malformed".into());
    let header_bytes = b64u(parts[0]).ok_or_else(malformed)?;
    let header: Value = serde_json::from_slice(&header_bytes).map_err(|_| malformed())?;
    let header = header.as_object().cloned().ok_or_else(malformed)?;
    if header.contains_key("zip") {
        return Err(JweError("a compressed JWE (zip) is refused".into()));
    }
    if header.contains_key("crit") {
        return Err(JweError("a JWE with crit is refused".into()));
    }
    let alg = text(&header, "alg");
    if !JWE_ALGORITHMS.contains(&alg) {
        return Err(JweError(format!("JWE alg {alg:?} is not supported")));
    }
    let integrated = hpke_number(alg).is_some_and(|(_, ke)| !ke);
    if integrated {
        if header.contains_key("enc") {
            return Err(JweError("an Integrated HPKE JWE carries no enc".into()));
        }
    } else {
        let enc = text(&header, "enc");
        if JWE_CBC.contains(&enc) && !allow_cbc {
            return Err(JweError(format!("JWE enc {enc} (CBC) is refused unless allowCbcJwe is on")));
        }
        if !JWE_GCM.contains(&enc) && !JWE_CBC.contains(&enc) {
            return Err(JweError(format!("JWE enc {enc:?} is not supported")));
        }
    }
    let seg = |i: usize| b64u(parts[i]).ok_or_else(malformed);
    Ok(Parsed { protected: parts[0].to_string(), encrypted_key: seg(1)?, iv: seg(2)?, ciphertext: seg(3)?, tag: seg(4)?, header })
}

/// Decrypts with the first key that opens it. Keys are chosen by `kid` when
/// the header names one that is present, else every key that fits the alg
/// is tried. Returns the plaintext.
pub fn decrypt(token: &str, keys: &[Map<String, Value>], allow_cbc: bool) -> Result<(Map<String, Value>, Vec<u8>), JweError> {
    let parsed = parse(token, allow_cbc)?;
    let alg = text(&parsed.header, "alg").to_string();
    let fitting: Vec<&Map<String, Value>> = keys.iter().filter(|k| key_fits(k, &alg, &parsed.header)).collect();
    if fitting.is_empty() {
        return Err(JweError(format!("no decryption key for JWE alg {alg}")));
    }
    let kid = text(&parsed.header, "kid");
    let named: Vec<&Map<String, Value>> = fitting.iter().copied().filter(|k| !kid.is_empty() && text(k, "kid") == kid).collect();
    let candidates = if named.is_empty() { fitting } else { named };
    for key in candidates {
        if let Some(plain) = open_with(&parsed, key) {
            return Ok((parsed.header.clone(), plain));
        }
    }
    Err(failed())
}

fn open_with(p: &Parsed, jwk: &Map<String, Value>) -> Option<Vec<u8>> {
    let alg = text(&p.header, "alg");
    let enc = text(&p.header, "enc");
    let aad = p.protected.as_bytes();
    if let Some((n, ke)) = hpke_number(alg) {
        let sk = hpke_private(jwk, n)?;
        if !ke {
            if !p.iv.is_empty() || !p.tag.is_empty() {
                return None;
            }
            return hpke_open(n, &sk, &p.encrypted_key, b"", aad, &p.ciphertext);
        }
        let ek = p.header.get("ek").and_then(Value::as_str).and_then(b64u)?;
        let mut info = b"JOSE-HPKE rcpt".to_vec();
        info.push(0xff);
        info.extend_from_slice(enc.as_bytes());
        info.push(0xff);
        let cek = hpke_open(n, &sk, &ek, &info, b"", &p.encrypted_key)?;
        return decrypt_content(enc, &cek, &p.iv, &p.ciphertext, &p.tag, aad);
    }
    let cek = match alg {
        "RSA-OAEP-256" => {
            let key = rsa_private(jwk)?;
            key.decrypt_blinded(&mut rand::rng(), rsa::Oaep::<Sha256>::new(), &p.encrypted_key).ok()?
        }
        "ECDH-ES" | "ECDH-ES+A128KW" | "ECDH-ES+A192KW" | "ECDH-ES+A256KW" => {
            let epk = p.header.get("epk").and_then(Value::as_object)?;
            let z = ecdh(jwk, epk)?;
            let apu = match p.header.get("apu") {
                Some(v) => b64u(v.as_str()?)?,
                None => Vec::new(),
            };
            let apv = match p.header.get("apv") {
                Some(v) => b64u(v.as_str()?)?,
                None => Vec::new(),
            };
            if alg == "ECDH-ES" {
                if !p.encrypted_key.is_empty() {
                    return None;
                }
                concat_kdf(&z, enc, &apu, &apv, cek_len(enc)?)
            } else {
                let kek_len = match alg {
                    "ECDH-ES+A128KW" => 16,
                    "ECDH-ES+A192KW" => 24,
                    _ => 32,
                };
                aes_kw_unwrap(&concat_kdf(&z, alg, &apu, &apv, kek_len), &p.encrypted_key)?
            }
        }
        _ => {
            let (level, kw) = mlkem_level(alg)?;
            let ct = p.header.get("ek").and_then(Value::as_str).and_then(b64u)?;
            let ss = mlkem_decaps(level, &mlkem_seed(jwk)?, &ct)?;
            if kw {
                let kek_len = match level {
                    512 => 16,
                    768 => 24,
                    _ => 32,
                };
                let kek = kmac256(&ss, &mlkem_kdf_input(alg, kek_len), kek_len, b"");
                aes_kw_unwrap(&kek, &p.encrypted_key)?
            } else {
                if !p.encrypted_key.is_empty() {
                    return None;
                }
                let len = cek_len(enc)?;
                kmac256(&ss, &mlkem_kdf_input(enc, len), len, b"")
            }
        }
    };
    decrypt_content(enc, &cek, &p.iv, &p.ciphertext, &p.tag, aad)
}

// ---------------------------------------------------------------------------
// Keys for the operator to register.

fn random_bytes(n: usize) -> Vec<u8> {
    use rand::RngExt;
    let mut out = vec![0u8; n];
    rand::rng().fill(&mut out[..]);
    out
}

fn ec_jwk(crv: &str, d: &[u8], point: &[u8]) -> Map<String, Value> {
    let field = (point.len() - 1) / 2;
    let mut out = Map::new();
    out.insert("kty".into(), "EC".into());
    out.insert("crv".into(), crv.into());
    out.insert("x".into(), enc_b64u(&point[1..1 + field]).into());
    out.insert("y".into(), enc_b64u(&point[1 + field..]).into());
    out.insert("d".into(), enc_b64u(d).into());
    out
}

fn ec_generate(crv: &str) -> Map<String, Value> {
    use p256::elliptic_curve::Generate;
    macro_rules! run {
        ($m:ident) => {{
            let secret = $m::SecretKey::generate();
            let point = secret.public_key().to_sec1_point(false);
            ec_jwk(crv, &secret.to_bytes(), point.as_bytes())
        }};
    }
    match crv {
        "P-384" => run!(p384),
        "P-521" => run!(p521),
        _ => run!(p256),
    }
}

/// The public key octets of an AKP decryption key (`pub`) from its `priv`.
fn akp_public(alg: &str, private: &[u8]) -> Option<Vec<u8>> {
    use hpke::{Deserializable, Kem, Serializable};
    use ml_kem::{FromSeed, KeyExport};
    fn of<M: hpke::Kem>(sk: &[u8]) -> Option<Vec<u8>> {
        let sk = M::PrivateKey::from_bytes(sk).ok()?;
        Some(M::sk_to_pk(&sk).to_bytes().to_vec())
    }
    let level = mlkem_level(alg).map(|(l, _)| l).or(match hpke_number(alg) {
        Some((14, _)) => Some(512),
        Some((15, _)) => Some(768),
        Some((16, _)) => Some(1024),
        _ => None,
    });
    if let Some(level) = level {
        let seed: [u8; 64] = private.try_into().ok()?;
        return Some(match level {
            512 => ml_kem::MlKem512::from_seed(&seed.into()).1.to_bytes().to_vec(),
            768 => ml_kem::MlKem768::from_seed(&seed.into()).1.to_bytes().to_vec(),
            _ => ml_kem::MlKem1024::from_seed(&seed.into()).1.to_bytes().to_vec(),
        });
    }
    match hpke_number(alg)?.0 {
        8 | 9 => of::<hpke::kem::MlKem768P256>(private),
        10 | 11 => of::<hpke::kem::XWing>(private),
        12 | 13 => of::<hpke::kem::MlKem1024P384>(private),
        _ => None,
    }
}

/// A new private decryption JWK for `alg` (`use: enc`, `alg`, `kid`).
/// RSA keys are 3072 bits; ECDH-ES keys P-256.
pub fn generate_key(alg: &str, kid: &str) -> Result<Map<String, Value>, JweError> {
    if !JWE_ALGORITHMS.contains(&alg) {
        return Err(JweError(format!("JWE alg {alg:?} is not supported")));
    }
    let mut jwk = match alg {
        "RSA-OAEP-256" => {
            let key = crate::sigsign::SigningKey::generate("PS256").map_err(JweError)?;
            let mut jwk = key.private_jwk(None);
            jwk.retain(|k, _| k != "alg");
            jwk
        }
        "ECDH-ES" | "ECDH-ES+A128KW" | "ECDH-ES+A192KW" | "ECDH-ES+A256KW" => ec_generate("P-256"),
        _ => match hpke_number(alg).and_then(|(n, _)| hpke_key_shape(n).map(|s| (n, s))) {
            Some((_, ("EC", crv))) => ec_generate(crv),
            Some((n, (_, crv))) => {
                let mut out = Map::new();
                out.insert("kty".into(), "OKP".into());
                out.insert("crv".into(), crv.into());
                let (d, x) = if n <= 4 {
                    let d: [u8; 32] = random_bytes(32).try_into().unwrap_or([1; 32]);
                    let x = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(d)).to_bytes().to_vec();
                    (d.to_vec(), x)
                } else {
                    use hpke::Kem;
                    let d: [u8; 56] = random_bytes(56).try_into().unwrap_or([1; 56]);
                    let x = crate::hpke_kems::X448HkdfSha512::sk_to_pk(&crate::hpke_kems::x448kem::PrivateKey(d)).0.to_vec();
                    (d.to_vec(), x)
                };
                out.insert("x".into(), enc_b64u(&x).into());
                out.insert("d".into(), enc_b64u(&d).into());
                out
            }
            None => {
                let seed_len = if mlkem_level(alg).is_some() || matches!(hpke_number(alg), Some((14..=16, _))) { 64 } else { 32 };
                let private = random_bytes(seed_len);
                let public = akp_public(alg, &private).ok_or_else(|| JweError(format!("cannot make a key for {alg}")))?;
                let mut out = Map::new();
                out.insert("kty".into(), "AKP".into());
                out.insert("pub".into(), enc_b64u(&public).into());
                out.insert("priv".into(), enc_b64u(&private).into());
                out
            }
        },
    };
    jwk.insert("use".into(), "enc".into());
    jwk.insert("alg".into(), alg.into());
    jwk.insert("kid".into(), kid.into());
    Ok(jwk)
}

/// The public half of a private decryption JWK, for registration.
pub fn public_jwk(private: &Map<String, Value>) -> Map<String, Value> {
    let mut out = private.clone();
    for name in ["d", "p", "q", "dp", "dq", "qi", "oth", "priv", "k"] {
        out.remove(name);
    }
    out
}

/// Checks a configured private decryption JWK: its type, that it has its
/// private part, that the public part matches it, and RSA's 2048-bit floor.
pub fn check_key(jwk: &Map<String, Value>) -> Result<(), JweError> {
    let kid = text(jwk, "kid");
    let what = if kid.is_empty() { "a decryption key".to_string() } else { format!("decryption key {kid}") };
    let fail = |why: &str| Err(JweError(format!("{what}: {why}")));
    if !matches!(text(jwk, "use"), "" | "enc") {
        return fail("use must be enc");
    }
    let alg = text(jwk, "alg");
    if !alg.is_empty() && !JWE_ALGORITHMS.contains(&alg) {
        return fail(&format!("alg {alg} is not a supported JWE algorithm"));
    }
    match text(jwk, "kty") {
        "RSA" => match rsa_private(jwk) {
            Some(_) => Ok(()),
            None => fail("not a valid RSA private key of 2048 bits or more"),
        },
        "EC" => {
            let point = |m: &Map<String, Value>| {
                let mut p = vec![4u8];
                p.extend(member(m, "x").unwrap_or_default());
                p.extend(member(m, "y").unwrap_or_default());
                p
            };
            let d = member(jwk, "d").unwrap_or_default();
            let ok = match text(jwk, "crv") {
                "P-256" => p256::SecretKey::from_slice(&d).ok().map(|s| s.public_key().to_sec1_point(false).as_bytes().to_vec()),
                "P-384" => p384::SecretKey::from_slice(&d).ok().map(|s| s.public_key().to_sec1_point(false).as_bytes().to_vec()),
                "P-521" => p521::SecretKey::from_slice(&d).ok().map(|s| s.public_key().to_sec1_point(false).as_bytes().to_vec()),
                _ => return fail("an EC decryption key must be on P-256, P-384 or P-521"),
            };
            if ok == Some(point(jwk)) { Ok(()) } else { fail("the EC private key does not match x and y") }
        }
        "OKP" => {
            let d = member(jwk, "d").unwrap_or_default();
            let x = member(jwk, "x").unwrap_or_default();
            let derived = match text(jwk, "crv") {
                "X25519" => <[u8; 32]>::try_from(&d[..]).ok().map(|d| x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(d)).to_bytes().to_vec()),
                "X448" => <[u8; 56]>::try_from(&d[..]).ok().map(|d| {
                    use hpke::Kem;
                    crate::hpke_kems::X448HkdfSha512::sk_to_pk(&crate::hpke_kems::x448kem::PrivateKey(d)).0.to_vec()
                }),
                _ => return fail("an OKP decryption key must be X25519 or X448"),
            };
            if derived == Some(x) { Ok(()) } else { fail("the OKP private key does not match x") }
        }
        "AKP" => {
            if alg.is_empty() {
                return fail("an AKP key must name its alg");
            }
            let private = member(jwk, "priv").unwrap_or_default();
            match akp_public(alg, &private) {
                Some(public) if Some(&public) == member(jwk, "pub").as_ref() || !jwk.contains_key("pub") => Ok(()),
                Some(_) => fail("pub is not the public key of priv"),
                None => fail("priv is not a valid private key for its alg"),
            }
        }
        other => fail(&format!("kty {other:?} cannot decrypt")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kmac256_matches_the_nist_sample() {
        // NIST SP 800-185 KMAC sample #4: KMAC256, key 0x40..0x5F, data 00 01 02 03,
        // L = 512, S = "My Tagged Application".
        let key: Vec<u8> = (0x40..=0x5f).collect();
        let out = kmac256(&key, &[0, 1, 2, 3], 64, b"My Tagged Application");
        let hex: String = out.iter().map(|b| format!("{b:02X}")).collect();
        assert_eq!(hex, "20C570C31346F703C9AC36C61C03CB64C3970D0CFC787E9B79599D273A68D2F7F69D4CC3DE9D104A351689F27CF6F5951F0103F33F4F24871024D9C27773A8DD");
    }

    #[test]
    fn every_algorithm_can_make_a_key_that_checks() {
        for alg in JWE_ALGORITHMS {
            let jwk = generate_key(alg, "k").unwrap();
            check_key(&jwk).unwrap_or_else(|e| panic!("{alg}: {e:?}"));
            assert!(public_jwk(&jwk).get("d").is_none() && public_jwk(&jwk).get("priv").is_none());
        }
    }

    #[test]
    fn cbc_needs_the_opt_in_and_zip_is_refused() {
        let header = |h: &str| enc_b64u(h.as_bytes());
        let token = format!("{}.AA.AA.AA.AA", header(r#"{"alg":"RSA-OAEP-256","enc":"A128CBC-HS256"}"#));
        assert!(parse(&token, false).err().unwrap().0.contains("allowCbcJwe"));
        assert!(parse(&token, true).is_ok());
        let token = format!("{}.AA.AA.AA.AA", header(r#"{"alg":"RSA-OAEP-256","enc":"A128GCM","zip":"DEF"}"#));
        assert!(parse(&token, true).err().unwrap().0.contains("zip"));
        let token = format!("{}.AA.AA.AA.AA", header(r#"{"alg":"RSA1_5","enc":"A128GCM"}"#));
        assert!(parse(&token, true).is_err());
    }
}
