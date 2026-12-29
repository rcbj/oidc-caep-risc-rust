// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//! base64url segments are decoded strictly: a segment whose last character
//! differs from the canonical one only in the bits that encode nothing is
//! refused, in every JWS segment, every JWE part and a JWK member, for a
//! row of each provider (`cryptotable.rs`).

use std::path::PathBuf;

use serde_json::{json, Map, Value};

use crate::cryptotable::{self, Kind, Provider};
use crate::sigsign::SigningKey;
use crate::{idtoken, joseprovider, jwe, verify_compact_jws};

use base64::alphabet;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig, URL_SAFE_NO_PAD};
use base64::engine::DecodePaddingMode;
use base64::Engine;

const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// `text` with the lowest bit of its last character's six flipped, which a
/// lenient decoder reads as the same octets; `None` when every bit encodes
/// something (a length that is a multiple of four).
fn non_canonical(text: &str) -> Option<String> {
    if text.is_empty() || text.len() % 4 == 0 {
        return None;
    }
    let last = *text.as_bytes().last().unwrap();
    let index = ALPHABET.iter().position(|c| *c == last).unwrap();
    let mut out = text[..text.len() - 1].to_string();
    out.push(ALPHABET[index ^ 1] as char);
    // The case is not vacuous: a decoder that ignores the unused bits reads
    // exactly the original octets, so only strictness can refuse it.
    let original = lenient().decode(text).expect("the original is base64url");
    assert_eq!(lenient().decode(&out).expect("a lenient decoder reads it"), original, "only unused bits changed");
    assert!(URL_SAFE_NO_PAD.decode(&out).is_err(), "the strict decoder refuses it");
    Some(out)
}

/// A decoder that accepts nonzero unused trailing bits: the behaviour the
/// tests prove this library does NOT have.
fn lenient() -> GeneralPurpose {
    GeneralPurpose::new(&alphabet::URL_SAFE, GeneralPurposeConfig::new().with_encode_padding(false).with_decode_padding_mode(DecodePaddingMode::RequireNone).with_decode_allow_trailing_bits(true))
}

/// `token` with segment `n` made non-canonical.
fn with_segment(token: &str, n: usize) -> Option<String> {
    let mut parts: Vec<String> = token.split('.').map(str::to_string).collect();
    parts[n] = non_canonical(&parts[n])?;
    Some(parts.join("."))
}

#[test]
fn a_non_canonical_jws_segment_or_key_member_is_refused() {
    for alg in ["ES256", "ML-DSA-44"] {
        let provider = cryptotable::provider(Kind::Jws, alg).unwrap();
        assert_eq!(provider, if alg == "ES256" { Provider::Standard } else { Provider::Iya });
        let key = SigningKey::generate(alg).unwrap();
        let jwk = key.public_jwk();
        let mut tried = [false; 3];
        // The `pad` member varies the header's length, so that each segment
        // has, in some token, a length with bits that encode nothing.
        for pad in 0..4 {
            let header = json!({"typ": "secevent+jwt", "pad": "x".repeat(pad)});
            let claims = json!({"iss": "https://op.example.test", "pad": "y".repeat(pad)});
            let token = joseprovider::sign_compact(&key, alg, &header, &claims).unwrap();
            verify_compact_jws(&token, &[jwk.clone()]).unwrap_or_else(|e| panic!("{alg}: {e}"));
            assert!(idtoken::signature_ok(&token, alg, &[jwk.clone()], b"").unwrap(), "{alg}");
            for n in 0..3 {
                let Some(bad) = with_segment(&token, n) else { continue };
                tried[n] = true;
                assert!(verify_compact_jws(&bad, &[jwk.clone()]).is_err(), "{alg} segment {n}");
                assert!(!idtoken::signature_ok(&bad, alg, &[jwk.clone()], b"").unwrap_or(false), "{alg} segment {n}");
            }
            let member = if alg == "ES256" { "x" } else { "pub" };
            let mut bad_key = jwk.clone();
            let value = bad_key[member].as_str().unwrap().to_string();
            bad_key.insert(member.into(), Value::String(non_canonical(&value).unwrap_or_else(|| panic!("{alg} {member}"))));
            assert!(verify_compact_jws(&token, &[bad_key.clone()]).is_err(), "{alg} JWK {member}");
            assert!(!idtoken::signature_ok(&token, alg, &[bad_key], b"").unwrap_or(false), "{alg} JWK {member}");
        }
        assert_eq!(tried, [true; 3], "{alg}: every segment was tried");
    }
}

#[test]
fn a_non_canonical_jwe_part_or_key_member_is_refused() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/tests/outbound/jwe");
    // (provider, what) pairs tried: what is a part index 0..5, or 5 for a
    // private key member.
    let mut tried = std::collections::BTreeSet::new();
    for entry in std::fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        let vector: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        if vector.get("expect").and_then(Value::as_str) != Some("decrypts") {
            continue;
        }
        let alg = vector["alg"].as_str().unwrap();
        let provider = cryptotable::provider(Kind::JweAlg, alg).unwrap();
        let token = vector["jwe"].as_str().unwrap();
        let key: Map<String, Value> = vector["recipient_private_jwk"].as_object().unwrap().clone();
        jwe::decrypt(token, &[key.clone()], true).unwrap_or_else(|e| panic!("{path:?}: {e:?}"));
        for n in 0..5 {
            let Some(bad) = with_segment(token, n) else { continue };
            tried.insert((provider == Provider::Standard, n));
            assert!(jwe::decrypt(&bad, &[key.clone()], true).is_err(), "{path:?} part {n}");
        }
        for member in ["d", "priv"] {
            let Some(value) = key.get(member).and_then(Value::as_str) else { continue };
            let Some(bad_value) = non_canonical(value) else { continue };
            let mut bad_key = key.clone();
            bad_key.insert(member.into(), Value::String(bad_value));
            tried.insert((provider == Provider::Standard, 5));
            assert!(jwe::decrypt(token, &[bad_key], true).is_err(), "{path:?} JWK {member}");
        }
    }
    // No vector of a standard row has a ciphertext whose length leaves bits
    // unused, so josekit encrypts a few here (to a vector's key) that do.
    let vector: Value = serde_json::from_str(&std::fs::read_to_string(dir.join("RSA-OAEP-256__A256GCM.json")).unwrap()).unwrap();
    let key: Map<String, Value> = vector["recipient_private_jwk"].as_object().unwrap().clone();
    let public = josekit::jwk::Jwk::from_map(vector["recipient_public_jwk"].as_object().unwrap().clone()).unwrap();
    let encrypter = josekit::jwe::RSA_OAEP_256.encrypter_from_jwk(&public).unwrap();
    for len in 1..4 {
        let mut header = josekit::jwe::JweHeader::new();
        header.set_content_encryption("A256GCM");
        let token = josekit::jwe::serialize_compact(&b"z".repeat(len), &header, &encrypter).unwrap();
        assert_eq!(jwe::decrypt(&token, &[key.clone()], true).unwrap().1, b"z".repeat(len));
        let Some(bad) = with_segment(&token, 3) else { continue };
        tried.insert((true, 3));
        assert!(jwe::decrypt(&bad, &[key.clone()], true).is_err(), "ciphertext of {len}");
    }
    // The IV is 12 octets, 16 characters, so it has no non-canonical form.
    for standard in [true, false] {
        for what in [0, 1, 3, 4, 5] {
            assert!(tried.contains(&(standard, what)), "standard={standard}: {what} was never tried");
        }
    }
}
