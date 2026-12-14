// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//! Every signature iya-sts can put on a Security Event Token (`verify_compact_jws`)
//! or an ID Token (the signature step of `validate_id_token`), from the vectors in
//! `src/tests/sig_interop/` (see its README), and the allow-lists `JWS_ALGORITHMS`
//! and `ID_TOKEN_HMAC_ALGORITHMS`.

use crate::b64::{b64url_decode, b64url_encode};
use crate::discovery::check_id_token_alg;
use crate::idtoken::signature_ok;
use crate::value::JsonMap;
use crate::{verify_compact_jws, ID_TOKEN_HMAC_ALGORITHMS, JWS_ALGORITHMS};
use serde_json::{json, Value};
use std::path::PathBuf;

fn load(file: &str) -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/tests/sig_interop").join(file);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|err| panic!("{file}: {err}"));
    serde_json::from_str(&text).unwrap()
}

/// The JWS vectors of `index.json`: (file, alg, expected valid).
fn jws_vectors() -> Vec<(String, String, bool)> {
    let index = load("index.json");
    let out: Vec<(String, String, bool)> = index["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|one| one["kind"] == "jws")
        .map(|one| (one["file"].as_str().unwrap().to_string(), one["alg"].as_str().unwrap().to_string(), one["expect"] == "valid"))
        .collect();
    assert!(out.len() >= 140, "the index lists {} JWS vectors", out.len());
    out
}

fn keys_of(vector: &Value) -> Vec<JsonMap> {
    vector["jwks"]["keys"].as_array().unwrap().iter().map(|key| key.as_object().unwrap().clone()).collect()
}

/// The ID token signature step, with the `oct` key's octets as the client secret.
fn id_token_signature(vector: &Value, alg: &str) -> Result<bool, crate::OidcError> {
    let keys = keys_of(vector);
    let secret = if alg.starts_with("HS") { b64url_decode(keys[0]["k"].as_str().unwrap(), "k").unwrap() } else { Vec::new() };
    signature_ok(vector["token"].as_str().unwrap(), alg, &keys, &secret)
}

#[test]
fn every_set_vector_gets_its_expected_verdict() {
    let mut checked = 0;
    for (file, alg, valid) in jws_vectors() {
        if alg.starts_with("HS") {
            continue;
        }
        let vector = load(&file);
        let result = verify_compact_jws(vector["token"].as_str().unwrap(), &keys_of(&vector));
        if valid {
            let (header, payload) = result.unwrap_or_else(|err| panic!("{file} must verify: {err}"));
            assert_eq!(Value::Object(payload), vector["payload"], "{file}");
            assert_eq!(header["alg"], json!(alg), "{file}");
        } else {
            let err = result.err().unwrap_or_else(|| panic!("{file} must be refused"));
            assert_eq!(err.code, "signature", "{file}: {err}");
            assert!(err.message.contains("does not verify"), "{file}: {err}");
        }
        checked += 1;
    }
    assert!(checked >= 120, "{checked}");
}

#[test]
fn a_set_signed_with_hmac_is_refused() {
    for (file, alg, _) in jws_vectors().into_iter().filter(|(_, alg, _)| alg.starts_with("HS")) {
        let vector = load(&file);
        let err = verify_compact_jws(vector["token"].as_str().unwrap(), &keys_of(&vector)).err().unwrap();
        assert!(err.message.contains(&format!("signed with {alg}, which this receiver does not verify")), "{file}: {err}");
    }
}

#[test]
fn every_id_token_vector_gets_its_expected_verdict() {
    for (file, alg, valid) in jws_vectors() {
        let vector = load(&file);
        let verdict = id_token_signature(&vector, &alg).unwrap_or_else(|err| panic!("{file}: {err}"));
        assert_eq!(verdict, valid, "{file}");
    }
}

/// `Ed25519` as a JWS `alg` has no iya-sts vector (iya-sts uses RFC 9864 names
/// only in COSE), so this signs one.
fn ed25519_named_token() -> (String, Vec<JsonMap>) {
    use ed25519_dalek::Signer;
    let key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
    let header = b64url_encode(br#"{"alg":"Ed25519","kid":"ed","typ":"JWT"}"#);
    let payload = b64url_encode(br#"{"iss":"https://sts.example.test"}"#);
    let input = format!("{header}.{payload}");
    let token = format!("{input}.{}", b64url_encode(&key.sign(input.as_bytes()).to_bytes()));
    let jwk = json!({"kty": "OKP", "crv": "Ed25519", "kid": "ed", "use": "sig", "x": b64url_encode(key.verifying_key().as_bytes())});
    (token, vec![jwk.as_object().unwrap().clone()])
}

#[test]
fn every_listed_algorithm_has_a_vector_that_verifies() {
    let vectors = jws_vectors();
    for alg in JWS_ALGORITHMS.iter().chain(ID_TOKEN_HMAC_ALGORITHMS) {
        check_id_token_alg(alg).unwrap_or_else(|err| panic!("{alg}: {err}"));
        if *alg == "Ed25519" {
            let (token, keys) = ed25519_named_token();
            verify_compact_jws(&token, &keys).unwrap();
            assert!(signature_ok(&token, alg, &keys, b"").unwrap());
            continue;
        }
        let passing = vectors.iter().filter(|(_, one, valid)| one == alg && *valid).filter(|(file, _, _)| {
            let vector = load(file);
            let token = vector["token"].as_str().unwrap();
            let as_id_token = id_token_signature(&vector, alg).unwrap_or(false);
            as_id_token && (alg.starts_with("HS") || verify_compact_jws(token, &keys_of(&vector)).is_ok())
        });
        assert!(passing.count() > 0, "{alg} is listed but no vector verifies");
    }
    for alg in ["none", "Ed448", "ESP256"] {
        assert!(!JWS_ALGORITHMS.contains(&alg), "{alg}");
        assert!(check_id_token_alg(alg).is_err(), "{alg}");
    }
}

#[test]
fn eddsa_runs_the_curve_the_key_names() {
    for curve in ["ed25519", "ed448"] {
        let vector = load(&format!("jws/EdDSA-{curve}.json"));
        let token = vector["token"].as_str().unwrap();
        let mut keys = keys_of(&vector);
        verify_compact_jws(token, &keys).unwrap();
        let other = if curve == "ed25519" { "Ed448" } else { "Ed25519" };
        keys[0].insert("crv".into(), json!(other));
        assert!(verify_compact_jws(token, &keys).err().unwrap().message.contains("does not verify"), "{curve}");
        assert!(!signature_ok(token, "EdDSA", &keys, b"").unwrap(), "{curve}");
    }
}

#[test]
fn an_akp_key_bound_to_another_algorithm_is_not_used() {
    let vector = load("jws/ML-DSA-65.json");
    let token = vector["token"].as_str().unwrap();
    let mut keys = keys_of(&vector);
    keys[0].insert("alg".into(), json!("ML-DSA-87"));
    assert!(verify_compact_jws(token, &keys).is_err());
    keys[0].remove("alg");
    assert!(verify_compact_jws(token, &keys).is_err());
}

#[test]
fn composite_message_representatives_match_the_signer() {
    for (file, alg, valid) in jws_vectors() {
        let Some(comp) = crate::sigalg::composite(&alg) else { continue };
        if !valid {
            continue;
        }
        let vector = load(&file);
        let token = vector["token"].as_str().unwrap();
        let input = &token[..token.rfind('.').unwrap()];
        let built: String = crate::sigalg::composite_message(&comp, input.as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(built, vector["composite"]["message_representative_hex"].as_str().unwrap(), "{file}");
    }
}

/// Every row of SPEC.md's at_hash table, against values computed outside this
/// crate (Python's hashlib) for one access token.
#[test]
fn at_hash_uses_the_table_for_every_algorithm() {
    const TOKEN: &str = "jHkWEdUXMU1BwAsC4vtUsZwnNQnN2xXjQbKgm1ppAk";
    const SHA256: &str = "eGej1WElLpbEKNkOyrtbtw";
    const SHA384: &str = "VQYfKXYKicW92911q6eUI4CyfQ4Um4G2";
    const SHA512: &str = "dKMyKqYKOY7znjyA69iOSdAqQp-EH3Tgu-_cnOQ4a88";
    const SHAKE256_114: &str = "8JJoAJg7Sm0R_s_ioK4kSJQdAKMpUzx1TkLPsKHASCBoAqMN7QlY5RcAiA3ORQgEBa7PjPNXSngI";
    let rows: &[(&[&str], &str)] = &[
        (&["RS256", "PS256", "ES256", "HS256", "ES256K"], SHA256),
        (&["RS384", "PS384", "ES384", "HS384"], SHA384),
        (&["RS512", "PS512", "ES512", "HS512"], SHA512),
        (&["EdDSA"], SHA512),
        (&["ML-DSA-44"], SHA256),
        (&["ML-DSA-65"], SHA384),
        (&["ML-DSA-87"], SHA512),
        (&["SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-128s"], SHA256),
        (&["ML-DSA-44-ES256", "ML-DSA-65-ES256"], SHA256),
        (&["ML-DSA-65-ES384", "ML-DSA-87-ES384"], SHA384),
        (&["ML-DSA-44-Ed25519", "ML-DSA-65-Ed25519"], SHA512),
        (&["ML-DSA-87-Ed448"], SHAKE256_114),
        (&["something-else"], SHA256),
    ];
    let mut covered = Vec::new();
    for (algs, want) in rows {
        for alg in *algs {
            assert_eq!(crate::hash_claim(TOKEN, alg), *want, "{alg}");
            covered.push(*alg);
        }
    }
    // Every algorithm an ID Token may use has a row.
    for alg in JWS_ALGORITHMS.iter().chain(ID_TOKEN_HMAC_ALGORITHMS).filter(|alg| **alg != "Ed25519") {
        assert!(covered.contains(alg), "{alg} has no at_hash row");
    }
}

/// A compact JWS MAC'd with `secret` under HS256/384/512.
fn hmac_token(alg: &str, secret: &[u8]) -> String {
    use hmac::{KeyInit, Mac};
    let signing = format!("{}.{}", b64url_encode(format!(r#"{{"alg":"{alg}","typ":"JWT"}}"#).as_bytes()), b64url_encode(br#"{"sub":"alice"}"#));
    let mac = match alg {
        "HS384" => hmac::Hmac::<sha2::Sha384>::new_from_slice(secret).unwrap().chain_update(signing.as_bytes()).finalize().into_bytes().to_vec(),
        "HS512" => hmac::Hmac::<sha2::Sha512>::new_from_slice(secret).unwrap().chain_update(signing.as_bytes()).finalize().into_bytes().to_vec(),
        _ => hmac::Hmac::<sha2::Sha256>::new_from_slice(secret).unwrap().chain_update(signing.as_bytes()).finalize().into_bytes().to_vec(),
    };
    format!("{signing}.{}", b64url_encode(&mac))
}

#[test]
fn an_hmac_secret_one_octet_short_is_refused_and_the_hash_length_verifies() {
    for (alg, size) in [("HS256", 32usize), ("HS384", 48), ("HS512", 64)] {
        // Correctly MAC'd under the short secret, so only the length can refuse it.
        let short = vec![b'k'; size - 1];
        let err = signature_ok(&hmac_token(alg, &short), alg, &[], &short).unwrap_err();
        assert_eq!(err.code, "signature", "{alg}");
        assert!(
            err.to_string().contains(&format!("the client secret is {} octets; {alg} needs at least {size} (RFC 7518 section 3.2)", size - 1)),
            "{alg}: {err}"
        );
        let exact = vec![b'k'; size];
        assert!(signature_ok(&hmac_token(alg, &exact), alg, &[], &exact).unwrap(), "{alg}");
    }
}
