// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//! What this client signs (DPoP proofs, `private_key_jwt` assertions) with
//! every algorithm it offers, and every JWE iya-sts encrypts to a client
//! (`src/tests/outbound/jwe`, see its README).
//!
//! With `OUTBOUND_ARTIFACTS=<dir>` the signing tests also write each proof
//! and assertion in the input format of sig-interop-vectors' harness
//! (`outbound/tools/sts-verify.mjs`), which runs iya-sts's own verifiers
//! over them. CI cannot run that image; the PR records the result.

use std::collections::HashMap;
use std::path::PathBuf;

use serde_json::{json, Map, Value};

use crate::dpop::{Dpop, DPOP_ED448_REFUSED};
use crate::jwe::{self, DECRYPT_FAILED, JWE_ALGORITHMS, JWE_CBC, JWE_GCM};
use crate::rp::{apply_client_auth, ClientKey};
use crate::sigsign::{SigningKey, SIGNING_ALGORITHMS};
use crate::{verify_compact_jws, JWS_ALGORITHMS};

const ISSUER: &str = "https://as.example.test";
const TOKEN_ENDPOINT: &str = "https://as.example.test/oauth2/token";

fn vectors() -> Vec<(String, Value)> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/tests/outbound/jwe");
    let mut out: Vec<(String, Value)> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|entry| {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().to_string();
            (name, serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap())
        })
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    assert!(out.len() >= 130, "{} JWE vectors", out.len());
    out
}

fn obj(value: &Value) -> Map<String, Value> {
    value.as_object().unwrap().clone()
}

/// (decrypts in development, decrypts in product)
fn verdict(vector: &Value) -> (bool, bool) {
    if let Some(by_mode) = vector.get("expect_by_mode") {
        (by_mode["development"] == "decrypts", by_mode["product"] == "decrypts")
    } else {
        let ok = vector["expect"] == "decrypts";
        (ok, ok)
    }
}

fn artifacts_dir() -> Option<PathBuf> {
    let dir = std::env::var("OUTBOUND_ARTIFACTS").ok().filter(|v| !v.is_empty())?;
    let dir = PathBuf::from(dir);
    std::fs::create_dir_all(&dir).ok()?;
    Some(dir)
}

/// The harness input for one artifact: `now` is the token's own `iat` (so a
/// slow test run does not expire it), and ES256K is refused in product mode
/// unless the realm lists it (OUTBOUND_SPEC.md section 2.4).
fn write_artifact(name: &str, mut value: Value) {
    let token = value.get("proof").or(value.get("assertion")).and_then(Value::as_str).unwrap_or("").to_string();
    value["now"] = claims_of(&token)["iat"].clone();
    if value["alg"] == "ES256K" {
        value.as_object_mut().unwrap().remove("expect");
        value["expect_by_mode"] = json!({"development": "accepted", "product": "refused"});
    }
    if let Some(dir) = artifacts_dir() {
        std::fs::write(dir.join(format!("{name}.json")), serde_json::to_string_pretty(&value).unwrap()).unwrap();
    }
}

#[test]
fn every_jwe_vector_gets_its_verdict() {
    let mut opened = 0;
    for (file, vector) in vectors() {
        let key = obj(&vector["recipient_private_jwk"]);
        jwe::check_key(&key).unwrap_or_else(|e| panic!("{file}: the vector's key is refused: {e:?}"));
        let token = vector["jwe"].as_str().unwrap();
        let (dev, product) = verdict(&vector);
        let result = jwe::decrypt(token, &[key.clone()], true);
        if dev {
            let (_, plain) = result.unwrap_or_else(|e| panic!("{file} must decrypt: {e:?}"));
            assert_eq!(String::from_utf8(plain).unwrap(), vector["plaintext"].as_str().unwrap(), "{file}");
            opened += 1;
            if !product {
                // CBC: refused unless allowCbcJwe, before any key is used.
                let refused = jwe::decrypt(token, &[key], false).unwrap_err();
                assert!(refused.0.contains("allowCbcJwe"), "{file}: {refused:?}");
            }
        } else {
            assert_eq!(result.unwrap_err().0, DECRYPT_FAILED, "{file}: a wrong key must fail with the one uniform error");
        }
    }
    assert!(opened >= 66, "{opened} vectors opened");
}

#[test]
fn every_accepted_alg_and_enc_has_a_vector_that_decrypts() {
    let mut algs = Vec::new();
    let mut encs = Vec::new();
    for (_, vector) in vectors() {
        if verdict(&vector).0 {
            algs.push(vector["alg"].as_str().unwrap().to_string());
            if let Some(enc) = vector["enc"].as_str() {
                encs.push(enc.to_string());
            }
        }
    }
    for alg in JWE_ALGORITHMS {
        assert!(algs.iter().any(|a| a == alg), "{alg} is accepted and has no vector that decrypts");
    }
    for enc in JWE_GCM.iter().chain(JWE_CBC) {
        assert!(encs.iter().any(|e| e == enc), "{enc} is accepted and has no vector that decrypts");
    }
    // The other direction: every vector's alg is one this library offers.
    for alg in &algs {
        assert!(JWE_ALGORITHMS.contains(&alg.as_str()), "{alg} has a vector and is not accepted");
    }
}

fn relying_party(decryption_keys: Value, extra: Value) -> crate::RelyingParty {
    let mut config = json!({
        "clientId": "outbound-client",
        "clientSecret": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "redirectUri": "https://rp.example.test/callback",
        "metadata": {
            "issuer": ISSUER,
            "authorization_endpoint": format!("{ISSUER}/oauth2/authorize"),
            "token_endpoint": TOKEN_ENDPOINT,
            "jwks_uri": format!("{ISSUER}/oauth2/jwks"),
            "id_token_signing_alg_values_supported": ["RS256", "ML-DSA-65"],
            "dpop_signing_alg_values_supported": SIGNING_ALGORITHMS,
            "token_endpoint_auth_signing_alg_values_supported": SIGNING_ALGORITHMS,
        },
        "decryptionKeys": decryption_keys,
        "signals": false,
    });
    for (k, v) in extra.as_object().unwrap() {
        config[k] = v.clone();
    }
    crate::RelyingParty::create(config.as_object().unwrap().clone()).unwrap_or_else(|e| panic!("{e}"))
}

#[test]
fn a_nested_id_token_is_decrypted_then_verified() {
    let vector = vectors().into_iter().find(|(f, _)| f == "HPKE-10-KE__A256GCM--nested-id-token.json").unwrap().1;
    let rp = relying_party(json!({"keys": [vector["recipient_private_jwk"]]}), json!({}));
    // The public set the operator registers has no private member.
    let published = rp.encryption_jwks();
    assert!(published["keys"][0].get("priv").is_none() && published["keys"][0]["pub"].is_string());
    let inner = rp.open_nested(vector["jwe"].as_str().unwrap()).unwrap();
    assert_eq!(inner, vector["plaintext"].as_str().unwrap());
    let signer = obj(&vector["as_signing_jwk"]);
    assert!(crate::idtoken::signature_ok(&inner, "ML-DSA-65", &[signer], &[]).unwrap());
    // Without decryption keys an encrypted token is refused, never passed on.
    let bare = relying_party(Value::Null, json!({}));
    assert!(bare.open_nested(vector["jwe"].as_str().unwrap()).unwrap_err().message.contains("decryptionKeys"));
}

#[test]
fn an_encrypted_token_that_is_not_signed_inside_is_refused() {
    let (_, vector) = vectors().into_iter().find(|(f, _)| f == "HPKE-10-KE__A256GCM.json").unwrap();
    let rp = relying_party(json!([vector["recipient_private_jwk"]]), json!({}));
    let err = rp.open_nested(vector["jwe"].as_str().unwrap()).unwrap_err();
    assert!(err.message.contains("unsigned"), "{}", err.message);
}

#[test]
fn decryption_keys_are_checked_at_creation() {
    let (_, vector) = vectors().into_iter().find(|(f, _)| f == "ML-KEM-768__A256GCM.json").unwrap();
    let mut key = obj(&vector["recipient_private_jwk"]);
    let other = jwe::generate_key("ML-KEM-768", "x").unwrap();
    key.insert("pub".into(), other["pub"].clone());
    let config = json!({
        "clientId": "c", "clientSecret": "0123456789abcdef0123456789abcdef", "redirectUri": "https://rp.example.test/cb",
        "metadata": {"issuer": ISSUER, "authorization_endpoint": ISSUER, "token_endpoint": TOKEN_ENDPOINT},
        "decryptionKeys": [key], "signals": false,
    });
    let err = crate::RelyingParty::create(config.as_object().unwrap().clone()).err().unwrap();
    assert!(err.message.contains("pub"), "{}", err.message);
}

fn claims_of(token: &str) -> Value {
    let part = token.split('.').nth(1).unwrap();
    serde_json::from_slice(&crate::b64::b64url_decode(part, "payload").unwrap()).unwrap()
}

#[test]
fn every_offered_algorithm_signs_a_dpop_proof_that_verifies() {
    for alg in SIGNING_ALGORITHMS {
        for curve in if *alg == "EdDSA" { vec!["Ed25519", "Ed448"] } else { vec![""] } {
            let key = crate::sigsign::test_key(if curve == "Ed448" { "Ed448" } else { alg });
            if curve == "Ed448" {
                // rcbj/iya-sts#2708: refused with an error naming the issue.
                let err = Dpop::from_key(key, alg).err().unwrap();
                assert_eq!(err.message, DPOP_ED448_REFUSED);
                assert!(err.message.contains("rcbj/iya-sts#2708"));
                continue;
            }
            let dpop = Dpop::from_key(key, alg).unwrap();
            assert_eq!(dpop.alg(), *alg);
            let proof = dpop.proof("POST", TOKEN_ENDPOINT, None).unwrap();
            let header: Value = serde_json::from_slice(&crate::b64::b64url_decode(proof.split('.').next().unwrap(), "h").unwrap()).unwrap();
            assert_eq!(header["alg"], json!(alg));
            assert_eq!(header["typ"], "dpop+jwt");
            let jwk = obj(&header["jwk"]);
            assert!(!jwk.contains_key("d") && !jwk.contains_key("priv"));
            assert_eq!(crate::sigsign::jwk_thumbprint(&jwk), dpop.jkt());
            let (_, claims) = verify_compact_jws(&proof, &[jwk]).unwrap_or_else(|e| panic!("{alg}: {e}"));
            assert_eq!(claims["htu"], TOKEN_ENDPOINT);
            write_artifact(&format!("dpop--{alg}"), json!({"kind": "dpop", "alg": alg, "htm": "POST", "htu": TOKEN_ENDPOINT, "proof": proof, "expect": "accepted"}));
            // With an access token: ath.
            let bound = dpop.proof("GET", "https://rs.example.test/data?x=1", Some("tok")).unwrap();
            assert!(claims_of(&bound)["ath"].is_string());
        }
    }
}

#[test]
fn every_offered_algorithm_signs_a_client_assertion_that_verifies() {
    let config = json!({"tokenEndpointAuthMethod": "private_key_jwt", "clientId": "outbound-client"});
    let config = config.as_object().unwrap().clone();
    for alg in SIGNING_ALGORITHMS {
        for curve in if *alg == "EdDSA" { vec!["Ed25519", "Ed448"] } else { vec![""] } {
            let key = crate::sigsign::test_key(if curve == "Ed448" { "Ed448" } else { alg });
            let kid = format!("client-sig-{}", alg.to_ascii_lowercase());
            let client = ClientKey { key: key.clone(), alg: alg.to_string(), kid: Some(kid.clone()) };
            let mut body = HashMap::new();
            let mut headers = Vec::new();
            apply_client_auth(&config, Some(&client), &mut body, &mut headers, ISSUER).unwrap();
            let assertion = body["client_assertion"].clone();
            let mut jwk = key.public_jwk();
            jwk.insert("kid".into(), json!(kid));
            jwk.insert("alg".into(), json!(alg));
            jwk.insert("use".into(), json!("sig"));
            let (header, claims) = verify_compact_jws(&assertion, &[jwk.clone()]).unwrap_or_else(|e| panic!("{alg}: {e}"));
            assert_eq!(header["kid"], json!(kid));
            assert_eq!(claims["aud"], ISSUER);
            let name = if curve.is_empty() { alg.to_string() } else { format!("{alg}-{}", curve.to_ascii_lowercase()) };
            write_artifact(&format!("client-assertion--{name}"), json!({
                "kind": "client_assertion", "alg": alg, "method": "private_key_jwt", "client_id": "outbound-client",
                "client_jwks": {"keys": [jwk]}, "audiences": [ISSUER, TOKEN_ENDPOINT], "assertion": assertion, "expect": "accepted",
            }));
        }
    }
}

#[test]
fn every_signing_algorithm_is_one_the_library_verifies() {
    for alg in SIGNING_ALGORITHMS {
        assert!(JWS_ALGORITHMS.contains(alg), "{alg}");
    }
}

#[test]
fn the_dpop_algorithm_comes_from_the_key_and_must_be_advertised() {
    let key = SigningKey::generate("ML-DSA-44").unwrap();
    let pem = key.to_pkcs8_pem();
    let rp = relying_party(Value::Null, json!({"dpop": "always", "dpopKey": pem}));
    assert_eq!(rp.dpop_alg(), Some("ML-DSA-44"));
    // An alg that does not fit the key.
    let config = json!({"dpop": "always", "dpopKey": pem, "dpopAlg": "ES256"});
    let mut base = json!({
        "clientId": "c", "clientSecret": "0123456789abcdef0123456789abcdef", "redirectUri": "https://rp.example.test/cb",
        "metadata": {"issuer": ISSUER, "authorization_endpoint": ISSUER, "token_endpoint": TOKEN_ENDPOINT, "id_token_signing_alg_values_supported": ["RS256"], "dpop_signing_alg_values_supported": ["ES256"]},
        "signals": false,
    });
    for (k, v) in config.as_object().unwrap() {
        base[k] = v.clone();
    }
    let err = crate::RelyingParty::create(base.as_object().unwrap().clone()).err().unwrap();
    assert!(err.message.contains("does not fit"), "{}", err.message);
    // A generated key for a named algorithm the provider does not advertise.
    base.as_object_mut().unwrap().remove("dpopKey");
    base["dpopAlg"] = json!("ML-DSA-65");
    let err = crate::RelyingParty::create(base.as_object().unwrap().clone()).err().unwrap();
    assert!(err.message.contains("ML-DSA-65"), "{}", err.message);
    // auto with an algorithm not advertised: no DPoP.
    base["dpop"] = json!("auto");
    assert!(crate::RelyingParty::create(base.as_object().unwrap().clone()).unwrap().dpop_alg().is_none());
}

#[test]
fn the_assertion_algorithm_must_fit_the_key_and_be_advertised() {
    let key = SigningKey::generate("ES384").unwrap();
    let mut jwk = key.private_jwk(Some("ec-1"));
    let base = |extra: Value| {
        let mut config = json!({
            "clientId": "c", "tokenEndpointAuthMethod": "private_key_jwt", "redirectUri": "https://rp.example.test/cb",
            "metadata": {"issuer": ISSUER, "authorization_endpoint": ISSUER, "token_endpoint": TOKEN_ENDPOINT, "id_token_signing_alg_values_supported": ["RS256"], "token_endpoint_auth_signing_alg_values_supported": ["RS256", "ES384"]},
            "signals": false,
        });
        for (k, v) in extra.as_object().unwrap() {
            config[k] = v.clone();
        }
        crate::RelyingParty::create(config.as_object().unwrap().clone())
    };
    let rp = base(json!({"privateKeyPem": Value::Object(jwk.clone()).to_string()})).unwrap();
    assert_eq!(rp.client_jwks()["keys"][0]["alg"], "ES384");
    assert_eq!(rp.client_jwks()["keys"][0]["kid"], "ec-1");
    let err = base(json!({"privateKeyPem": key.to_pkcs8_pem(), "privateKeyAlg": "ES256"})).err().unwrap();
    assert!(err.message.contains("does not fit"), "{}", err.message);
    jwk.remove("kid");
    let pq = SigningKey::generate("ML-DSA-65").unwrap();
    let err = base(json!({"privateKeyPem": pq.to_pkcs8_pem()})).err().unwrap();
    assert!(err.message.contains("token_endpoint_auth_signing_alg_values_supported"), "{}", err.message);
}
