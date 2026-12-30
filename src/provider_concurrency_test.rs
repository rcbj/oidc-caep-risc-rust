// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//! Both providers at once: threads released together by a barrier verify JWS
//! (josekit, and this crate's own post-quantum verifier behind josekit's
//! trait), sign DPoP proofs (josekit and this crate's own signer) and decrypt
//! JWE (josekit whole, and josekit with the content key this crate derives
//! for ML-KEM and HPKE, and Integrated HPKE alone), each with the iya-sts
//! vectors, and every one must get the answer it gets alone. Nothing here
//! writes to a process-wide registry: each call builds its own josekit
//! verifier, signer or decrypter.

use std::path::PathBuf;
use std::sync::{Arc, Barrier};

use serde_json::{Map, Value};

use crate::cryptotable::{self, Kind, Provider};
use crate::{jwe, verify_compact_jws, Dpop, SigningKey};

fn load(path: &str) -> Value {
    let full = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/tests").join(path);
    serde_json::from_str(&std::fs::read_to_string(&full).unwrap_or_else(|e| panic!("{path}: {e}"))).unwrap()
}

fn keys_of(vector: &Value) -> Vec<Map<String, Value>> {
    vector["jwks"]["keys"].as_array().unwrap().iter().map(|key| key.as_object().unwrap().clone()).collect()
}

#[test]
fn standard_and_iya_algorithms_sign_verify_and_decrypt_in_parallel() {
    let jws: Vec<Value> = ["ES256", "RS256", "EdDSA-ed25519", "ML-DSA-44", "ML-DSA-65-ES256-draft07"].iter().map(|alg| load(&format!("sig_interop/jws/{alg}.json"))).collect();
    let jwe_files = ["ECDH-ES+A128KW__A256GCM", "RSA-OAEP-256__A256GCM", "ML-KEM-768__A256GCM", "HPKE-0-KE__A256GCM", "HPKE-0"];
    let jwe: Vec<Value> = jwe_files.iter().map(|f| load(&format!("outbound/jwe/{f}.json"))).collect();
    let signers: Vec<(&str, SigningKey)> = ["ES256", "PS256", "ML-DSA-44"].iter().map(|alg| (*alg, SigningKey::generate(alg).unwrap())).collect();
    // Mixed on purpose: some rows of each provider.
    assert_eq!(cryptotable::provider(Kind::Jws, "ES256"), Some(Provider::Standard));
    assert_eq!(cryptotable::provider(Kind::Jws, "ML-DSA-44"), Some(Provider::Iya));
    assert_eq!(cryptotable::provider(Kind::JweAlg, "RSA-OAEP-256"), Some(Provider::Standard));
    assert_eq!(cryptotable::provider(Kind::JweAlg, "ML-KEM-768"), Some(Provider::Iya));
    let data = Arc::new((jws, jwe, signers));
    let threads = 8;
    let barrier = Arc::new(Barrier::new(threads));
    let handles: Vec<_> = (0..threads)
        .map(|n| {
            let data = Arc::clone(&data);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                let (jws, jwe, signers) = &*data;
                barrier.wait();
                for round in 0..3 {
                    let vector = &jws[(n + round) % jws.len()];
                    verify_compact_jws(vector["token"].as_str().unwrap(), &keys_of(vector)).unwrap_or_else(|e| panic!("{}: {e}", vector["alg"]));
                    let vector = &jwe[(n + round) % jwe.len()];
                    let key = vector["recipient_private_jwk"].as_object().unwrap().clone();
                    let (_, plain) = jwe::decrypt(vector["jwe"].as_str().unwrap(), &[key], false).unwrap_or_else(|e| panic!("{}: {e:?}", vector["alg"]));
                    assert_eq!(String::from_utf8(plain).unwrap(), vector["plaintext"].as_str().unwrap());
                    let (alg, key) = &signers[(n + round) % signers.len()];
                    let dpop = Dpop::from_key(key.clone(), alg).unwrap();
                    let proof = dpop.proof("POST", "https://op.example.test/token", None).unwrap();
                    let jwk = dpop.public_jwk().as_object().unwrap().clone();
                    verify_compact_jws(&proof, &[jwk]).unwrap_or_else(|e| panic!("{alg}: {e}"));
                }
            })
        })
        .collect();
    for handle in handles {
        handle.join().expect("a thread failed");
    }
}
