// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value;
use sha2::{Digest, Sha256, Sha384, Sha512};

use crate::b64::{b64url_decode, b64url_encode};
use crate::error::OidcError;
use crate::http::send;
use crate::keys::{kty_for, verify_hmac, verify_signature};
use crate::value::{as_f64, as_map_owned, contains_str, map_str, sprint, JsonMap};

const NOT_ID: &[&str] = &[
    "at+jwt",
    "application/at+jwt",
    "logout+jwt",
    "secevent+jwt",
    "dpop+jwt",
    "token-introspection+jwt",
    "software-statement+jwt",
    "jwt-bearer",
];

pub fn same_text(left: &str, right: &str) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.bytes().zip(right.bytes()).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0
}

/// The hash behind `at_hash`, `c_hash` and `s_hash` for an ID Token's `alg`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ClaimHash {
    Sha256,
    Sha384,
    Sha512,
    /// SHAKE256 with a 114-octet output (ML-DSA-87-Ed448).
    Shake256x114,
}

/// An explicit table, never a rule on the digits in the name: no standard names
/// the hash for the post-quantum and composite algorithms, so this is the one
/// iya-sts uses (sig-interop-vectors SPEC.md, addendum of 2026-12-12). EdDSA is
/// SHA-512 on both curves, as iya-sts does. `Ed25519` (which iya-sts never puts
/// in a JWS) keeps SHA-512, as before.
pub(crate) fn claim_hash(alg: &str) -> ClaimHash {
    match alg {
        "RS256" | "PS256" | "ES256" | "HS256" | "ES256K" => ClaimHash::Sha256,
        "RS384" | "PS384" | "ES384" | "HS384" => ClaimHash::Sha384,
        "RS512" | "PS512" | "ES512" | "HS512" => ClaimHash::Sha512,
        "EdDSA" | "Ed25519" => ClaimHash::Sha512,
        "ML-DSA-44" => ClaimHash::Sha256,
        "ML-DSA-65" => ClaimHash::Sha384,
        "ML-DSA-87" => ClaimHash::Sha512,
        "SLH-DSA-SHA2-128s" | "SLH-DSA-SHAKE-128s" => ClaimHash::Sha256,
        "ML-DSA-44-ES256" | "ML-DSA-65-ES256" => ClaimHash::Sha256,
        "ML-DSA-65-ES384" | "ML-DSA-87-ES384" => ClaimHash::Sha384,
        "ML-DSA-44-Ed25519" | "ML-DSA-65-Ed25519" => ClaimHash::Sha512,
        "ML-DSA-87-Ed448" => ClaimHash::Shake256x114,
        _ => ClaimHash::Sha256,
    }
}

/// The left half of the digest the algorithm's table entry names, base64url, no padding.
pub fn hash_claim(value: &str, alg: &str) -> String {
    let full: Vec<u8> = match claim_hash(alg) {
        ClaimHash::Sha256 => Sha256::digest(value.as_bytes()).to_vec(),
        ClaimHash::Sha384 => Sha384::digest(value.as_bytes()).to_vec(),
        ClaimHash::Sha512 => Sha512::digest(value.as_bytes()).to_vec(),
        ClaimHash::Shake256x114 => {
            use shake::{ExtendableOutput, Update, XofReader};
            let mut xof = shake::Shake256::default();
            xof.update(value.as_bytes());
            let mut out = vec![0u8; 114];
            xof.finalize_xof().read(&mut out);
            out
        }
    };
    b64url_encode(&full[..full.len() / 2])
}

pub struct TokenChecks {
    pub issuer: String,
    pub client_id: String,
    pub algorithms: Vec<String>,
    pub jwks: Vec<JsonMap>,
    pub clock_tolerance_sec: f64,
    pub max_id_token_age_sec: Option<f64>,
    pub client_secret: String,
    pub nonce: Option<String>,
    pub access_token: String,
    pub code: String,
    pub previous_sub: Option<String>,
    pub max_age: Option<f64>,
    /// The header must carry `typ` (`JWT` or `application/jwt`).
    pub require_typ: bool,
    /// When `access_token` is set, the payload must carry `at_hash`.
    pub require_at_hash: bool,
    /// The `acr_values` the authorization request named; the ID token's `acr` must be one of them.
    pub acr_values: Vec<String>,
}

impl Default for TokenChecks {
    fn default() -> Self {
        Self {
            issuer: String::new(),
            client_id: String::new(),
            algorithms: Vec::new(),
            jwks: Vec::new(),
            clock_tolerance_sec: 0.0,
            max_id_token_age_sec: None,
            client_secret: String::new(),
            nonce: None,
            access_token: String::new(),
            code: String::new(),
            previous_sub: None,
            max_age: None,
            require_typ: false,
            require_at_hash: false,
            acr_values: Vec::new(),
        }
    }
}

fn now_sec() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

fn decode_part(token: &str, index: usize, what: &str) -> Result<JsonMap, OidcError> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 || parts.iter().any(|part| part.is_empty()) {
        return Err(OidcError::new("signature", "the ID token is not a compact JWS: not a compact JWS"));
    }
    let raw = b64url_decode(parts[index], what).map_err(|err| OidcError::new("signature", format!("the ID token is not a compact JWS: {err}")))?;
    let parsed: Value = serde_json::from_slice(&raw).map_err(|err| OidcError::new("signature", format!("the ID token is not a compact JWS: {err}")))?;
    as_map_owned(parsed).ok_or_else(|| OidcError::new("signature", "the ID token is not a compact JWS: not a JSON object"))
}

fn candidates<'a>(jwks: &'a [JsonMap], alg: &str, kid: &str) -> Vec<&'a JsonMap> {
    let Some(kty) = kty_for(alg) else {
        return Vec::new();
    };
    jwks.iter()
        .filter(|jwk| kid.is_empty() || map_str(jwk, "kid") == kid)
        .filter(|jwk| map_str(jwk, "kty") == kty)
        .filter(|jwk| {
            let use_ = jwk.get("use").map(sprint).unwrap_or_default();
            use_.is_empty() || use_ == "sig"
        })
        .filter(|jwk| {
            let named = jwk.get("alg").map(sprint).unwrap_or_default();
            named.is_empty() || named == alg
        })
        .collect()
}

/// The signature step of `validate_id_token`: HMAC with the client secret's octets (at least
/// the hash's 32/48/64, refused before any MAC is computed), or
/// a published key of the algorithm's type.
pub(crate) fn signature_ok(token: &str, alg: &str, jwks: &[JsonMap], secret: &[u8]) -> Result<bool, OidcError> {
    let parts: Vec<&str> = token.split('.').collect();
    let signing = format!("{}.{}", parts[0], parts[1]);
    let sig = b64url_decode(parts[2], "signature").map_err(|err| OidcError::new("signature", format!("the ID token is not a compact JWS: {err}")))?;
    if alg.starts_with("HS") {
        // RFC 7518 section 3.2: the key must be at least as long as the hash output.
        let needed = match alg { "HS384" => 48, "HS512" => 64, _ => 32 };
        if secret.len() < needed {
            return Err(OidcError::new(
                "signature",
                format!("the ID token was refused: the client secret is {} octets; {alg} needs at least {needed} (RFC 7518 section 3.2)", secret.len()),
            ));
        }
        return Ok(verify_hmac(secret, alg, signing.as_bytes(), &sig));
    }
    let header = decode_part(token, 0, "header")?;
    let kid = header.get("kid").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let keys = candidates(jwks, alg, &kid);
    if keys.is_empty() {
        return Err(OidcError::new("signature", "signature verification failed: no applicable key"));
    }
    for jwk in keys {
        if verify_signature(jwk, alg, signing.as_bytes(), &sig) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn check_hash(claim: Option<&Value>, value: &str, alg: &str, name: &str, required: bool) -> Result<(), OidcError> {
    let Some(claim) = claim.filter(|v| !v.is_null()) else {
        if required {
            return Err(OidcError::new("validation", format!("the ID token has no {name}, and the token response carries an access token")));
        }
        return Ok(());
    };
    let Some(text) = claim.as_str() else {
        return Err(OidcError::new("validation", format!("the ID token's {name} does not match")));
    };
    if !same_text(text, &hash_claim(value, alg)) {
        return Err(OidcError::new("validation", format!("the ID token's {name} does not match")));
    }
    Ok(())
}

pub fn validate_id_token(token: &str, checks: &TokenChecks) -> Result<JsonMap, OidcError> {
    let header = decode_part(token, 0, "header")?;
    let alg = map_str(&header, "alg");
    if !contains_str(&checks.algorithms, &alg) {
        let shown = if alg.is_empty() { "(no alg)".to_string() } else { alg.clone() };
        return Err(OidcError::new("signature", format!("the ID token is signed with {shown}, which this client does not accept")));
    }
    if header.get("crit").is_some_and(|v| !v.is_null()) {
        return Err(OidcError::new("validation", "the ID token has a crit header this client does not understand"));
    }
    match header.get("typ").filter(|v| !v.is_null()) {
        Some(raw_typ) => {
            let typ = sprint(raw_typ).to_ascii_lowercase();
            if typ.is_empty() && checks.require_typ {
                return Err(OidcError::new("validation", "the ID token header has an empty typ; it must be JWT"));
            }
            if !typ.is_empty() && ((typ != "jwt" && typ != "application/jwt") || NOT_ID.contains(&typ.as_str())) {
                return Err(OidcError::new("validation", format!("the ID token typ is {raw_typ}, not an ID token")));
            }
        }
        None if checks.require_typ => {
            return Err(OidcError::new("validation", "the ID token header has no typ; it must be JWT"));
        }
        None => {}
    }
    if alg.starts_with("HS") && checks.client_secret.is_empty() {
        return Err(OidcError::new("config", format!("{alg} ID tokens need the client secret")));
    }
    let payload = decode_part(token, 1, "payload")?;
    let ok = signature_ok(token, &alg, &checks.jwks, checks.client_secret.as_bytes())?;
    if !ok {
        return Err(OidcError::new("signature", "the ID token was refused: signature verification failed"));
    }
    if map_str(&payload, "iss") != checks.issuer {
        return Err(OidcError::new("validation", "the ID token was refused: issuer mismatch"));
    }
    let audiences = match payload.get("aud") {
        Some(Value::Array(list)) => list.iter().map(sprint).collect::<Vec<_>>(),
        Some(Value::Null) | None => vec![String::new()],
        Some(other) => vec![sprint(other)],
    };
    if !contains_str(&audiences, &checks.client_id) {
        return Err(OidcError::new("validation", "the ID token audience does not include this client"));
    }
    let now = now_sec();
    let tolerance = checks.clock_tolerance_sec;
    let exp = payload.get("exp").and_then(as_f64).ok_or_else(|| OidcError::new("validation", "the ID token was refused: exp is missing"))?;
    if exp + tolerance < now {
        return Err(OidcError::new("validation", "the ID token was refused: exp expired"));
    }
    if let Some(nbf) = payload.get("nbf").and_then(as_f64) {
        if nbf - tolerance > now {
            return Err(OidcError::new("validation", "the ID token was refused: nbf is in the future"));
        }
    }
    if let Some(iat) = payload.get("iat").and_then(as_f64) {
        if iat - tolerance > now {
            return Err(OidcError::new("validation", "the ID token was refused: iat is in the future"));
        }
    }
    if let Some(max_age) = checks.max_id_token_age_sec {
        let iat = payload.get("iat").and_then(as_f64).ok_or_else(|| OidcError::new("validation", "the ID token was refused: iat is missing"))?;
        if (now - iat) - tolerance > max_age {
            return Err(OidcError::new("validation", "the ID token was refused: iat is too old"));
        }
    }
    let sub = payload.get("sub").and_then(|v| v.as_str()).unwrap_or("");
    if sub.is_empty() {
        return Err(OidcError::new("validation", "the ID token has no sub"));
    }
    if audiences.len() > 1 && map_str(&payload, "azp") != checks.client_id {
        return Err(OidcError::new("validation", "an ID token with several audiences must name this client as azp"));
    }
    if let Some(azp) = payload.get("azp").filter(|v| !v.is_null()) {
        if sprint(azp) != checks.client_id {
            return Err(OidcError::new("validation", format!("the ID token azp is {azp}, not {}", checks.client_id)));
        }
    }
    if let Some(nonce) = &checks.nonce {
        let got = payload.get("nonce").and_then(|v| v.as_str()).unwrap_or("");
        if !same_text(got, nonce) {
            return Err(OidcError::new("validation", "the ID token nonce does not match this sign-in"));
        }
    }
    if let Some(previous) = &checks.previous_sub {
        if map_str(&payload, "sub") != *previous {
            return Err(OidcError::new("validation", "the refreshed ID token is for a different subject"));
        }
    }
    if !checks.access_token.is_empty() {
        check_hash(payload.get("at_hash"), &checks.access_token, &alg, "at_hash", checks.require_at_hash)?;
    }
    if !checks.code.is_empty() {
        check_hash(payload.get("c_hash"), &checks.code, &alg, "c_hash", false)?;
    }
    if let Some(max_age) = checks.max_age {
        let auth_time = payload.get("auth_time").and_then(as_f64).ok_or_else(|| OidcError::new("validation", "max_age was requested and the ID token has no auth_time"))?;
        if auth_time < now_sec().floor() - max_age - tolerance {
            return Err(OidcError::new("validation", "the ID token auth_time is older than max_age"));
        }
    }
    if !checks.acr_values.is_empty() {
        let Some(acr) = payload.get("acr").and_then(|v| v.as_str()).filter(|v| !v.is_empty()) else {
            return Err(OidcError::new("validation", format!("acr_values {} was requested and the ID token has no acr", checks.acr_values.join(" "))));
        };
        if !contains_str(&checks.acr_values, acr) {
            return Err(OidcError::new("validation", format!("the ID token acr {acr} is not one of the requested acr_values {}", checks.acr_values.join(" "))));
        }
    }
    Ok(payload)
}

pub fn fetch_jwks(jwks_uri: &str, ca: Option<&str>) -> Result<Vec<JsonMap>, OidcError> {
    let answer = send(jwks_uri, "GET", &[("accept".into(), "application/json".into())], None, ca, "discovery")?;
    if answer.status != 200 {
        return Err(OidcError::new("discovery", format!("the JWKS at {jwks_uri} answered {}", answer.status)));
    }
    let body: Value = serde_json::from_str(&answer.body).map_err(|_| OidcError::new("discovery", format!("the JWKS at {jwks_uri} is not JSON")))?;
    let doc = as_map_owned(body).ok_or_else(|| OidcError::new("discovery", format!("the JWKS at {jwks_uri} has no keys")))?;
    let list = doc.get("keys").and_then(|v| v.as_array()).ok_or_else(|| OidcError::new("discovery", format!("the JWKS at {jwks_uri} has no keys")))?;
    let mut out = Vec::new();
    for item in list {
        let key = as_map_owned(item.clone()).ok_or_else(|| OidcError::new("discovery", format!("the JWKS at {jwks_uri} has no keys")))?;
        out.push(key);
    }
    Ok(out)
}
