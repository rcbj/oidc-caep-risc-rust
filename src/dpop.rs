// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//! DPoP (RFC 9449): the relying party's proof key, its proofs, and the
//! latest `DPoP-Nonce` each server origin gave. The proof key may be any key
//! `sigsign` signs with (RSA, EC, Ed25519, ML-DSA, SLH-DSA, composite), except
//! Ed448: iya-sts refuses an EdDSA proof on Ed448 until rcbj/iya-sts#2708.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::b64::b64url_encode;
use crate::error::OidcError;
use crate::pkce::random_token;
use crate::sigsign::SigningKey;

/// The algorithm a generated DPoP key uses when `dpopAlg` names none.
pub const DPOP_ALG: &str = "ES256";

/// Why an Ed448 DPoP key is refused.
pub const DPOP_ED448_REFUSED: &str = "DPoP with an Ed448 key (EdDSA) is refused: iya-sts rejects Ed448 DPoP proofs until rcbj/iya-sts#2708 is fixed; use Ed25519, ES256 or another algorithm";

/// A proof key and the nonces servers have handed out.
pub struct Dpop {
    key: SigningKey,
    alg: &'static str,
    jwk: Value,
    thumbprint: String,
    nonces: Mutex<HashMap<String, String>>,
}

impl Dpop {
    /// An ES256 key pair generated now and held in memory only.
    pub fn generate() -> Self {
        Self::generate_for(DPOP_ALG).expect("ES256 key generation")
    }

    /// A key pair for `alg`, generated now and held in memory only.
    pub fn generate_for(alg: &str) -> Result<Self, OidcError> {
        let key = SigningKey::generate(alg).map_err(|err| OidcError::new("config", format!("dpopAlg: {err}")))?;
        Self::from_key(key, alg)
    }

    /// A private key in PEM (PKCS #8, SEC 1 `EC PRIVATE KEY`, PKCS #1) or a
    /// private JWK, signing with its default algorithm (RS256 for RSA).
    pub fn from_pem(pem: &str) -> Result<Self, OidcError> {
        Self::from_text(pem, "")
    }

    /// As [`Dpop::from_pem`], signing with `alg` (empty: the key's default).
    pub fn from_text(text: &str, alg: &str) -> Result<Self, OidcError> {
        let key = SigningKey::from_text(text).map_err(|err| OidcError::new("config", format!("dpopKey could not be read: {err}")))?;
        let alg = if alg.is_empty() { key.default_alg() } else { alg };
        Self::from_key(key, alg)
    }

    /// A proof key that signs with `alg`, which must fit it.
    pub fn from_key(key: SigningKey, alg: &str) -> Result<Self, OidcError> {
        if key.is_ed448() {
            return Err(OidcError::new("config", DPOP_ED448_REFUSED));
        }
        key.check_alg(alg).map_err(|err| OidcError::new("config", format!("dpopAlg: {err}")))?;
        let alg = key.algorithms().into_iter().find(|a| *a == alg).unwrap_or(DPOP_ALG);
        let jwk = Value::Object(key.public_jwk());
        let thumbprint = key.thumbprint();
        Ok(Self { key, alg, jwk, thumbprint, nonces: Mutex::new(HashMap::new()) })
    }

    /// The algorithm every proof is signed with.
    pub fn alg(&self) -> &'static str {
        self.alg
    }

    /// The private key (to compare with other keys, or to store a generated one).
    pub fn key(&self) -> &SigningKey {
        &self.key
    }

    /// The JWK SHA-256 thumbprint, sent as `dpop_jkt`.
    pub fn jkt(&self) -> &str {
        &self.thumbprint
    }

    /// The public key as a JWK (the proof's `jwk` header).
    pub fn public_jwk(&self) -> &Value {
        &self.jwk
    }

    /// A proof for one request. `access_token` adds `ath` (a resource request).
    /// The latest nonce this server's origin gave goes in `nonce`.
    pub fn proof(&self, method: &str, url: &str, access_token: Option<&str>) -> Result<String, OidcError> {
        let htu = htu(url)?;
        let iat = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let header = json!({"typ": "dpop+jwt", "alg": self.alg, "jwk": self.jwk});
        let mut claims = json!({"jti": random_token(), "htm": method.to_ascii_uppercase(), "htu": htu, "iat": iat});
        if let Some(nonce) = self.nonce_for(url) {
            claims["nonce"] = Value::String(nonce);
        }
        if let Some(token) = access_token {
            claims["ath"] = Value::String(b64url_encode(&Sha256::digest(token.as_bytes())));
        }
        let encode = |value: &Value| b64url_encode(&serde_json::to_vec(value).unwrap_or_default());
        let signing = format!("{}.{}", encode(&header), encode(&claims));
        let signature = self.key.sign(self.alg, signing.as_bytes()).map_err(|err| OidcError::new("protocol", format!("the DPoP proof could not be signed: {err}")))?;
        Ok(format!("{signing}.{}", b64url_encode(&signature)))
    }

    /// Remembers the latest nonce a server gave, per origin.
    pub fn remember_nonce(&self, url: &str, nonce: &str) {
        let nonce = nonce.trim();
        if nonce.is_empty() {
            return;
        }
        if let Some(origin) = origin_of(url) {
            self.nonces.lock().unwrap_or_else(|e| e.into_inner()).insert(origin, nonce.to_string());
        }
    }

    pub fn nonce_for(&self, url: &str) -> Option<String> {
        let origin = origin_of(url)?;
        self.nonces.lock().unwrap_or_else(|e| e.into_inner()).get(&origin).cloned()
    }
}

/// `htu`: the request URL without its query and fragment.
pub fn htu(url: &str) -> Result<String, OidcError> {
    let mut parts = url::Url::parse(url).map_err(|_| OidcError::new("protocol", format!("{url} is not a URL")))?;
    parts.set_query(None);
    parts.set_fragment(None);
    Ok(parts.to_string())
}

/// The scheme, host and port a nonce belongs to.
pub fn origin_of(url: &str) -> Option<String> {
    let parts = url::Url::parse(url).ok()?;
    Some(parts.origin().ascii_serialization())
}

/// A resource server's 401 asking for a nonce: `WWW-Authenticate: DPoP error="use_dpop_nonce"`.
pub fn resource_wants_nonce(status: u16, www_authenticate: &str) -> bool {
    if status != 401 {
        return false;
    }
    www_authenticate.to_ascii_lowercase().contains("use_dpop_nonce")
}
