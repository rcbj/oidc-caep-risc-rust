// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

use std::fmt;
use std::sync::Arc;

use serde_json::Value;

use super::error::AgentError;
use super::{ACCESS_TOKEN, ID_JAG, JWT};
use crate::b64::b64url_decode;
use crate::keys::load_private_key;
use crate::rp::{Access, ClientKey};
use crate::token_cache::redact;
use crate::value::{as_f64, JsonMap};

/// Whose authority a token is asked for on.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ActingFor<'a> {
    /// The person signed in under this session id (`complete_session`).
    Session(&'a str),
    /// Nobody present: the agent on its own delegation, with its own
    /// credential alone (`client_credentials`).
    Itself,
}

/// The session id is redacted.
impl fmt::Debug for ActingFor<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ActingFor::Session(id) => f.debug_tuple("Session").field(&redact(id)).finish(),
            ActingFor::Itself => f.write_str("Itself"),
        }
    }
}

/// A service the agent calls, and where its access token comes from.
#[derive(Clone, Debug, Default)]
pub struct Service {
    /// The issuer identifier of the authorization server that issues the
    /// service's access tokens. Empty, or the provider's own issuer: the
    /// provider issues them, by token exchange. Any other: that server does,
    /// for an identity assertion (ID-JAG) the provider issues.
    pub authorization_server: String,
    /// The service's address (RFC 8707). Sent as `resource`; empty sends none.
    pub resource: String,
    /// The scopes asked for, separated by spaces.
    pub scope: String,
    /// Who the agent is at the server that issues the access token, where that
    /// is not the client the person signs in to.
    pub client: Option<Arc<ServiceClient>>,
    /// Parameters of the request that issues the access token which this
    /// library has no field for, such as `agent_session`. A parameter it does
    /// send is refused here.
    pub parameters: Vec<(String, String)>,
}

impl Service {
    /// A service whose tokens the provider issues itself.
    pub fn new(resource: &str, scope: &str) -> Self {
        Self { resource: resource.into(), scope: scope.into(), ..Self::default() }
    }

    /// A service behind an authorization server of its own.
    pub fn at(authorization_server: &str, resource: &str, scope: &str) -> Self {
        Self { authorization_server: authorization_server.into(), ..Self::new(resource, scope) }
    }
}

/// A client registration other than the relying party's own.
pub struct ServiceClient {
    pub(crate) config: JsonMap,
    pub(crate) key: Option<ClientKey>,
}

impl fmt::Debug for ServiceClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServiceClient").field("client_id", &self.client_id()).field("method", &self.method()).finish_non_exhaustive()
    }
}

impl ServiceClient {
    fn with(client_id: &str, method: &str, secret: &str, key: Option<ClientKey>) -> Result<Arc<Self>, AgentError> {
        if client_id.is_empty() || (key.is_none() && secret.is_empty()) {
            return Err(AgentError::config("a service client needs a client id and a credential"));
        }
        let mut config = JsonMap::new();
        for (name, value) in [("clientId", client_id), ("tokenEndpointAuthMethod", method), ("clientSecret", secret)] {
            config.insert(name.into(), Value::String(value.into()));
        }
        Ok(Arc::new(Self { config, key }))
    }

    /// `client_secret_basic`.
    pub fn secret_basic(client_id: &str, secret: &str) -> Result<Arc<Self>, AgentError> {
        Self::with(client_id, "client_secret_basic", secret, None)
    }

    /// `client_secret_post`.
    pub fn secret_post(client_id: &str, secret: &str) -> Result<Arc<Self>, AgentError> {
        Self::with(client_id, "client_secret_post", secret, None)
    }

    /// `private_key_jwt`, with a PEM or JWK private key. An empty `alg` is the
    /// key's own.
    pub fn private_key_jwt(client_id: &str, key: &str, alg: &str) -> Result<Arc<Self>, AgentError> {
        let (key, kid) = load_private_key(key, alg)?;
        let alg = if alg.is_empty() { key.default_alg().to_string() } else { alg.to_string() };
        Self::with(client_id, "private_key_jwt", "", Some(ClientKey { key, alg, kid }))
    }

    pub fn client_id(&self) -> &str {
        self.config["clientId"].as_str().unwrap_or("")
    }

    pub(crate) fn method(&self) -> &str {
        self.config["tokenEndpointAuthMethod"].as_str().unwrap_or("")
    }
}

/// A security token and its type (RFC 8693, section 3).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct TypedToken {
    pub token: String,
    pub token_type: String,
}

impl fmt::Debug for TypedToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TypedToken").field("token", &redact(&self.token)).field("token_type", &self.token_type).finish()
    }
}

impl TypedToken {
    pub fn new(token: &str, token_type: &str) -> Self {
        Self { token: token.into(), token_type: token_type.into() }
    }

    pub fn access_token(token: &str) -> Self {
        Self::new(token, ACCESS_TOKEN)
    }

    /// A JWT that is none of the other types, such as a JWT-SVID.
    pub fn jwt(token: &str) -> Self {
        Self::new(token, JWT)
    }
}

/// An RFC 8693 token exchange, with everything the specification lets a
/// request say. `Agent::access` makes the usual ones.
#[derive(Clone, Debug, Default)]
pub struct TokenExchange {
    pub subject: TypedToken,
    /// Who acts for the subject.
    pub actor: Option<TypedToken>,
    /// Empty: the server's choice, an access token.
    pub requested_token_type: String,
    pub audiences: Vec<String>,
    pub resources: Vec<String>,
    pub scope: String,
    /// RFC 9396.
    pub authorization_details: Option<Value>,
    /// Anything else the server defines. A parameter named above is refused.
    pub parameters: Vec<(String, String)>,
}

/// A token as the server issued it.
#[derive(Clone, Default)]
#[non_exhaustive]
pub struct IssuedToken {
    pub token: String,
    pub issued_token_type: String,
    /// `Bearer` or `DPoP`; `N_A` for a token that is no access token.
    pub token_type: String,
    pub expires_at: Option<f64>,
    /// What was granted, which may be less than what was asked for. The
    /// request's own scope where the server named none.
    pub scope: String,
    pub refresh_token: String,
    pub authorization_details: Option<Value>,
}

impl fmt::Debug for IssuedToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedToken")
            .field("token", &redact(&self.token))
            .field("issued_token_type", &self.issued_token_type)
            .field("token_type", &self.token_type)
            .field("expires_at", &self.expires_at)
            .field("scope", &self.scope)
            .field("refresh_token", &redact(&self.refresh_token))
            .finish_non_exhaustive()
    }
}

impl IssuedToken {
    pub(crate) fn into_access(self) -> Access {
        Access { access_token: self.token, token_type: self.token_type, expires_at: self.expires_at, scope: self.scope }
    }
}

/// Where one transaction stands.
#[derive(Clone, Debug)]
pub enum Approval {
    /// The access token for this one action. It is good for one call and is
    /// kept nowhere, so make the call with it.
    Approved(Access),
    /// A person was asked and has not answered. Send the same transaction
    /// again, no sooner than this.
    Pending { retry_after_sec: u64 },
}

/// An identity assertion (ID-JAG): the provider's word about the person, for
/// one other authorization server. It is no access token.
#[derive(Clone)]
#[non_exhaustive]
pub struct IdentityAssertion {
    pub token: String,
    /// The issuer identifier of the server it is for.
    pub audience: String,
    pub expires_at: f64,
    /// The thumbprint of the DPoP key that has to redeem it, or empty.
    pub key_thumbprint: String,
}

impl fmt::Debug for IdentityAssertion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityAssertion").field("token", &redact(&self.token)).field("audience", &self.audience).field("expires_at", &self.expires_at).field("key_thumbprint", &self.key_thumbprint).finish()
    }
}

impl IdentityAssertion {
    /// What an assertion says of itself. Its signature is for the server it is
    /// presented to; this client only has to know how to present it.
    pub(crate) fn read(token: &str) -> Result<Self, AgentError> {
        let wrong = |why: &str| AgentError::protocol(format!("the identity assertion {why}"));
        let parts: Vec<&str> = token.split('.').collect();
        let [header, claims, _] = parts.as_slice() else {
            return Err(wrong("is not a signed JWT"));
        };
        let part = |text: &str| b64url_decode(text, "a part").ok().and_then(|raw| serde_json::from_slice::<JsonMap>(&raw).ok());
        let (Some(header), Some(claims)) = (part(header), part(claims)) else {
            return Err(wrong("is not a signed JWT"));
        };
        let typ = header.get("typ").and_then(Value::as_str).unwrap_or("").to_ascii_lowercase();
        if typ.trim_start_matches("application/") != ID_JAG_TYP {
            return Err(wrong(&format!("has typ {typ:?}, not {ID_JAG_TYP}")));
        }
        let audience = match claims.get("aud") {
            Some(Value::String(one)) => one.clone(),
            Some(Value::Array(list)) if list.len() == 1 => list[0].as_str().unwrap_or("").to_string(),
            _ => String::new(),
        };
        if audience.is_empty() {
            return Err(wrong("does not name one audience"));
        }
        let expires_at = claims.get("exp").and_then(as_f64).ok_or_else(|| wrong("has no exp"))?;
        let key_thumbprint = claims.get("cnf").and_then(|cnf| cnf.get("jkt")).and_then(Value::as_str).unwrap_or("").to_string();
        Ok(Self { token: token.to_string(), audience, expires_at, key_thumbprint })
    }
}

const ID_JAG_TYP: &str = "oauth-id-jag+jwt";

/// The type a request for an identity assertion names.
pub(crate) fn is_assertion_type(requested: &str) -> bool {
    requested == ID_JAG
}
