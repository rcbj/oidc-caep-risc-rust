// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//! Another authorization server, found from its issuer identifier (RFC 8414).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use serde_json::Value;

use super::error::{AgentError, AgentErrorKind};
use crate::discovery::{scheme_of, well_known_urls};
use crate::http::send;
use crate::value::{as_string_list, contains_str, is_exact_true, JsonMap};

/// How long a server's metadata is used before it is read again.
const FRESH_SEC: f64 = 3600.0;

#[derive(Debug)]
pub(crate) struct Server {
    pub(crate) issuer: String,
    pub(crate) token_endpoint: String,
    auth_methods: Vec<String>,
    dpop_algs: Vec<String>,
    read_at: f64,
}

impl Server {
    pub(crate) fn from_metadata(issuer: &str, metadata: &JsonMap, allow_insecure: bool) -> Result<Self, AgentError> {
        let wrong = |why: String| AgentError::protocol(format!("the metadata of the authorization server {issuer} {why}"));
        // RFC 8414 section 3.3: the same string, or the document is not used.
        if metadata.get("issuer").and_then(Value::as_str) != Some(issuer) {
            return Err(wrong("names another issuer".into()));
        }
        let token_endpoint = metadata.get("token_endpoint").and_then(Value::as_str).unwrap_or("").to_string();
        let scheme = scheme_of(&token_endpoint);
        if scheme != "https" && !(allow_insecure && scheme == "http") {
            return Err(wrong("has no https token_endpoint".into()));
        }
        let list = |name: &str| metadata.get(name).and_then(as_string_list).unwrap_or_default();
        Ok(Self { issuer: issuer.into(), token_endpoint, auth_methods: list("token_endpoint_auth_methods_supported"), dpop_algs: list("dpop_signing_alg_values_supported"), read_at: super::now_sec() })
    }

    /// Whether this client can speak to it: how it authenticates, and the
    /// algorithm of its DPoP key. A list the server does not publish says nothing.
    pub(crate) fn takes(&self, method: &str, dpop_alg: Option<&str>) -> Result<(), AgentError> {
        if !self.auth_methods.is_empty() && !contains_str(&self.auth_methods, method) {
            return Err(AgentError::config(format!("the authorization server {} does not take {method}; it takes {}", self.issuer, self.auth_methods.join(", "))));
        }
        match dpop_alg {
            Some(alg) if !self.dpop_algs.is_empty() && !contains_str(&self.dpop_algs, alg) => Err(AgentError::config(format!("the authorization server {} does not take a DPoP proof signed with {alg}; it takes {}", self.issuer, self.dpop_algs.join(", ")))),
            _ => Ok(()),
        }
    }
}

#[derive(Default)]
pub(crate) struct Servers(Mutex<HashMap<String, Arc<Server>>>);

impl Servers {
    pub(crate) fn find(&self, issuer: &str, config: &JsonMap, ca: Option<&str>) -> Result<Arc<Server>, AgentError> {
        let known = self.0.lock().unwrap_or_else(|e| e.into_inner()).get(issuer).cloned();
        if let Some(server) = known.filter(|server| super::now_sec() - server.read_at < FRESH_SEC) {
            return Ok(server);
        }
        let allow_insecure = config.get("allowInsecure").is_some_and(is_exact_true);
        let server = Arc::new(Self::discover(issuer, allow_insecure, ca)?);
        self.0.lock().unwrap_or_else(|e| e.into_inner()).insert(issuer.to_string(), server.clone());
        Ok(server)
    }

    fn discover(issuer: &str, allow_insecure: bool, ca: Option<&str>) -> Result<Server, AgentError> {
        let parts = crate::http_url::HttpUrl::parse(issuer).ok().filter(|url| url.query().is_none() && url.fragment().is_none() && (url.scheme() == "https" || (allow_insecure && url.scheme() == "http")));
        if parts.is_none() {
            return Err(AgentError::config(format!("an authorization server is named by its issuer identifier, an https URL without a query or fragment, not {issuer:?}")));
        }
        let mut last = String::new();
        let addresses = well_known_urls(issuer, "oauth-authorization-server").into_iter().chain(well_known_urls(issuer, "openid-configuration"));
        for address in addresses {
            let answer = send(&address, "GET", &[("accept".into(), "application/json".into())], None, ca, "discovery").map_err(|err| AgentError::new(AgentErrorKind::Unavailable, err.message))?;
            if answer.status == 429 || answer.status >= 500 {
                return Err(AgentError::new(AgentErrorKind::Unavailable, format!("{address} answered {}", answer.status)));
            }
            if answer.status != 200 {
                last = format!("{address} answered {}", answer.status);
                continue;
            }
            let metadata: JsonMap = serde_json::from_str(&answer.body).map_err(|err| AgentError::protocol(format!("{address} did not answer a JSON object: {err}")))?;
            return Server::from_metadata(issuer, &metadata, allow_insecure);
        }
        Err(AgentError::protocol(format!("the authorization server {issuer} publishes no metadata: {last}")))
    }
}
