// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

use std::fmt;

use serde_json::Value;

use crate::error::OidcError;
use crate::rp::Refusal;
use crate::value::{as_f64, map_str};

/// What an agent can do about a refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AgentErrorKind {
    /// The person has to sign in (again): there is no such session, its tokens
    /// are spent, or the server wants a newer or stronger sign-in
    /// (`acr_values`, `max_age`).
    SignInRequired,
    /// A person was asked and has not answered yet. The same request, with the
    /// same transaction, may be sent again.
    Pending,
    /// A person said no, or the server's policy did: no delegation covers what
    /// was asked for, the delegation ended, or the agent is on hold.
    Denied,
    /// Nobody answered in time, or an approval was not used in time.
    Expired,
    /// The server refused, and sending the same request again changes nothing.
    Refused,
    /// The server did not answer, or said it cannot answer now.
    Unavailable,
    /// The application stopped the wait.
    Cancelled,
    /// The settings or the request are wrong. Nothing was sent.
    Config,
    /// An answer broke the protocol, and nothing in it was used.
    Protocol,
}

/// A token an agent did not get, and why. No token is in it.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct AgentError {
    pub kind: AgentErrorKind,
    pub message: String,
    /// The `error` the server answered, or empty.
    pub oauth_error: String,
    /// The `error_uri` the server answered, or empty.
    pub error_uri: String,
    /// With `SignInRequired`: the `acr_values` the sign-in needs (RFC 9470),
    /// for `AuthorizeOptions::acr_values`, or empty.
    pub acr_values: String,
    /// With `SignInRequired`: the `max_age` the sign-in needs, for
    /// `AuthorizeOptions::max_age`.
    pub max_age: Option<f64>,
    /// How long the server asked to be left alone, in seconds.
    pub retry_after_sec: Option<u64>,
}

impl AgentError {
    pub(crate) fn new(kind: AgentErrorKind, message: impl Into<String>) -> Self {
        Self { kind, message: message.into(), oauth_error: String::new(), error_uri: String::new(), acr_values: String::new(), max_age: None, retry_after_sec: None }
    }

    pub(crate) fn config(message: impl Into<String>) -> Self {
        Self::new(AgentErrorKind::Config, message)
    }

    pub(crate) fn protocol(message: impl Into<String>) -> Self {
        Self::new(AgentErrorKind::Protocol, message)
    }
}

impl fmt::Display for AgentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for AgentError {}

impl From<AgentError> for OidcError {
    fn from(error: AgentError) -> Self {
        OidcError::oauth("agent", error.message, &error.oauth_error)
    }
}

impl From<OidcError> for AgentError {
    fn from(error: OidcError) -> Self {
        let kind = match error.code.as_str() {
            "config" => AgentErrorKind::Config,
            _ => AgentErrorKind::Protocol,
        };
        Self { oauth_error: error.oauth_error, ..Self::new(kind, error.message) }
    }
}

impl From<Refusal> for AgentError {
    fn from(refusal: Refusal) -> Self {
        let oauth = refusal.error.oauth_error.clone();
        let kind = match oauth.as_str() {
            "authorization_pending" | "slow_down" => AgentErrorKind::Pending,
            "access_denied" => AgentErrorKind::Denied,
            "expired_token" => AgentErrorKind::Expired,
            "insufficient_user_authentication" | "login_required" | "interaction_required" => AgentErrorKind::SignInRequired,
            "temporarily_unavailable" => AgentErrorKind::Unavailable,
            _ if refusal.error.code == "config" => AgentErrorKind::Config,
            _ if refusal.status == 0 || refusal.status == 429 || refusal.status >= 500 => AgentErrorKind::Unavailable,
            "" => AgentErrorKind::Protocol,
            _ => AgentErrorKind::Refused,
        };
        let number = |name: &str| refusal.document.get(name).and_then(|value| as_f64(value).or_else(|| value.as_str().and_then(|text| text.parse().ok())));
        let mut out = Self::new(kind, refusal.error.message);
        out.oauth_error = oauth;
        out.error_uri = map_str(&refusal.document, "error_uri");
        if kind == AgentErrorKind::SignInRequired {
            out.acr_values = refusal.document.get("acr_values").and_then(Value::as_str).unwrap_or("").to_string();
            out.max_age = number("max_age");
        }
        out.retry_after_sec = refusal.retry_after_sec.or_else(|| number("interval").filter(|n| *n >= 0.0 && *n <= 3600.0).map(|n| n.ceil() as u64));
        out
    }
}
