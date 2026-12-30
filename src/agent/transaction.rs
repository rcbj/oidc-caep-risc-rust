// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

use std::fmt;

use serde_json::{json, Value};

use super::error::AgentError;
use crate::pkce::random_token;
use crate::value::JsonMap;

/// The `authorization_details` type (RFC 9396) that names one action.
pub const AGENT_TRANSACTION: &str = "agent_transaction";

const PAYMENT: [&str; 3] = ["payee", "amount", "currency"];
const MAX_DETAILS: usize = 10;

/// One action a person is asked about: an operation on a resource, and
/// everything they should see before they answer.
///
/// The `transaction_id` is the agent's own name for the action. **Keep it, and
/// send the same transaction again until it is answered**: the server asks a
/// person once about an id, and an id with anything changed is refused.
#[derive(Clone, PartialEq)]
pub struct AgentTransaction {
    id: String,
    action: String,
    identifier: String,
    details: JsonMap,
    payment: Option<[String; 3]>,
}

/// The details are what somebody else wrote, so only their names are printed.
impl fmt::Debug for AgentTransaction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentTransaction")
            .field("id", &self.id)
            .field("action", &self.action)
            .field("identifier", &self.identifier)
            .field("details", &self.details.keys().collect::<Vec<_>>())
            .field("payment", &self.payment.is_some())
            .finish()
    }
}

// A character that shows nothing or reorders what is shown: a person could
// approve something other than what they read. The server refuses these too.
fn hidden(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{00AD}' | '\u{0600}'..='\u{0605}' | '\u{061C}' | '\u{06DD}' | '\u{070F}' | '\u{180E}'
            | '\u{200B}'..='\u{200F}' | '\u{2028}'..='\u{202E}' | '\u{2060}'..='\u{206F}' | '\u{E000}'..='\u{F8FF}'
            | '\u{FEFF}' | '\u{FFF0}'..='\u{FFFB}' | '\u{E0000}'..='\u{E0FFF}' | '\u{F0000}'..='\u{10FFFF}')
}

fn plain(value: &str, name: &str, longest: usize) -> Result<String, AgentError> {
    if value.is_empty() || value.trim() != value || value.encode_utf16().count() > longest || value.chars().any(hidden) {
        return Err(AgentError::config(format!("{name} must be 1 to {longest} printable characters, with no space at either end")));
    }
    Ok(value.to_string())
}

impl AgentTransaction {
    /// An action by its operation (`action`, for example `delete_record`) and
    /// the resource it acts on (`identifier`).
    pub fn new(id: &str, action: &str, identifier: &str) -> Result<Self, AgentError> {
        Ok(Self {
            id: plain(id, "a transaction_id", 128)?,
            action: plain(action, "an action", 128)?,
            identifier: plain(identifier, "an identifier", 512)?,
            details: JsonMap::new(),
            payment: None,
        })
    }

    /// An id nobody can guess, for an action that has none of its own. Keep it
    /// for as long as the action waits.
    pub fn new_id() -> String {
        format!("tx-{}", random_token())
    }

    /// One more thing the person sees, exactly as it is given here.
    pub fn detail(mut self, name: &str, value: &str) -> Result<Self, AgentError> {
        let named = name.len() <= 64
            && name.starts_with(|c: char| c.is_ascii_alphabetic())
            && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'));
        if !named || PAYMENT.contains(&name.to_ascii_lowercase().as_str()) {
            return Err(AgentError::config(format!("a detail's name is a letter and up to 63 letters, digits, \"_\", \".\" or \"-\", and not payee, amount or currency: {name:?}")));
        }
        if !self.details.contains_key(name) && self.details.len() == MAX_DETAILS {
            return Err(AgentError::config(format!("a transaction has at most {MAX_DETAILS} details")));
        }
        self.details.insert(name.to_string(), Value::String(plain(value, &format!("the detail {name}"), 256)?));
        Ok(self)
    }

    /// The members Iya-STS defines for an action that pays somebody.
    pub fn payment(mut self, payee: &str, amount: &str, currency: &str) -> Result<Self, AgentError> {
        let (whole, part) = amount.split_once('.').map_or((amount, None), |(whole, part)| (whole, Some(part)));
        let digits = |text: &str, longest: usize| (1..=longest).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_digit());
        if !digits(whole, 18) || (whole.len() > 1 && whole.starts_with('0')) || part.is_some_and(|part| !digits(part, 8)) {
            return Err(AgentError::config("amount must be a decimal number, such as \"125.00\""));
        }
        if currency.len() != 3 || !currency.bytes().all(|b| b.is_ascii_uppercase()) {
            return Err(AgentError::config("currency must be three capital letters (ISO 4217)"));
        }
        self.payment = Some([plain(payee, "payee", 256)?, amount.to_string(), currency.to_string()]);
        Ok(self)
    }

    /// The action a refused call has to be approved as: the operation and the
    /// resource the server named, and every argument of the call.
    ///
    /// The approved call must then be sent with **exactly these arguments**, so
    /// one that cannot be shown to a person is an error here and never left out.
    pub fn for_call(id: &str, needed: &super::ApprovalRequired, arguments: &JsonMap) -> Result<Self, AgentError> {
        let mut out = Self::new(id, &needed.action, &needed.identifier)?;
        let text = |value: &Value| value.as_str().map(str::to_string).unwrap_or_else(|| script_json(value));
        let paying: Vec<Option<String>> = PAYMENT.iter().map(|name| arguments.get(*name).map(text)).collect();
        if let [Some(payee), Some(amount), Some(currency)] = paying.as_slice() {
            out = out.payment(payee, amount, currency)?;
        } else if paying.iter().any(Option::is_some) {
            return Err(AgentError::config("a call with one of payee, amount and currency needs all three to be approved"));
        }
        for (name, value) in arguments.iter().filter(|(name, _)| !PAYMENT.contains(&name.as_str())) {
            out = out.detail(name, &text(value))?;
        }
        Ok(out)
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn action(&self) -> &str {
        &self.action
    }

    pub fn identifier(&self) -> &str {
        &self.identifier
    }

    /// The `authorization_details` that name this one action.
    pub fn authorization_details(&self) -> Value {
        let mut entry = json!({"type": AGENT_TRANSACTION, "transaction_id": self.id, "actions": [self.action], "identifier": self.identifier});
        if !self.details.is_empty() {
            entry["details"] = Value::Object(self.details.clone());
        }
        if let Some(payment) = &self.payment {
            for (name, value) in PAYMENT.iter().zip(payment) {
                entry[*name] = Value::String(value.clone());
            }
        }
        json!([entry])
    }
}

/// JSON as the server writes it to compare an argument with what was approved:
/// ECMAScript's `JSON.stringify`, where 100.0 is `100`.
fn script_json(value: &Value) -> String {
    match value {
        Value::Number(n) => match n.as_f64() {
            Some(float) if !n.is_i64() && !n.is_u64() => script_number(float),
            _ => n.to_string(),
        },
        Value::Array(list) => format!("[{}]", list.iter().map(script_json).collect::<Vec<_>>().join(",")),
        Value::Object(map) => format!("{{{}}}", map.iter().map(|(name, value)| format!("{}:{}", Value::String(name.clone()), script_json(value))).collect::<Vec<_>>().join(",")),
        other => other.to_string(),
    }
}

/// ECMAScript's Number::toString: the shortest digits that read back as the
/// same number, with an exponent only below 1e-6 and from 1e21.
fn script_number(value: f64) -> String {
    if value == 0.0 {
        return "0".into();
    }
    let size = value.abs();
    if (1e-6..1e21).contains(&size) {
        return format!("{value}");
    }
    let text = format!("{value:e}");
    match text.split_once('e') {
        Some((digits, exponent)) if !exponent.starts_with('-') => format!("{digits}e+{exponent}"),
        _ => text,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_are_written_as_the_server_writes_them() {
        for (text, want) in [("100.0", "100"), ("0.5", "0.5"), ("-0.0", "0"), ("1e21", "1e+21"), ("1.5e300", "1.5e+300"), ("1e20", "100000000000000000000"), ("1e-7", "1e-7"), ("0.000001", "0.000001"), ("7", "7")] {
            assert_eq!(script_json(&serde_json::from_str(text).unwrap()), want, "{text}");
        }
        assert_eq!(script_json(&json!({"b": [1, 2.0, "x\"y"], "a": null})), r#"{"b":[1,2,"x\"y"],"a":null}"#);
    }
}
