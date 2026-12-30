// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

use std::fmt;

use serde_json::Value;

use crate::token_cache::redact;
use crate::value::is_exact_true;

/// The operation and the resource a person has to approve before a refused
/// call can be made.
///
/// It arrives through whatever answered the call, so it is that party's word.
/// It permits nothing: the person's delegation limits what can be asked for,
/// and the person sees it before they answer. An agent that knows which
/// operation its call is should still compare.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ApprovalRequired {
    pub action: String,
    pub identifier: String,
}

/// What a refused call asks for before it can be made.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Demand {
    /// A token that carries a person's approval of this call
    /// (`AgentTransaction::for_call`).
    Approval(ApprovalRequired),
    /// Nothing but time: a person was asked already. Send the same call again,
    /// a few seconds later, with this `requestState` (MCP 2026-07-28, Multi
    /// Round-Trip Requests).
    SendAgain { request_state: String },
}

impl fmt::Debug for Demand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Demand::Approval(needed) => f.debug_tuple("Approval").field(needed).finish(),
            Demand::SendAgain { request_state } => f.debug_struct("SendAgain").field("request_state", &redact(request_state)).finish(),
        }
    }
}

impl Demand {
    /// Reads the JSON body a call was answered with: the refusal itself, or a
    /// JSON-RPC message that has it as its error or as its tool's error.
    /// `None`: the answer asks for neither, so a refusal is final.
    ///
    /// A tool that succeeded is never read as a demand, whatever it says.
    pub fn read(answer: &Value) -> Option<Demand> {
        let result = answer.get("result");
        if let Some(result) = result.filter(|r| r.get("resultType").and_then(Value::as_str) == Some("input_required")) {
            let state = result.get("requestState").and_then(Value::as_str).filter(|state| !state.is_empty())?;
            // Questions for the client itself are not this library's to answer.
            let asks = result.get("inputRequests").is_some_and(|v| !v.is_null() && v.as_object().is_none_or(|m| !m.is_empty()));
            return (!asks).then(|| Demand::SendAgain { request_state: state.to_string() });
        }
        if let Some(needed) = approval_in(answer) {
            return Some(Demand::Approval(needed));
        }
        if let Some(error) = answer.get("error").filter(|v| v.is_object()) {
            let found = error.get("data").and_then(approval_in_text_or_value).or_else(|| error.get("message").and_then(approval_in_text_or_value));
            return found.map(Demand::Approval);
        }
        let failed = result.filter(|r| r.get("isError").is_some_and(is_exact_true))?;
        failed.get("structuredContent").and_then(approval_in_text_or_value).or_else(|| failed.get("content")?.as_array()?.iter().filter_map(|part| part.get("text")).find_map(approval_in_text_or_value)).map(Demand::Approval)
    }
}

fn approval_in_text_or_value(value: &Value) -> Option<ApprovalRequired> {
    let Some(text) = value.as_str() else {
        return approval_in(value).or_else(|| value.get("data").and_then(approval_in));
    };
    // A gateway may put words around the body it hands on.
    let (start, end) = (text.find('{')?, text.rfind('}')?);
    let inner: Value = serde_json::from_str(text.get(start..=end)?).ok()?;
    approval_in(&inner).or_else(|| inner.get("data").and_then(approval_in))
}

fn approval_in(value: &Value) -> Option<ApprovalRequired> {
    if value.get("error").and_then(Value::as_str) != Some("approval_required") {
        return None;
    }
    let approval = value.get("approval")?;
    let [action] = approval.get("actions")?.as_array()?.as_slice() else {
        return None;
    };
    let text = |value: &Value| value.as_str().filter(|text| !text.is_empty()).map(str::to_string);
    Some(ApprovalRequired { action: text(action)?, identifier: text(approval.get("identifier")?)? })
}
