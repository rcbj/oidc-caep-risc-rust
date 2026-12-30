// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//! An agent, without its model: it signs a person in, calls a service's tools
//! for them, and puts a call that needs approval to a person and waits.
//!
//!     cargo run --example agent -- demo/generated/agent https://payroll.example.com/mcp
//!
//! The first argument is the directory `scripts/configure_agent.py` wrote, the
//! second the address of the service's MCP endpoint. It reads one JSON object
//! a line and answers each with one or more, which is how a model, a web page
//! or a test drives it:
//!
//!     {"do": "sign_in"}
//!     {"do": "callback", "url": "http://localhost:3000/callback?code=..."}
//!     {"do": "call", "tool": "payroll-read", "scopes": ["payroll.read"], "arguments": {}}
//!     {"do": "sign_out"}
//!
//! Nothing here knows what the service does. What has to be approved is what
//! the service says and what the call's arguments are.

use std::collections::HashMap;
use std::io::{BufRead, Write};
use std::sync::Arc;
use std::time::Duration;

use oidc_caep_risc::agent::ApprovalRequired;
use oidc_caep_risc::{
    Access, ActingFor, Agent, AgentError, AgentErrorKind, AgentOptions, AgentTransaction, Approval, ApprovalWait, AuthorizeOptions, Demand, RelyingParty, Service, Transaction,
};
use serde_json::{json, Map, Value};

// One person at a time: this is a program at a terminal. A web application has
// one of these per browser session, under the value of its session cookie.
const SESSION: &str = "terminal";

type Failure = Box<dyn std::error::Error>;

fn say(value: Value) {
    println!("{value}");
    let _ = std::io::stdout().flush();
}

struct Desk {
    agent: Arc<Agent>,
    http: ureq::Agent,
    address: String,
    /// `service.json`: where the service's tokens come from.
    service: Value,
    signing_in: Option<Transaction>,
}

struct Answer {
    status: u16,
    body: Value,
}

impl Desk {
    fn open(directory: &str, address: &str) -> Result<Self, Failure> {
        let rp = Arc::new(RelyingParty::from_file(&format!("{directory}/oidc.json"))?);
        let service = serde_json::from_str(&std::fs::read_to_string(format!("{directory}/service.json"))?)?;
        let http = ureq::Agent::config_builder().http_status_as_error(false).max_redirects(0).timeout_global(Some(Duration::from_secs(30))).build().into();
        Ok(Self { agent: Arc::new(Agent::new(rp, AgentOptions::default())?), http, address: address.into(), service, signing_in: None })
    }

    fn sign_in(&mut self) -> Result<Value, Failure> {
        let started = self.agent.relying_party().authorize_options(AuthorizeOptions::default())?;
        let url = started.url.clone();
        self.signing_in = Some(started);
        Ok(json!({"open": url}))
    }

    fn callback(&mut self, url: &str) -> Result<Value, Failure> {
        let started = self.signing_in.take().ok_or("no sign-in was started")?;
        let query: HashMap<String, String> = url::Url::parse(url)?.query_pairs().into_owned().collect();
        let login = self.agent.relying_party().complete_session(&query, &started, SESSION)?;
        Ok(json!({"signed_in": login.subject}))
    }

    /// The service as this call needs it: only the scopes it names.
    fn service(&self, scopes: &Value) -> Result<Service, Failure> {
        let text = |name: &str| self.service[name].as_str().unwrap_or("").to_string();
        let mut asked = Vec::new();
        for name in scopes.as_array().ok_or("a call names its scopes")? {
            let name = name.as_str().unwrap_or("");
            asked.push(self.service["scopes"][name].as_str().ok_or_else(|| format!("the service has no scope {name:?}"))?);
        }
        Ok(Service::at(&text("authorizationServer"), &text("resource"), &asked.join(" ")))
    }

    fn send(&self, access: &Access, tool: &str, arguments: &Map<String, Value>) -> Result<Answer, Failure> {
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": arguments}}).to_string();
        for _ in 0..2 {
            let mut request = self.http.post(&self.address).header("content-type", "application/json").header("accept", "application/json");
            for (name, value) in self.agent.headers("POST", &self.address, access)? {
                request = request.header(name, value);
            }
            let mut response = request.send(&body)?;
            let header = |name: &str| response.headers().get(name).and_then(|value| value.to_str().ok()).unwrap_or("").to_string();
            let (status, challenge, nonce) = (response.status().as_u16(), header("www-authenticate"), header("dpop-nonce"));
            if self.agent.note_answer(&self.address, status, &challenge, &nonce) {
                continue;
            }
            return Ok(Answer { status, body: serde_json::from_str(&response.body_mut().read_to_string()?).unwrap_or(Value::Null) });
        }
        Err("the service keeps asking for another DPoP nonce".into())
    }

    fn call(&self, asked: &Value) -> Result<Value, Failure> {
        let tool = asked["tool"].as_str().ok_or("a call names its tool")?;
        let arguments = asked["arguments"].as_object().cloned().unwrap_or_default();
        let service = self.service(&asked["scopes"])?;
        let person = ActingFor::Session(SESSION);
        let mut answer = self.send(&self.agent.access(person, &service)?, tool, &arguments)?;
        if answer.status == 401 {
            // Revoked since it was issued. A new one says whether the agent
            // still may, and if it may not, that is the answer.
            self.agent.forget_access(person, &service);
            answer = self.send(&self.agent.access(person, &service)?, tool, &arguments)?;
        }
        if let Some(Demand::Approval(needed)) = Demand::read(&answer.body) {
            let access = self.approved(asked, &service, &needed, &arguments)?;
            answer = self.send(&access, tool, &arguments)?;
        }
        if answer.status != 200 || answer.body.get("error").is_some() || answer.body["result"]["isError"] == json!(true) {
            return Ok(json!({"refused": answer.body, "status": answer.status}));
        }
        Ok(json!({"result": answer.body["result"]}))
    }

    /// Has one person approve this one call, with every argument in it.
    fn approved(&self, asked: &Value, service: &Service, needed: &ApprovalRequired, arguments: &Map<String, Value>) -> Result<Access, Failure> {
        // An application writes the id down before it asks, so that a restart
        // goes on with the same question and does not ask the person again.
        let id = asked["transaction"].as_str().map(str::to_string).unwrap_or_else(AgentTransaction::new_id);
        let transaction = AgentTransaction::for_call(&id, needed, arguments)?;
        let person = ActingFor::Session(SESSION);
        match self.agent.transaction(person, service, &transaction)? {
            Approval::Approved(access) => return Ok(access),
            Approval::Pending { .. } => say(json!({"waiting": id, "action": needed.action, "identifier": needed.identifier})),
        }
        let wait = ApprovalWait { every: Duration::from_secs(2), ..ApprovalWait::default() };
        Ok(self.agent.wait_for_approval(person, service, &transaction, &wait)?)
    }

    fn act(&mut self, asked: &Value) -> Result<Value, Failure> {
        match asked["do"].as_str() {
            Some("sign_in") => self.sign_in(),
            Some("callback") => self.callback(asked["url"].as_str().unwrap_or("")),
            Some("call") => self.call(asked),
            Some("sign_out") => {
                self.agent.relying_party().remove_session(SESSION);
                Ok(json!({"signed_out": true}))
            }
            _ => Err("do is sign_in, callback, call or sign_out".into()),
        }
    }
}

fn main() -> Result<(), Failure> {
    let given: Vec<String> = std::env::args().skip(1).collect();
    let [directory, address] = given.as_slice() else {
        return Err("usage: agent <the directory configure_agent.py wrote> <the service's MCP address>".into());
    };
    let mut desk = Desk::open(directory, address)?;
    say(json!({"ready": true}));
    for line in std::io::stdin().lock().lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let answer = serde_json::from_str(&line).map_err(Failure::from).and_then(|asked| desk.act(&asked));
        say(answer.unwrap_or_else(|err| match err.downcast_ref::<AgentError>() {
            Some(err) => json!({"error": err.message, "kind": format!("{:?}", err.kind), "sign_in": err.kind == AgentErrorKind::SignInRequired}),
            None => json!({"error": err.to_string()}),
        }));
    }
    Ok(())
}
