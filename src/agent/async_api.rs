// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//! The agent's calls on a tokio runtime (cargo feature `tokio`), each on the
//! blocking pool like the relying party's (`src/async_api.rs`). A wait for an
//! approval holds no thread between two questions, and dropping it stops it.
//! The runtime needs its timer (`enable_time`, which `#[tokio::main]` sets).

use std::sync::Arc;

use super::{ActingFor, Agent, AgentError, AgentErrorKind, AgentTransaction, Approval, ApprovalWait, IssuedToken, Poll, Service, ServiceClient, TokenExchange};
use crate::rp::Access;

async fn blocking<T, F>(work: F) -> Result<T, AgentError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, AgentError> + Send + 'static,
{
    match tokio::task::spawn_blocking(work).await {
        Ok(result) => result,
        Err(err) => Err(AgentError::new(AgentErrorKind::Unavailable, format!("the blocking call did not complete: {err}"))),
    }
}

/// `ActingFor`, owned, so it can go to another thread.
enum Whose {
    Session(String),
    Itself,
}

impl Whose {
    fn of(acting_for: ActingFor<'_>) -> Self {
        match acting_for {
            ActingFor::Session(id) => Whose::Session(id.to_string()),
            ActingFor::Itself => Whose::Itself,
        }
    }

    fn get(&self) -> ActingFor<'_> {
        match self {
            Whose::Session(id) => ActingFor::Session(id),
            Whose::Itself => ActingFor::Itself,
        }
    }
}

impl Agent {
    /// `access`.
    pub async fn access_async(self: &Arc<Self>, acting_for: ActingFor<'_>, service: &Service) -> Result<Access, AgentError> {
        let (agent, whose, service) = (Arc::clone(self), Whose::of(acting_for), service.clone());
        blocking(move || agent.access(whose.get(), &service)).await
    }

    /// `transaction`.
    pub async fn transaction_async(self: &Arc<Self>, acting_for: ActingFor<'_>, service: &Service, transaction: &AgentTransaction) -> Result<Approval, AgentError> {
        let (agent, whose, service, transaction) = (Arc::clone(self), Whose::of(acting_for), service.clone(), transaction.clone());
        blocking(move || agent.transaction(whose.get(), &service, &transaction)).await
    }

    /// `wait_for_approval`. `ApprovalWait::cancel` is seen at the next question;
    /// drop the future to stop at once.
    pub async fn wait_for_approval_async(self: &Arc<Self>, acting_for: ActingFor<'_>, service: &Service, transaction: &AgentTransaction, wait: &ApprovalWait) -> Result<Access, AgentError> {
        let mut poll = Poll::new(wait);
        loop {
            if wait.cancel.is_cancelled() {
                return Err(Self::cancelled());
            }
            match poll.next(self.transaction_async(acting_for, service, transaction).await)? {
                Ok(access) => return Ok(access),
                Err(pause) => tokio::time::sleep(pause).await,
            }
        }
    }

    /// `exchange`.
    pub async fn exchange_async(self: &Arc<Self>, request: TokenExchange, client: Option<Arc<ServiceClient>>) -> Result<IssuedToken, AgentError> {
        let agent = Arc::clone(self);
        blocking(move || agent.exchange(&request, client.as_deref())).await
    }
}
