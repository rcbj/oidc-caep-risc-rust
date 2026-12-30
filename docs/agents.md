---
title: AI agents
---

# AI agents

An agent signs a person in and then calls services for them. This library does both halves: `RelyingParty` is the sign-in, and `Agent` over it handles everything the agent asks Iya-STS for afterwards:

- an access token for each service it calls, on the authority the person delegated to it (RFC 8693 token exchange);
- the same for a service with an authorization server of its own, through an identity assertion (ID-JAG);
- a person's approval of one action, where an action needs one;
- the headers of each call, with a DPoP proof (RFC 9449).

The library knows nothing about what a service does. Which actions exist, and which of them need approval, is what the service and Iya-STS say.

## Usage

```rust
use std::sync::Arc;
use oidc_caep_risc::{ActingFor, Agent, AgentOptions, RelyingParty, Service};

let rp = Arc::new(RelyingParty::from_file("oidc.json")?);
let agent = Agent::new(rp.clone(), AgentOptions::default())?;

// The sign-in is the relying party's: authorize, then complete_session.
let person = ActingFor::Session(&my_session_id);

// A service whose tokens the provider issues, or one with its own server.
let orders = Service::new("https://orders.example.com/", "https://orders.example.com/orders.read");
let payroll = Service::at("https://sts.example.com/realm/test/payroll-as", "https://payroll.example.com/", "https://payroll.example.com/payroll.read");

let access = agent.access(person, &payroll)?;
for (name, value) in agent.headers("POST", url, &access)? {
    // set the header on the call
}
```

`access` returns the token it kept while that has more than 30 seconds left, and gets a new one otherwise. Ask for new `headers` for every call, because a proof is good once. Give the service's answer to `note_answer`; when it is true, the service only wanted its DPoP nonce, so send the call once more with new headers. When a service answers 401 for any other reason, call `forget_access` and ask again: the answer says whether the agent still may.

`ActingFor::Itself` is the agent with nobody present. It uses the agent's own credential and its own delegation.

**Signing in is not a delegation.** The person says what an agent may do in the user portal, under **Agents**. Without that, the request is `Denied`.

With the `tokio` feature, `access_async`, `transaction_async`, `wait_for_approval_async` and `exchange_async` do the same without blocking the runtime.

## The sign-in's resource

Set `resource` in the configuration to say what the sign-in's own access token is for (RFC 8707). Iya-STS may otherwise address it to the one service the agent is allowed to call, and refuse when another authorization server issues that service's tokens. At Iya-STS, the value is the audience of the realm's `sts-resource` application, `<issuer>/resource`. The delegation must name it too, because the sign-in is made by the agent's client.

## Approvals

An action that needs approval is refused by the service first. `Demand::read` reads that answer:

```rust
if let Some(Demand::Approval(needed)) = Demand::read(&answer) {
    let id = AgentTransaction::new_id();   // store it before asking
    let transaction = AgentTransaction::for_call(&id, &needed, &arguments)?;
    let access = agent.wait_for_approval(person, &service, &transaction, &ApprovalWait::default())?;
    // make the same call, once, with this token
}
```

- **The person sees what will happen.** `for_call` puts every argument of the call into the transaction, and refuses with `Config` when an argument cannot be shown. Nobody is asked then.
- **The token is for that one transaction.** It is good for one call and is kept nowhere.
- **Keep the transaction id.** The same transaction asked again continues the same question, also after a restart. A new id asks the person again. An id is spent once its transaction was approved and used, or denied.
- `wait_for_approval` blocks its thread for up to an hour. `ApprovalWait` sets how long and how often, and `CancelWait` stops it. To wait for many people at once, store the transactions and call `transaction` for each.

## Errors

`AgentError::kind` is what to do next. `oauth_error` is the server's own code, and no token is ever in the message.

| Kind | Meaning |
|---|---|
| `SignInRequired` | Sign the person in again, with `acr_values` and `max_age` where the error has them |
| `Pending` | Nobody has answered yet. Ask again with the same transaction |
| `Denied` | A person said no, or the server's policy did: no delegation covers it, the delegation ended, or the agent is on hold |
| `Expired` | Nobody answered in time |
| `Refused` | The server refused, and the same request again changes nothing |
| `Unavailable` | The server did not answer. Try later |
| `Cancelled` | The application stopped the wait |
| `Config` | The settings or the request are wrong. Nothing was sent |
| `Protocol` | The answer broke the protocol, and nothing in it was used |

## Options

| `AgentOptions` | Default | Meaning |
|---|---|---|
| `allow_unbound` | `false` | `Agent::new` refuses a relying party without DPoP, because its tokens would work for whoever finds one. `true` allows it |
| `actor_token` | none | A function that returns the agent's own proof of who it is, such as a JWT-SVID. It is called for every exchange |
| `store` | this process's memory | A `CacheBackend` and `CacheKeyProvider` that several processes share. They must share a `dpopKey` too |
| `keep_sec` | `900` | The longest an access token is kept, whatever its own lifetime. `0` keeps none |

What is kept and how it is protected is in [Token cache security](token-cache.md#what-an-agent-keeps).

`Service::client` names another client for a service whose authorization server knows the agent by another credential. `Service::parameters` adds a parameter this library has no field for.

`exchange`, `identity_assertion` and `redeem` are the single steps, for a flow that `access` does not cover. They keep nothing.

## Registering a test agent

`scripts/configure_agent.py` registers an agent on a running Iya-STS from a description file. It is a set-up tool and no part of the library, because it needs an administrator's credential, and an agent at work must not have one.

```bash
export STS_ADMIN_API_CLIENT_SECRET=...
python3 scripts/configure_agent.py --idp https://sts.example.com/realm/test \
    --agent demo/agents/payroll.json --owner alice --out demo/generated/agent
```

It can be run again: it keeps what is there. It ends with what the person has to enter in the portal to delegate to the agent. `--delegate` grants that as an administrator, for a test person.

Everything particular to a use case is in the description file, so another agent is another file:

| Member | Meaning |
|---|---|
| `displayName`, `purpose` | What people see of the agent |
| `service` | The API it calls: `clientId`, `name`, `resource` (it ends with `/`), `scopes`, and `authorizationServer`, the name of its own authorization server in the realm |
| `operations` | Each operation, named as its scope is, with its `class`: `read`, `reversible` or `consequential`. Iya-STS asks for a person's approval of a `consequential` one |
| `operations.<name>.details` | A JSON Schema for what a transaction of this operation carries, beside a payment's own payee, amount and currency |
| `delegation` | What the person is asked to delegate: `scopes`, `operations`, `approval` (`none`, `ciba` or `webauthn`) and `expiresInDays` |

The schemas of the details can be registered only once a delegation names their operations. Run the script again after the person delegated.

`--out` receives `oidc.json` (the library's configuration), `service.json` (what to make `Service` from), the two client secrets and the CA certificates. Only their owner can read the secrets. Keep the directory out of version control; `demo/generated/` already is.

## The example and the live test

`examples/agent.rs` is an agent without its model. It reads one JSON object a line (`sign_in`, `callback`, `call`, `sign_out`), and it knows no use case.

`python3 scripts/live_agent.py` drives it against a real Iya-STS: an assistant reads payroll, asks for approval of a bill, pays it once after the person approved it, and is refused for a changed amount, a denied payment, an ended delegation and while on hold. It starts its own Iya-STS, or uses `IYA_STS_URL` with `STS_ADMIN_API_CLIENT_SECRET`.
