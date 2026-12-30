# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""Register a test agent on a running Iya-STS from a description file.

    python3 scripts/configure_agent.py --idp https://sts.example.com/realm/test \\
        --agent demo/agents/payroll.json --owner alice --out demo/generated/agent

This is set-up, with an administrator's credential, and is no part of the
library: an agent at work holds its own client credential and nothing that can
widen what it may do. What is particular to a use case (its operations, the
details of each, its scopes) is in the description file and nowhere here, so
another agent is another file. docs/agents.md describes the file.

It registers, in this order, and keeps what is there already:

  1. the class of each operation (the realm's agents.operationClasses);
  2. the service the agent calls, as an API with its scopes;
  3. the agent's client, which signs the person in and asks for its tokens;
  4. the agent, active, with that client as its credential, and its host;
  5. the service's own authorization server, which takes this realm's identity
     assertions for the people linked to it, and for no others;
  6. the schema of each operation's details, once a delegation names it.

What the agent may do for a person is the person's to say, on the portal
(/portal/agent-delegations); the script prints what to enter. --delegate grants
it as an administrator instead, for a test person.

Written to --out, each readable by its owner only: `oidc.json` (the library's
configuration), `service.json` (what `Service` is made from), the two client
secrets, and the listener's CA certificates.
"""

import argparse
import datetime
import json
import os
import secrets
import sys
from pathlib import Path
from urllib.parse import quote, urljoin, urlsplit

from configure_iya_sts import AdminTransactions, _errors_of, _json_call, _mint_admin_token, _write_private, admin_call, realm_of
from trust_chain import save_trust_chain

TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"
GRANTS = [
    "authorization_code", "refresh_token", "client_credentials", TOKEN_EXCHANGE,
    "urn:ietf:params:oauth:grant-type:jwt-bearer", "urn:ietf:params:oauth:grant-type:jwt-dpop",
]
CLASSES = ("read", "reversible", "consequential")
APPROVALS = ("none", "ciba", "webauthn")
# A key an identity assertion's signature is checked with; a post-quantum one
# is longer than the registration's field.
CLASSICAL = ("RSA", "EC", "OKP")


def described(path):
    """The description, checked before anything is sent."""
    said = json.loads(Path(path).read_text(encoding="utf-8"))

    def need(where, name, kind):
        value = where.get(name)
        if not isinstance(value, kind) or not value:
            raise RuntimeError(f"{path}: {name} is missing or is not what it should be")
        return value

    need(said, "displayName", str)
    need(said, "purpose", str)
    service = need(said, "service", dict)
    for name in ("clientId", "name", "resource", "authorizationServer"):
        need(service, name, str)
    if not service["resource"].endswith("/"):
        raise RuntimeError(f"{path}: service.resource must end with /, because its scopes are named under it")
    scopes = need(service, "scopes", list)
    operations = need(said, "operations", dict)
    for name, operation in operations.items():
        if not isinstance(operation, dict) or operation.get("class") not in CLASSES:
            raise RuntimeError(f"{path}: the operation {name} needs a class: {', '.join(CLASSES)}")
    delegation = need(said, "delegation", dict)
    if not set(need(delegation, "scopes", list)) <= set(scopes):
        raise RuntimeError(f"{path}: the delegation names a scope the service has not")
    if not set(need(delegation, "operations", list)) <= set(operations):
        raise RuntimeError(f"{path}: the delegation names an operation that is not described")
    if delegation.get("approval", "none") not in APPROVALS:
        raise RuntimeError(f"{path}: delegation.approval must be one of {', '.join(APPROVALS)}")
    return said


def merged_classes(current, operations):
    """The realm's operation classes with these added. One that says something
    else already is an error: another agent may rest on it."""
    rows = current if isinstance(current, list) else str(current or "").split(",")
    known = dict(str(one).strip().split("=", 1) for one in rows if "=" in str(one))
    for name, operation in operations.items():
        if known.get(name, operation["class"]) != operation["class"]:
            raise RuntimeError(f"the realm has the operation {name} as {known[name]}, not {operation['class']}")
        known[name] = operation["class"]
    return ",".join(f"{name}={kind}" for name, kind in known.items())


def setting_of(settings, key):
    """A setting's value, wherever the settings document has its row."""
    if isinstance(settings, dict):
        if settings.get("key") == key:
            return settings
        settings = list(settings.values())
    if isinstance(settings, list):
        for one in settings:
            found = setting_of(one, key) if isinstance(one, (dict, list)) else None
            if found:
                return found
    return None


class Setup:
    """The acts, each safe to repeat."""

    def __init__(self, base, call, get):
        self.base = base
        self.call = call
        self.get = get

    def act(self, path, body, what, already=("already",), security=False):
        answer = self.call(path, body, security)
        if answer["status"] == 200 and answer["body"].get("ok") is not False:
            print(f"{what}: done")
            return answer["body"]
        words = " ".join(_errors_of(answer["body"])).lower()
        if any(word in words for word in already):
            print(f"{what}: already so")
            return None
        raise RuntimeError(f"{what}: refused ({answer['status']}): {json.dumps(answer['body'])[:500]}")

    def classes(self, operations):
        row = setting_of(self.get("/config-dump"), "agents.operationClasses") or {}
        wanted = merged_classes(row.get("value"), operations)
        if wanted != merged_classes(row.get("value"), {}):
            self.act("/config/set", {"key": "agents.operationClasses", "value": wanted}, "the classes of the operations", security=True)

    def application(self, identifier, name, fields):
        made = self.act("/applications/create", {"identifier": identifier, "kind": "oauth2-client", "name": name,
                        "protocols": ["oauth2", "oidc"], "fields": {"oauthClientId": [identifier], "oauthConfidential": "TRUE", **fields}},
                        f"the application {identifier}")
        if made is None:
            for attribute, value in fields.items():
                for one in value if isinstance(value, list) else []:
                    self.add(identifier, attribute, one)

    def add(self, application, attribute, value):
        self.act("/applications/add", {"application": application, "attribute": attribute, "value": value}, f"{application}: {attribute}")

    def resource_of(self, application):
        page = self.get(f"/applications?application={quote(application, safe='')}")
        found = (page.get("attributes") or {}).get("oauthAudience")
        found = found if isinstance(found, list) else [found]
        if not found[0]:
            raise RuntimeError(f"the application {application} has no audience")
        return found[0]

    def person(self, username):
        page = self.get(f"/users?user={quote(username, safe='')}")
        dn, subject = (page.get("ldap") or {}).get("dn"), page.get("subject")
        if not dn or not subject:
            raise RuntimeError(f"there is no person {username} in this realm")
        return dn, subject

    def agent(self, said, owner, client):
        rows = self.get(f"/agents?q={quote(said['displayName'], safe='')}").get("agents") or []
        found = [one for one in rows if one.get("displayName") == said["displayName"] and one.get("lifecycle") in ("pending", "active")]
        if found:
            agent = found[0]
            print(f"the agent {said['displayName']}: already registered")
        else:
            agent = self.act("/agents/create", {"displayName": said["displayName"], "purpose": said["purpose"], "owner": owner, "sponsor": owner},
                             f"the agent {said['displayName']}", ())["agent"]
        if agent.get("lifecycle") != "active":
            self.act("/agents/activate", {"id": agent["id"], "reason": "Registered for a test"}, "its activation")
        if not any(one.get("ref") == client and one.get("status") == "active" for one in agent.get("credentials") or []):
            self.act("/agents/issueCredential", {"id": agent["id"], "kind": "oauth-client", "ref": client}, "its credential", ())
        return agent["id"]

    def details(self, agent, operations):
        """The schema of each operation's details. A delegation has to name the
        operation first, so without one this waits for the next run."""
        waiting = []
        for name, operation in operations.items():
            if operation.get("details") and self.act("/agents/registerSchema", {
                "id": agent, "operation": name, "source": "administrator", "schema": json.dumps(operation["details"], sort_keys=True),
            }, f"the details of {name}", ("no delegation of the agent names",), security=True) is None:
                waiting.append(name)
        return waiting

    def authorization_server(self, service, scopes, client, person, subject):
        """A Resource Authorization Server of this realm, which takes the
        realm's own identity assertions."""
        name = service["authorizationServer"]
        metadata = self.get("/.well-known/openid-configuration", False)
        issuer = metadata["issuer"]
        keys = self.get(metadata["jwks_uri"], False)["keys"]
        link = f"{name}-people"
        self.act("/federation/create", {"id": link, "role": "service-provider", "protocol": "oidc", "peer": issuer}, f"the relationship {link}")
        self.act("/agent-platforms/register", {"name": f"Identity assertions for {name}", "profile": "id-jag", "issuer": issuer,
                 "jwks": json.dumps({"keys": [key for key in keys if key.get("kty") in CLASSICAL]}), "federation": link,
                 "scopes": scopes, "audiences": [service["resource"]]}, "this realm as an issuer of identity assertions", ("already", "registered"), security=True)
        self.act("/authorization-servers/create", {"id": name, "label": f"{service['name']} authorization server"}, f"the authorization server {name}",
                 ("already", "exists"))
        self.act("/authorization-servers/set", {"id": name, "member": "resource_authorization", "value": {
            "issuers": [{"issuer": issuer, "federation": link}], "policy": {"scopes": scopes}}}, f"what {name} takes")
        self.act("/users/federation-link", {"user": person, "relationship": link, "subject": subject}, f"{person} at {name}")
        self.act("/applications/set", {"application": service["clientId"], "attribute": "oauthResourceAuthorizationServer", "value": name},
                 f"{service['clientId']} behind {name}")
        there = self.get(f"/.well-known/oauth-authorization-server/{name}", False)["issuer"]
        # An application is issued identity assertions for the servers it lists.
        self.add(client, "oauthIdentityAssertionAudience", there)
        return issuer, there


def register(setup, said, client, owner, redirect_uri, delegate, kept):
    """Everything the description needs. `kept(name)` answers the client secret
    under that name, made the first time. Answers what the agent has to know."""
    service, resource = said["service"], said["service"]["resource"]
    scopes = [resource + one for one in service["scopes"]]
    dn, subject = setup.person(owner)
    setup.classes(said["operations"])
    # The API first: a permission exists before anybody is granted it.
    setup.application(service["clientId"], service["name"], {
        "oauthTokenEndpointAuthMethod": "client_secret_basic", "oauthClientSecret": kept("service-secret"),
        "oauthAudience": [resource], "oauthPermissionBaseUri": resource, "oauthPermission": service["scopes"],
    })
    setup.application(client, said["displayName"], {
        "oauthTokenEndpointAuthMethod": "client_secret_basic", "oauthClientSecret": kept("client-secret"),
        "oauthRedirectUri": [redirect_uri], "oauthResponseType": ["code"], "oauthGrantType": GRANTS,
        "oauthAllowedScope": ["openid", "offline_access", *scopes], "oauthDelegatedPermission": scopes,
        "appDelegationSemantics": ["delegation"], "appAllowedToDelegateTo": [service["clientId"]],
        "oauthIdTokenSignedResponseAlg": "RS256",
    })
    setup.add(service["clientId"], "appAllowedToActOnBehalfOf", client)
    agent = setup.agent(said, owner, client)
    setup.act("/agent-hosts/create", {"displayName": f"Host of {said['displayName']}", "owners": [dn], "clientId": client}, "its host",
              ("already", "another host", "in use"))
    issuer, there = setup.authorization_server(service, scopes, client, owner, subject)
    # The sign-in itself is the agent's too, so the person delegates it: its
    # token is for this realm's own resource (RFC 8707), never for the service.
    # Named under the issuer, the address this Iya-STS is reached by here.
    own = urljoin(issuer, urlsplit(setup.resource_of("sts-resource")).path)
    terms = said["delegation"]
    until = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=terms.get("expiresInDays", 1))
    granted = {
        "scopes": [resource + one for one in terms["scopes"]] + ["openid"], "audiences": [resource, own], "resources": [resource, own],
        "operations": terms["operations"], "approval": terms.get("approval", "none"), "expiresAt": until.strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    if delegate:
        setup.act("/agent-delegations/grant", {"delegator": dn, "delegate": f"urn:uuid:{agent}", "sponsor": dn,
                  "heldScopes": granted["scopes"], **granted}, f"{owner}'s delegation", ())
    waiting = setup.details(agent, said["operations"])
    if waiting:
        print(f"No delegation names {', '.join(waiting)} yet: run this again once one does, and its details are checked.")
    return {"issuer": issuer, "signInResource": own, "agentId": agent, "authorizationServer": there, "resource": resource,
            "scopes": {one: resource + one for one in service["scopes"]}, "delegation": granted}


def main(argv=None):
    parser = argparse.ArgumentParser(description="Register a test agent on a running Iya-STS from a description file.")
    parser.add_argument("--idp", required=True, help="Iya-STS, or one of its realms (https)")
    parser.add_argument("--agent", required=True, help="the description file")
    parser.add_argument("--owner", required=True, help="the person who owns the agent and it works for")
    parser.add_argument("--client-id", default="", help="the agent's client id (default: the description file's name)")
    parser.add_argument("--redirect-uri", default="http://localhost:3000/callback")
    parser.add_argument("--out", required=True, help="the directory the agent's configuration is written to")
    parser.add_argument("--delegate", action="store_true", help="grant the delegation too, for a test person")
    args = parser.parse_args(argv)
    said = described(args.agent)
    realm = realm_of(args.idp.rstrip("/"))
    base, out = realm["base"], Path(args.out)
    client = args.client_id or Path(args.agent).stem + "-assistant"
    admin_secret = os.environ.get("ADMIN_API_CLIENT_SECRET") or os.environ.get("STS_ADMIN_API_CLIENT_SECRET") or ""
    if not admin_secret:
        raise RuntimeError("neither ADMIN_API_CLIENT_SECRET nor STS_ADMIN_API_CLIENT_SECRET is set, so no /admin-api token can be minted.")
    out.mkdir(parents=True, exist_ok=True)
    ca_file = out / "idp-ca.pem"
    ca = save_trust_chain(realm["origin"], str(ca_file))["pem"]
    token = _mint_admin_token(base, ca, admin_secret)

    def send(url, method, headers, payload):
        return _json_call(url, ca, method, headers, payload)

    transactions = AdminTransactions(base, send)

    def get(path, admin=True):
        if admin:
            answer = admin_call(transactions, send, base, token, path, None, "GET")
        else:
            answer = send(path if path.startswith("https:") else base + path, "GET", {"accept": "application/json"}, None)
        if answer["status"] != 200:
            raise RuntimeError(f"GET {path} answered {answer['status']}: {json.dumps(answer['body'])[:300]}")
        return answer["body"]

    # What decides what an agent may do is a Security Administrator's to set. A
    # token that says so is made for those acts and used for no other.
    security_token = []

    def call(path, body, security):
        if security and not security_token:
            security_token.append(_mint_admin_token(base, ca, admin_secret, "admin:read admin:security"))
        return admin_call(transactions, send, base, security_token[0] if security else token, path, body)

    def kept(name):
        file = out / name
        if not file.exists():
            _write_private(file, secrets.token_urlsafe(32))
        return file.read_text(encoding="utf-8").strip()

    made = register(Setup(base, call, get),
                    said, client, args.owner, args.redirect_uri, args.delegate, kept)
    _write_private(out / "oidc.json", json.dumps({
        "issuer": made["issuer"], "metadataUrl": f"{base}/.well-known/openid-configuration", "clientId": client,
        "clientSecret": "file:client-secret", "tokenEndpointAuthMethod": "client_secret_basic", "redirectUri": args.redirect_uri,
        "scopes": "openid offline_access", "resource": made["signInResource"], "tlsCa": "idp-ca.pem", "signals": False,
    }, indent=2))
    _write_private(out / "service.json", json.dumps(made, indent=2))
    print(f"\nThe agent is registered ({made['agentId']}). Its configuration is in {out}.")
    if not args.delegate:
        print(f"It can do nothing for {args.owner} yet. {args.owner} delegates at")
        print(f"  {base}/portal/agent-delegations?agent={made['agentId']}")
        for name, value in made["delegation"].items():
            print(f"    {name}: {' '.join(value) if isinstance(value, list) else value}")


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as err:
        print(str(err), file=sys.stderr)
        sys.exit(1)
