#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""An assistant pays a bill, once, after the person approved it: the agent
support of this library against a running Iya-STS.

    python3 scripts/live_agent.py            # its own Iya-STS, as live_iya_sts.py
    IYA_STS_URL=... STS_ADMIN_API_CLIENT_SECRET=... python3 scripts/live_agent.py

The case is Iya-STS's own payment case (its tests/protocol/sts_agent_approval.js
and the payroll world of its agent tutorial), with this library in the place of
the assistant. Every party is real but the payroll service, which is in this
file and holds its rules: it takes a DPoP-bound token once per proof, asks
Iya-STS about the token, and pays only what a person approved.

  1. scripts/configure_agent.py registers the agent from demo/agents/payroll.json
     in a realm made for this run, and Alice delegates to it.
  2. Alice signs in to examples/agent.rs.
  3. It reads payroll for her. Nobody is asked.
  4. It is to pay Acme. The service wants an approval, the agent asks for one,
     and Alice sees the payee, the amount and the invoice. Nothing is paid.
  5. She approves, and exactly that is paid, once.
  6. The same transaction again is refused, and so is it with another amount.
  7. A payment she denies is not made.
  8. The agent is held: it gets no token. Restored, it works again.
  9. She ends the delegation: the token the agent kept is no good either.
 10. Signed out, the agent asks for a sign-in.

Payments are this file's and the description's. The library, the agent and the
set-up script know of none. The realm is removed when everything passed.

LIVE_AGENT_COMMAND runs a built agent instead of the image's; it is given the
two arguments of examples/agent.rs.
"""

import base64
import hashlib
import http.server
import json
import os
import secrets
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature

from live_iya_sts import ROOT, Client, Driver, admin_json, docker, docker_rm, mint_admin, path_of, prepare_sts, run, wait_port, wait_ready
from trust_chain import save_trust_chain

CURVES = {"P-256": (ec.SECP256R1, hashes.SHA256, 32), "P-384": (ec.SECP384R1, hashes.SHA384, 48), "P-521": (ec.SECP521R1, hashes.SHA512, 66)}
BILL = {"payee": "Acme Ltd", "amount": "100.00", "currency": "USD", "invoice": "1042"}
FOUND = "Two overtime entries lack a manager's approval."
READ = {"do": "call", "tool": "payroll-read", "scopes": ["payroll.read"], "arguments": {}}
IMAGE = "oidc-caep-risc-rust-live:agent"


def b64u(raw):
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def unb64u(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def sha256_of(text):
    return b64u(hashlib.sha256(text.encode()).digest())


def thumbprint(jwk):
    return sha256_of(json.dumps({name: jwk[name] for name in ("crv", "kty", "x", "y")}, sort_keys=True, separators=(",", ":")))


# ---- the payroll service ----------------------------------------------------


class Payroll:
    """The records, and who may touch them."""

    def __init__(self, resource, introspect):
        self.resource = resource
        self.introspect = introspect
        self.address = ""
        self.paid = []
        self.proofs = set()
        self.spent = set()
        self.lock = threading.Lock()

    def key_of(self, proof, method, token):
        """The thumbprint of the key this call proves, or None (RFC 9449 section 4.3)."""
        header, claims, signature = proof.split(".")
        head, said, jwk = json.loads(unb64u(header)), json.loads(unb64u(claims)), json.loads(unb64u(header))["jwk"]
        curve, digest, size = CURVES[jwk["crv"]]
        point = ec.EllipticCurvePublicNumbers(int.from_bytes(unb64u(jwk["x"]), "big"), int.from_bytes(unb64u(jwk["y"]), "big"), curve())
        raw = unb64u(signature)
        point.public_key().verify(encode_dss_signature(int.from_bytes(raw[:size], "big"), int.from_bytes(raw[size:], "big")),
                                  f"{header}.{claims}".encode(), ec.ECDSA(digest()))
        good = head["typ"] == "dpop+jwt" and "d" not in jwk and said["htm"] == method and said["htu"] == self.address
        good = good and said["ath"] == sha256_of(token) and abs(time.time() - said["iat"]) < 300
        with self.lock:
            fresh = said["jti"] not in self.proofs
            self.proofs.add(said["jti"])
        return thumbprint(jwk) if good and fresh else None

    def answer(self, method, headers, body):
        scheme, _, token = headers.get("authorization", "").partition(" ")
        try:
            key = self.key_of(headers.get("dpop", ""), method, token) if scheme == "DPoP" else None
        except Exception as err:  # noqa: BLE001 - anything wrong with a proof is no proof
            print(f"the service refused a proof: {type(err).__name__}", flush=True)
            key = None
        about = self.introspect(token) if key else {}
        audience = about.get("aud")
        if about.get("active") is not True or (about.get("cnf") or {}).get("jkt") != key or self.resource not in (audience if isinstance(audience, list) else [audience]):
            return 401, {"error": "invalid_token"}
        call = json.loads(body)
        tool, arguments = call["params"]["name"], call["params"]["arguments"]
        scopes = str(about.get("scope") or "").split()

        def may(scope):
            return scope in scopes or self.resource + scope in scopes

        def result(text):
            return 200, {"jsonrpc": "2.0", "id": call["id"], "result": {"content": [{"type": "text", "text": text}]}}

        if tool == "payroll-read" and may("payroll.read"):
            return result(FOUND)
        if tool == "payroll-pay":
            return self.pay(about if may("payroll.pay") else {}, arguments, result)
        return 403, {"error": "insufficient_scope"}

    def pay(self, about, arguments, result):
        """One payment, if a person approved these arguments and no others.
        Without one the answer is that somebody has to. Iya-STS leaves the scope
        of such an operation out of every token but the approved one."""
        identifier = self.resource + "payroll-pay"
        for detail in about.get("authorization_details") or []:
            approved = {**(detail.get("details") or {}), **{name: detail[name] for name in ("payee", "amount", "currency") if name in detail}}
            if detail.get("type") != "agent_transaction" or detail.get("actions") != ["payroll.pay"] or detail.get("identifier") != identifier or approved != arguments:
                continue
            with self.lock:
                if detail["transaction_id"] in self.spent:
                    return 403, {"error": "already_paid"}
                self.spent.add(detail["transaction_id"])
                self.paid.append(dict(arguments))
            return result(f"Paid {arguments['payee']} {arguments['amount']} {arguments['currency']}.")
        return 403, {"error": "approval_required", "message": "A person has to approve this payment.",
                     "approval": {"actions": ["payroll.pay"], "identifier": identifier}}

    def serve(self):
        service = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("content-length") or 0))
                status, answer = service.answer("POST", {name.lower(): value for name, value in self.headers.items()}, body)
                raw = json.dumps(answer).encode()
                self.send_response(status)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, *_args):
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.address = f"http://127.0.0.1:{server.server_port}/mcp"
        threading.Thread(target=server.serve_forever, daemon=True).start()
        return server


# ---- Alice --------------------------------------------------------------------


class Alice(Driver):
    """A person in a browser of their own."""

    def visit(self, url, landing):
        """Follows a sign-in until the browser is sent to `landing`."""
        for _hop in range(24):
            if url.split("?")[0] == landing:
                return url
            url = self.act(url)
            if not url:
                break
        raise RuntimeError("the sign-in did not come back")


class Portal:
    """Alice's portal, as its own page uses it: a public client with PKCE and a
    token bound to a key the page holds (/account-api)."""

    def __init__(self, alice, base):
        self.alice, self.base, self.nonce = alice, base, ""
        self.key = ec.generate_private_key(ec.SECP256R1())
        numbers = self.key.public_key().public_numbers()
        self.jwk = {"kty": "EC", "crv": "P-256", "x": b64u(numbers.x.to_bytes(32, "big")), "y": b64u(numbers.y.to_bytes(32, "big"))}
        # Serving the page is what registers where its sign-in comes back to.
        alice.client.request("GET", base + "/portal")
        verifier, state, landing = secrets.token_urlsafe(32), secrets.token_urlsafe(16), base + "/portal/callback"
        back = alice.visit(base + "/oauth2/authorize?" + urllib.parse.urlencode({
            "response_type": "code", "client_id": "sts-user-portal", "redirect_uri": landing, "scope": "openid account:manage", "state": state,
            "nonce": secrets.token_urlsafe(16), "code_challenge": sha256_of(verifier), "code_challenge_method": "S256", "resource": base + "/account-api"}), landing)
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(back).query)
        if query.get("state") != [state] or "code" not in query:
            raise RuntimeError("the portal's sign-in was refused")
        status, answer = self.send("POST", base + "/oauth2/token", urllib.parse.urlencode({
            "grant_type": "authorization_code", "code": query["code"][0], "redirect_uri": landing, "client_id": "sts-user-portal",
            "code_verifier": verifier, "resource": base + "/account-api"}).encode(), "application/x-www-form-urlencoded")
        if status != 200:
            raise RuntimeError(f"the portal's token request answered {status}: {answer.get('error')}")
        self.token = answer["access_token"]

    def proof(self, method, url, token):
        claims = {"jti": secrets.token_urlsafe(16), "htm": method, "htu": url.split("?")[0], "iat": int(time.time())}
        if token:
            claims["ath"] = sha256_of(token)
        if self.nonce:
            claims["nonce"] = self.nonce
        text = b64u(json.dumps({"typ": "dpop+jwt", "alg": "ES256", "jwk": self.jwk}).encode()) + "." + b64u(json.dumps(claims).encode())
        r, s = decode_dss_signature(self.key.sign(text.encode(), ec.ECDSA(hashes.SHA256())))
        return text + "." + b64u(r.to_bytes(32, "big") + s.to_bytes(32, "big"))

    def send(self, method, url, body, kind, token=""):
        for _ in range(2):
            headers = {"accept": "application/json", "content-type": kind, "dpop": self.proof(method, url, token)}
            if token:
                headers["authorization"] = f"DPoP {token}"
            status, pairs, payload = self.alice.client.request(method, url, body=body, headers=headers)
            said = {name.lower(): value for name, value in pairs}
            self.nonce = said.get("dpop-nonce") or self.nonce
            if "use_dpop_nonce" not in said.get("www-authenticate", "") + payload.decode("utf-8", "replace")[:200]:
                break
        return status, json.loads(payload or b"{}")

    def waiting(self, transaction):
        status, page = self.send("GET", self.base + "/account-api/agent-approvals", None, "application/json", self.token)
        if status != 200:
            raise RuntimeError(f"the approvals page answered {status}: {json.dumps(page)[:300]}")
        return next((row for row in page["rows"] if row["transactionId"] == transaction), None)

    def say(self, action, row):
        status, answer = self.send("POST", self.base + "/account-api/agent-approvals", json.dumps({"action": action, "id": row["id"]}).encode(),
                                   "application/json", self.token)
        if status != 200:
            raise RuntimeError(f"{action} answered {status}: {json.dumps(answer)[:300]}")


# ---- the agent ----------------------------------------------------------------


class Agent:
    def __init__(self, command):
        self.process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.expect("ready")

    def hear(self):
        line = self.process.stdout.readline()
        if not line:
            raise RuntimeError(f"the agent ended ({self.process.wait(10)})")
        return json.loads(line)

    def expect(self, name):
        said = self.hear()
        if name not in said:
            raise RuntimeError(f"the agent said {json.dumps(said)[:500]}, not {name}")
        return said[name]

    def tell(self, said):
        self.process.stdin.write(json.dumps(said) + "\n")
        self.process.stdin.flush()

    def ask(self, said, name):
        self.tell(said)
        return self.expect(name)

    def end(self):
        self.process.stdin.close()
        try:
            self.process.wait(10)
        except subprocess.TimeoutExpired:
            self.process.kill()


def agent_command(work, out, address):
    given = os.environ.get("LIVE_AGENT_COMMAND")
    if given:
        return [*shlex.split(given), str(out), address]
    context = work / "context"
    shutil.copytree(ROOT, context, ignore=shutil.ignore_patterns(".git", "__pycache__", "target", "generated"))
    docker("build", "-t", IMAGE, "--target", "agent", str(context))
    return ["docker", "run", "--rm", "-i", "--network", "host", "--user", f"{os.getuid()}:{os.getgid()}", "-v", f"{out}:/agent:ro", IMAGE, "/agent", address]


# ---- the run ------------------------------------------------------------------


def scenario(admin, base, agent, payroll, portal, alice_dn, client_id, passed):
    def check(what, good, shown=None):
        if not good:
            raise RuntimeError(f"NOT SO: {what}" + (f": {json.dumps(shown)[:600]}" if shown is not None else ""))
        passed.append(what)
        print(f"  ok  {what}", flush=True)

    def pay(transaction, **changed):
        return {"do": "call", "tool": "payroll-pay", "scopes": ["payroll.read", "payroll.pay"], "transaction": transaction, "arguments": {**BILL, **changed}}

    def heard(what, kind):
        """The refusal, for the reason it should have, and nothing was paid."""
        said = agent.hear()
        check(f"{what} ({kind})", said.get("kind") == kind and payroll.paid == [BILL], said)

    def refused(said, what, kind):
        agent.tell(said)
        heard(what, kind)

    def asked(transaction):
        """Alice's page, once the agent said that it waits."""
        said = agent.expect("waiting")
        row = portal.waiting(transaction)
        check(f"{transaction}: the agent waits, and Alice is asked", said == transaction and row is not None, said)
        return row

    said = agent.ask(READ, "result")
    check("the assistant reads payroll for Alice, and nobody is asked", said["content"][0]["text"] == FOUND and not payroll.paid, said)

    agent.tell(pay("invoice-1042"))
    row = asked("invoice-1042")
    check("she sees the payment itself", [row.get(name) for name in ("payee", "amount", "currency")] == ["Acme Ltd", "100.00", "USD"]
          and "1042" in json.dumps(row), row)
    check("and nothing is paid yet", payroll.paid == [], payroll.paid)
    portal.say("approve", row)
    said = agent.expect("result")
    check("she approves, and exactly that is paid", payroll.paid == [BILL], said)

    refused(pay("invoice-1042"), "the same transaction again is refused", "Refused")
    refused(pay("invoice-1042", amount="900.00"), "and so is it with another amount", "Refused")
    check("she is asked about neither", portal.waiting("invoice-1042") in (None, {}) or portal.waiting("invoice-1042")["state"] != "pending")

    agent.tell(pay("invoice-1043", invoice="1043"))
    portal.say("deny", asked("invoice-1043"))
    heard("a payment she denies is not made", "Denied")

    refused(pay("invoice-1044", currency="dollars"), "a payment that cannot be shown to her is not asked for", "Config")
    check("and she is not asked", portal.waiting("invoice-1044") is None)

    hosts = admin("GET", f"/agent-hosts?q={urllib.parse.quote(client_id)}")
    host = next(one for one in hosts.get("rows") or hosts.get("hosts") if client_id in json.dumps(one))
    hold = admin("POST", "/agent-holds/place", {"userId": alice_dn, "hostId": host["id"]})["hold"]["id"]
    refused(READ, "a held agent is refused", "Denied")
    admin("POST", "/agent-holds/restore", {"holdId": hold})
    check("and works again once it is restored", FOUND in json.dumps(agent.ask(READ, "result")))

    rows = admin("GET", "/agent-delegations")["relationships"]
    for one in rows:
        if one["state"] == "active":
            admin("POST", "/agent-delegations/revoke", {"id": one["id"]})
    refused(READ, "with the delegation ended, the token it kept is no good either", "Denied")

    agent.ask({"do": "sign_out"}, "signed_out")
    refused(READ, "signed out, it asks for a sign-in", "SignInRequired")


def main():
    secret = os.environ.get("ADMIN_API_CLIENT_SECRET") or os.environ.get("STS_ADMIN_API_CLIENT_SECRET") or secrets.token_urlsafe(24)
    os.environ["ADMIN_API_CLIENT_SECRET"] = os.environ["STS_ADMIN_API_CLIENT_SECRET"] = secret
    work = Path(tempfile.mkdtemp(prefix="oidc-caep-risc-rust-agent-"))
    stamp = secrets.token_hex(4)
    realm, user, password = f"agent-{stamp}", f"alice-{stamp}", secrets.token_urlsafe(18)
    sts_name, agent, passed = None, None, []
    try:
        origin, sts_name = prepare_sts(int(os.environ.get("LIVE_STS_PORT") or 18517), secret, "iya-sts-live-oidc-caep-risc-rust-agent")
        wait_port(urllib.parse.urlsplit(origin).port or 443, 120)
        wait_ready(origin, 90)
        save_trust_chain(origin, str(work / "ca.pem"))
        # Alice's browser is hers alone: the administrator's calls take none of its cookies.
        operator, base = Client(work / "ca.pem"), f"{origin}/realm/{realm}"

        def admin(method, path, body=None, at=base):
            status, answer = admin_json(operator, at, mint_admin(operator, at, secret), method, "/admin-api" + path, body)
            if status != 200 or answer.get("ok") is False:
                raise RuntimeError(f"{method} {path} answered {status}: {json.dumps(answer)[:400]}")
            return answer

        admin("POST", "/realms/create", {"id": realm, "domain": f"{realm}.example.net", "name": "live_agent.py", "overrides": {"mail.transport": "off"}}, at=origin)
        admin("POST", "/users/create", {"username": user, "invent": False, "credential": "generate", "attributes": {"cn": "Alice Example", "sn": "Example"}})
        admin("POST", "/users/set-password", {"user": user, "password": password, "passwordConfirm": password})
        out, landing = work / "agent", "http://localhost:18617/callback"
        run([sys.executable, str(ROOT / "scripts" / "configure_agent.py"), "--idp", base, "--agent", str(ROOT / "demo" / "agents" / "payroll.json"),
             "--owner", user, "--redirect-uri", landing, "--out", str(out), "--delegate"], cwd=str(ROOT))
        settings, service = json.loads((out / "oidc.json").read_text()), json.loads((out / "service.json").read_text())

        there = service["authorizationServer"]
        status, _headers, payload = operator.request("GET", f"{base}/.well-known/oauth-authorization-server/{path_of(there).rsplit('/', 1)[-1]}")
        introspection = json.loads(payload)["introspection_endpoint"]
        basic = base64.b64encode(f"payroll-service:{(out / 'service-secret').read_text().strip()}".encode()).decode()

        def introspect(token):
            _status, _headers, said = Client(work / "ca.pem").request("POST", introspection, body=urllib.parse.urlencode({"token": token}).encode(), headers={
                "authorization": f"Basic {basic}", "content-type": "application/x-www-form-urlencoded", "accept": "application/json"})
            return json.loads(said or b"{}")

        payroll = Payroll(service["resource"], introspect)
        payroll.serve()
        agent = Agent(agent_command(work, out, payroll.address))
        alice = Alice(Client(work / "ca.pem"), base, "http://localhost:18617", user, password)
        agent.ask({"do": "callback", "url": alice.visit(agent.ask({"do": "sign_in"}, "open"), landing)}, "signed_in")
        print("Alice signed in to the assistant.", flush=True)
        dn = admin("GET", f"/users?user={user}")["ldap"]["dn"]
        scenario(admin, base, agent, payroll, Portal(alice, base), dn, settings["clientId"], passed)
        admin("POST", "/realms/remove", {"id": realm}, at=origin)
        print(json.dumps({"ok": True, "checks": len(passed), "paid": payroll.paid}, indent=2))
    finally:
        if agent:
            agent.end()
        if sts_name and os.environ.get("LIVE_KEEP", "") != "1":
            docker_rm(sts_name)
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    try:
        main()
    except Exception as err:  # noqa: BLE001 - the message is the report
        print(str(err), file=sys.stderr)
        sys.exit(1)
