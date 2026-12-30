# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""Registering an agent from its description, with Iya-STS stubbed.

    python3 -m unittest discover -s scripts -p 'test_*.py'
"""

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import configure_agent  # noqa: E402

PAYROLL = HERE.parent / "demo" / "agents" / "payroll.json"
ISSUER = "https://sts.example/realm/r1"


class Stub:
    """The answers register() reads, and every act it sends."""

    def __init__(self, classes=None, agents=(), refuse=None):
        self.classes, self.agents, self.refuse, self.sent = classes or [], list(agents), refuse or {}, []

    def get(self, path, admin=True):
        page = path.split("?")[0]
        return {
            "/config-dump": {"settings": [{"key": "agents.operationClasses", "value": self.classes}]},
            "/users": {"subject": "urn:uuid:alice", "ldap": {"dn": "uid=alice"}},
            "/agents": {"agents": self.agents},
            "/applications": {"attributes": {"oauthAudience": ["https://localhost:8081/realm/r1/resource"]}},
            "/.well-known/openid-configuration": {"issuer": ISSUER, "jwks_uri": f"{ISSUER}/jwks"},
            f"{ISSUER}/jwks": {"keys": [{"kty": "EC", "kid": "a"}, {"kty": "AKP", "kid": "b"}]},
            "/.well-known/oauth-authorization-server/payroll-as": {"issuer": f"{ISSUER}/payroll-as"},
        }[page]

    def call(self, path, body, security):
        self.sent.append((path, body, security))
        if path in self.refuse:
            return {"status": 400, "body": {"ok": False, "errors": [self.refuse[path]]}}
        return {"status": 200, "body": {"ok": True, "agent": {"id": "a1", "lifecycle": "pending"}}}

    def register(self, said, delegate=False):
        with contextlib.redirect_stdout(io.StringIO()) as told:
            made = configure_agent.register(configure_agent.Setup(ISSUER, self.call, self.get), said, "payroll-assistant", "alice",
                                            "http://localhost:3000/callback", delegate, lambda name: f"<{name}>")
        self.told = told.getvalue()
        return made

    def bodies(self, path):
        return [body for one, body, _ in self.sent if one == path]


class Description(unittest.TestCase):
    def read(self, change):
        said = json.loads(PAYROLL.read_text(encoding="utf-8"))
        change(said)
        with tempfile.TemporaryDirectory() as where:
            file = Path(where) / "agent.json"
            file.write_text(json.dumps(said), encoding="utf-8")
            return configure_agent.described(file)

    def test_the_description_in_the_repository_is_one(self):
        self.assertEqual(configure_agent.described(PAYROLL)["service"]["clientId"], "payroll-service")

    def test_each_mistake_is_named_before_anything_is_sent(self):
        for change, what in (
            (lambda said: said.pop("purpose"), "purpose"),
            (lambda said: said["service"].update(resource="https://payroll.example.com"), "must end with /"),
            (lambda said: said["operations"]["payroll.pay"].update({"class": "large"}), "needs a class"),
            (lambda said: said["delegation"].update(scopes=["payroll.other"]), "a scope the service has not"),
            (lambda said: said["delegation"].update(operations=["other"]), "not described"),
            (lambda said: said["delegation"].update(approval="email"), "delegation.approval"),
        ):
            with self.subTest(what), self.assertRaisesRegex(RuntimeError, what):
                self.read(change)


class Classes(unittest.TestCase):
    ADDED = {"payroll.pay": {"class": "consequential"}}

    def test_they_are_added_to_what_the_realm_has(self):
        for current in (["mail.read=read"], "mail.read=read"):
            self.assertEqual(configure_agent.merged_classes(current, self.ADDED), "mail.read=read,payroll.pay=consequential")
        self.assertEqual(configure_agent.merged_classes(None, self.ADDED), "payroll.pay=consequential")

    def test_another_class_for_an_operation_is_never_overwritten(self):
        with self.assertRaisesRegex(RuntimeError, "payroll.pay as read"):
            configure_agent.merged_classes(["payroll.pay=read"], self.ADDED)


class Registering(unittest.TestCase):
    def setUp(self):
        self.said = configure_agent.described(PAYROLL)

    def test_the_agent_gets_what_the_description_says(self):
        sts = Stub()
        made = sts.register(self.said, delegate=True)
        service, agent = sts.bodies("/applications/create")
        self.assertEqual(service["fields"]["oauthPermission"], ["payroll.read", "payroll.pay"])
        self.assertEqual(agent["fields"]["oauthDelegatedPermission"], ["https://payroll.example.com/payroll.read", "https://payroll.example.com/payroll.pay"])
        # The provider's own resource, under the address it is reached by here.
        self.assertEqual(made["signInResource"], f"{ISSUER}/resource")
        [granted] = sts.bodies("/agent-delegations/grant")
        self.assertEqual(granted["resources"], ["https://payroll.example.com/", f"{ISSUER}/resource"])
        self.assertEqual(granted["operations"], ["payroll.read", "payroll.pay"])
        self.assertEqual(made["authorizationServer"], f"{ISSUER}/payroll-as")
        [platform] = sts.bodies("/agent-platforms/register")
        self.assertEqual([key["kid"] for key in json.loads(platform["jwks"])["keys"]], ["a"])
        self.assertNotIn("<client-secret>", json.dumps(made) + sts.told)

    def test_only_the_acts_that_need_it_use_the_security_token(self):
        sts = Stub()
        sts.register(self.said, delegate=True)
        self.assertEqual({path for path, _, security in sts.sent if security}, {"/config/set", "/agents/registerSchema", "/agent-platforms/register"})

    def test_the_delegation_is_the_persons_unless_asked_for(self):
        sts = Stub(refuse={"/agents/registerSchema": "No delegation of the agent names that operation."})
        made = sts.register(self.said)
        self.assertEqual(sts.bodies("/agent-delegations/grant"), [])
        self.assertIn("run this again", sts.told)
        self.assertEqual(made["delegation"]["approval"], "none")

    def test_a_second_run_makes_no_second_agent(self):
        there = {"id": "a1", "displayName": "Payroll assistant", "lifecycle": "active", "credentials": [{"ref": "payroll-assistant", "status": "active"}]}
        sts = Stub(classes=["payroll.read=read", "payroll.pay=consequential"], agents=[there])
        self.assertEqual(sts.register(self.said)["agentId"], "a1")
        for path in ("/config/set", "/agents/create", "/agents/activate", "/agents/issueCredential"):
            self.assertEqual(sts.bodies(path), [], path)

    def test_a_refusal_stops_it(self):
        with self.assertRaisesRegex(RuntimeError, "not allowed"):
            Stub(refuse={"/agents/create": "not allowed"}).register(self.said)


if __name__ == "__main__":
    unittest.main()
