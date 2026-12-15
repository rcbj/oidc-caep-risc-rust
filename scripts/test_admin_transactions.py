# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""Iya-Transaction-ID on the /admin-api operations iya-sts marks, with the HTTP layer stubbed.

    python3 -m unittest discover -s scripts -p 'test_*.py'
"""

import io
import json
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path

HERE = Path(__file__).resolve().parent
for candidate in (HERE, HERE.parent / "scripts"):
    if (candidate / "configure_iya_sts.py").exists():
        sys.path.insert(0, str(candidate))
        break

import configure_iya_sts  # noqa: E402

BASE = "https://sts.example/realm/r1"
INDEX = {
    "operations": [
        {"method": "POST", "path": "/admin-api/roles/add-member", "operationId": "addRoleMember",
         "transaction": {"type": "api"}},
        {"method": "POST", "path": "/admin-api/users/set-password", "operationId": "setUserPassword",
         "transaction": {"type": "api"}},
        {"method": "POST", "path": "/admin-api/groups/add-member", "operationId": "addGroupMember",
         "transaction": None},
        {"method": "POST", "path": "/admin-api/transactions", "operationId": "postAdminTransactions",
         "transaction": None},
    ],
}


class Stub:
    """iya-sts's /admin-api, as far as these calls go. Records every request."""

    def __init__(self, index=INDEX, create=None, enforce=True):
        self.index = index
        self.create = create
        self.enforce = enforce
        self.sent = []
        self.issued = 0

    def __call__(self, url, method, headers, body):
        self.sent.append({"url": url, "method": method, "headers": dict(headers),
                          "body": json.loads(body) if body else None})
        path = url[len(BASE):]
        if path == "/admin-api" and method == "GET":
            if isinstance(self.index, Exception):
                raise self.index
            return {"status": 200, "body": self.index}
        if path == "/admin-api/transactions":
            if self.create is not None:
                return self.create(self)
            self.issued += 1
            return {"status": 200, "body": {"ok": True, "transactionId": f"txn-{self.issued}",
                                            "statusHandle": f"handle-{self.issued}"}}
        marked = path in ("/admin-api/roles/add-member", "/admin-api/users/set-password")
        if marked and self.enforce and configure_iya_sts.TRANSACTION_HEADER not in headers:
            return {"status": 400, "body": {"error": "transaction_required"}}
        return {"status": 200, "body": {"ok": True}}

    def calls_to(self, path):
        return [item for item in self.sent if item["url"] == f"{BASE}/admin-api{path}"]


def run(stub, *calls, slept=None):
    slept = [] if slept is None else slept
    transactions = configure_iya_sts.AdminTransactions(BASE, stub, sleep=slept.append)
    out = io.StringIO()
    answers = []
    with redirect_stdout(out):
        for path, body in calls:
            answers.append(configure_iya_sts.admin_call(transactions, stub, BASE, "the-token", path, body))
    return answers, out.getvalue()


ADD_ROLE = ("/roles/add-member", {"role": "SSF_READ", "kind": "application", "member": "c"})
ADD_GROUP = ("/groups/add-member", {"group": "ssf-read", "member": "u"})
SET_PASSWORD = ("/users/set-password", {"user": "u", "password": "p", "passwordConfirm": "p"})


class AdminTransactionsTests(unittest.TestCase):
    def test_a_marked_call_carries_the_header_and_an_unmarked_one_does_not(self):
        stub = Stub()
        answers, _ = run(stub, ADD_ROLE, ADD_GROUP)
        self.assertTrue(all(answer["status"] == 200 for answer in answers))
        role = stub.calls_to("/roles/add-member")[0]
        group = stub.calls_to("/groups/add-member")[0]
        self.assertEqual(role["headers"].get(configure_iya_sts.TRANSACTION_HEADER), "txn-1")
        self.assertNotIn(configure_iya_sts.TRANSACTION_HEADER, group["headers"])
        created = stub.calls_to("/transactions")
        self.assertEqual(len(created), 1)
        self.assertEqual(created[0]["body"], {"operation": "addRoleMember", "type": "api"})

    def test_the_identifier_is_created_with_the_token_that_makes_the_call(self):
        stub = Stub()
        run(stub, ADD_ROLE)
        created = stub.calls_to("/transactions")[0]
        role = stub.calls_to("/roles/add-member")[0]
        self.assertEqual(created["headers"]["authorization"], "Bearer the-token")
        self.assertEqual(role["headers"]["authorization"], "Bearer the-token")

    def test_each_marked_call_gets_a_fresh_identifier(self):
        stub = Stub()
        run(stub, ADD_ROLE, ADD_ROLE, SET_PASSWORD)
        used = [item["headers"][configure_iya_sts.TRANSACTION_HEADER]
                for item in stub.sent if configure_iya_sts.TRANSACTION_HEADER in item["headers"]]
        self.assertEqual(used, ["txn-1", "txn-2", "txn-3"])
        self.assertEqual([item["body"]["operation"] for item in stub.calls_to("/transactions")],
                         ["addRoleMember", "addRoleMember", "setUserPassword"])
        self.assertEqual(len(stub.calls_to("")), 1, "the index is read once")

    def test_neither_the_identifier_nor_the_status_handle_is_printed(self):
        stub = Stub()
        _, printed = run(stub, ADD_ROLE, SET_PASSWORD)
        self.assertNotIn("txn-", printed)
        self.assertNotIn("handle-", printed)

    def test_a_refused_create_falls_back_to_a_call_without_the_header(self):
        def forbidden(_stub):
            raise RuntimeError("POST /admin-api/transactions answered 403: {\"error\": \"transaction_forbidden\"}")

        stub = Stub(create=forbidden, enforce=False)
        answers, _ = run(stub, ADD_ROLE, ADD_ROLE)
        self.assertTrue(all(answer["status"] == 200 for answer in answers))
        self.assertTrue(all(configure_iya_sts.TRANSACTION_HEADER not in item["headers"]
                            for item in stub.calls_to("/roles/add-member")))
        self.assertEqual(len(stub.calls_to("/transactions")), 1, "a refused create is not retried")

    def test_an_unreadable_index_falls_back_to_a_call_without_the_header(self):
        stub = Stub(index=RuntimeError("GET /admin-api answered 403"), enforce=False)
        answers, _ = run(stub, ADD_ROLE)
        self.assertEqual(answers[0]["status"], 200)
        self.assertEqual(stub.calls_to("/transactions"), [])
        self.assertNotIn(configure_iya_sts.TRANSACTION_HEADER, stub.calls_to("/roles/add-member")[0]["headers"])

    def test_a_call_refused_for_want_of_one_says_what_to_do(self):
        def forbidden(_stub):
            return {"status": 403, "body": {"error": "transaction_forbidden"}}

        stub = Stub(create=forbidden, enforce=True)
        with self.assertRaises(RuntimeError) as raised:
            run(stub, ADD_ROLE)
        message = str(raised.exception)
        self.assertIn("transaction_required", message)
        self.assertIn("rcbj/iya-sts#2761", message)
        self.assertIn("transactions.enforce", message)
        self.assertIn("warn", message)

    def test_a_rate_refusal_is_waited_out_and_tried_again(self):
        def busy_twice(stub):
            stub.issued += 1
            if stub.issued <= 2:
                return {"status": 429, "body": {"ok": False, "error": "transaction_rate", "retryAfterS": 3}}
            return {"status": 200, "body": {"ok": True, "transactionId": "txn-late"}}

        stub = Stub(create=busy_twice)
        slept = []
        answers, _ = run(stub, ADD_ROLE, slept=slept)
        self.assertEqual(answers[0]["status"], 200)
        self.assertEqual(slept, [3, 3])
        self.assertEqual(stub.calls_to("/roles/add-member")[0]["headers"][configure_iya_sts.TRANSACTION_HEADER],
                         "txn-late")

    def test_a_rate_refusal_that_lasts_says_so(self):
        def busy(_stub):
            return {"status": 429, "body": {"ok": False, "error": "transaction_rate"}}

        stub = Stub(create=busy)
        slept = []
        with self.assertRaises(RuntimeError) as raised:
            run(stub, ADD_ROLE, slept=slept)
        self.assertEqual(len(stub.calls_to("/transactions")), configure_iya_sts.TRANSACTION_TRIES)
        self.assertEqual(len(slept), configure_iya_sts.TRANSACTION_TRIES - 1)
        self.assertIn("429", str(raised.exception))


if __name__ == "__main__":
    unittest.main()
