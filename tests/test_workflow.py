import unittest
from types import SimpleNamespace
from unittest.mock import patch

from api.audit import AuditEvent
from api import workflow
from storage.db import CaseEvent, Feedback
from tests.test_reviews import client, publish, visit


class WorkflowTests(unittest.TestCase):
    def test_configured_rule_escalates_new_case(self):
        from storage.db import log_request
        c = client("auto")
        with c.application.app_context(), patch.dict(c.application.config, AUTO_ESCALATE_RULES={"NW-SQL-003"}):
            log_request(dict(review_scope=("auto", 2), verdict="BLOCK", risk_score=.9,
                             matched_rules=[dict(id="NW-SQL-003",attack_type="SQLi")]), dict(url="/demo"))
        item = c.get("/api/reviews?state=escalated").json["items"][0]
        self.assertEqual(item["workflow"]["version"], 1)
        self.assertEqual(item["label"], "pending")
        response = c.post(f"/api/reviews/{item['id']}/workflow", json=dict(action="accept",base=1))
        self.assertEqual(response.status_code, 201)

    def test_claim_release_resolve_reopen_and_conflicts(self):
        c = client("desk")
        with c.application.app_context():
            prior = AuditEvent.query.filter_by(action="api.workflow", status=201).count()
        publish(c)
        visit(c)
        def first():
            return c.get("/api/reviews").json["items"][0]
        case = first()
        path = f"/api/reviews/{case['id']}/workflow"
        self.assertEqual(case["workflow"], dict(state="open", owner=None, actions=["claim"], version=0))
        claim = dict(base=0, action="claim")
        self.assertEqual(client("other").post(path, json=claim).status_code, 404)
        self.assertEqual(client("desk", "viewer").post(path, json=claim).status_code, 403)
        for invalid in ({}, dict(claim, base=False), dict(claim, owner="fake"),
                        dict(claim, action=[]), dict(claim, action="invalid"), dict(claim, base=2**31)):
            self.assertEqual(c.post(path, json=invalid).status_code, 400)
        for i, (action, state) in enumerate([("claim", "assigned"), ("release", "open"),
                                             ("claim", "assigned"), ("resolve", "resolved"),
                                             ("reopen", "open")]):
            result = c.post(path, json=dict(base=i, action=action))
            self.assertEqual(result.status_code, 201)
            self.assertEqual(result.json["state"], state)
            self.assertEqual(result.json["version"], i+1)
            self.assertEqual(result.json["owner"], "admin" if state == "assigned" else None)
            self.assertEqual(first()["workflow"], result.json)
            self.assertEqual(c.post(path, json=claim).status_code, 409)
        self.assertEqual(c.post(path, json=dict(base=5, action="resolve")).status_code, 403)
        self.assertEqual(first()["label"], "pending")
        with c.application.app_context():
            self.assertEqual(CaseEvent.query.filter_by(case_id=case["id"]).count(), 5)
            self.assertEqual(AuditEvent.query.filter_by(action="api.workflow", status=201).count(), prior + 5)
            self.assertIsNone(Feedback.query.filter_by(case_id=case["id"]).first())

    def test_admin_acceptance_is_versioned_and_scoped(self):
        c = client("paging")
        publish(c)
        visit(c)
        root = "/api/reviews"
        case = c.get(root).json["items"][0]
        url = root + "/" + str(case["id"]) + "/workflow"
        for i, action in enumerate(("claim", "escalate")):
            transition = c.post(url, json=dict(base=i, action=action))
            self.assertEqual(transition.status_code, 201)
        self.assertEqual(transition.json["actions"], ["accept"])
        self.assertIsNone(transition.json["owner"])
        self.assertEqual(c.get(root + "?state=mine").json["items"], [])
        self.assertEqual(len(c.get(root + "?state=escalated").json["items"]), 1)
        self.assertEqual(client("second").get(root + "?state=escalated").json["items"], [])
        self.assertEqual(c.get(root + "/report").json["active_escalations"], 1)
        self.assertEqual(client("second").get(root + "/report").json["active_escalations"], 0)
        self.assertEqual(c.post(url, json=dict(base=2, action="resolve")).status_code, 403)
        self.assertEqual(c.post(url, json=dict(base=2, action="accept")).status_code, 201)
        self.assertEqual(c.post(url, json=dict(base=2, action="accept")).status_code, 409)
        self.assertEqual(len(c.get(root + "?state=mine").json["items"]), 1)
        self.assertFalse(c.get(root + "?state=escalated").json["items"])
        self.assertEqual(c.get(root + "/report").json["active_escalations"], 0)

    def test_only_owner_resolves_admin_can_release(self):
        entry = SimpleNamespace(actor="worker", version=2, action="claim")
        for actor, role, actions in (("other", "reviewer", []), ("other", "admin", ["release"]),
                                     ("worker", "reviewer", ["release", "resolve", "escalate"])):
            with patch.object(workflow, "g", SimpleNamespace(current_user=actor, token_payload={"role": role})):
                self.assertEqual(workflow.describe(entry)["actions"], actions)


if __name__ == "__main__":
    unittest.main()
