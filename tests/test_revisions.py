"""Isolated, authenticated policy lifecycle."""
import json
import os
import unittest
from unittest.mock import patch

from app import create_app
from api.audit import AuditEvent

DOC = json.dumps({"GET /articles": {"limits": {"query.page": 1}, "numeric": ["query.page"]}})


class RevisionTests(unittest.TestCase):
    def client(self, name, role="admin", allow="0"):
        with patch.dict(os.environ, POLICY_APP=name, POLICY_ALLOW_BLOCKS=allow):
            app = create_app()
        client = app.test_client()
        session = client.post("/auth/login", json=dict(username=role, password=os.environ[role.upper()+"_PASSWORD"]))
        client.environ_base["HTTP_AUTHORIZATION"] = "Bearer " + session.json["token"]
        return client

    def test_lifecycle(self):
        c = self.client("blog", allow="1")
        with c.application.app_context():
            previous = AuditEvent.query.filter_by(action="api.policies", status=201).count()
        old = dict(base=0, document=DOC, mode="known_routes")
        preview = c.post("/api/policies?preview=1", json=old).json
        self.assertEqual(preview["changes"][0]["route"], "GET /articles")
        self.assertEqual(c.get("/api/policies").json["version"], 0)
        self.assertEqual(c.post("/api/policies", json=old).status_code, 201)
        self.assertEqual(c.post("/api/policies", json=old).status_code, 409)
        # Use the same application with a fresh visitor session. An operator's
        # random bearer token can match a rule and must never reach the target.
        visitor = c.application.test_client()
        with patch("api.proxy._forward_request", return_value="ok") as forward:
            self.assertEqual(visitor.get("/articles?page=last").status_code, 403)
            forward.assert_not_called()
            self.assertEqual(visitor.get("/new").status_code, 200)
            self.assertEqual(forward.call_args.args[-1], "MONITOR")
        self.assertEqual(c.post("/api/policies", json=dict(base=1, restore=0)).json["version"], 2)
        self.assertIsNone(c.get("/api/policies").json["routes"])
        self.assertEqual(c.post("/api/policies", json=dict(base=2, restore=1)).json["version"], 3)
        self.assertEqual(c.get("/api/policies").json["routes"], json.loads(DOC))
        with c.application.app_context():
            self.assertEqual(AuditEvent.query.filter_by(action="api.policies", status=201).count(), previous + 3)
        isolated = self.client("shop")
        self.assertEqual(isolated.get("/api/policies", headers={"Host": "blog"}).json["version"], 0)
        self.assertEqual(isolated.post("/api/policies", json=old).status_code, 400)
        self.assertEqual(self.client("blog").get("/readyz").status_code, 503)

    def test_boundaries(self):
        self.assertFalse(self.client("").get("/api/policies").json["enabled"])
        viewer = self.client("private", "viewer")
        self.assertEqual(viewer.get("/api/policies").status_code, 403)
        self.assertEqual(viewer.post("/api/policies", json={}).status_code, 403)
        c = self.client("private")
        for raw in ("[]", "{}", " "*65537, DOC.replace("GET", "bad"),
                    DOC.replace('"limits":', '"limits":{}, "limits":')):
            data = dict(base=0, document=raw, mode="monitor")
            self.assertEqual(c.post("/api/policies", json=data).status_code, 400)
        self.assertEqual(c.post("/api/policies", json=dict(base=0, document=DOC, mode="monitor")).status_code, 201)
        self.assertEqual(c.get("/api/policies?version=2").status_code, 404)
        with self.assertRaises(RuntimeError):
            self.client("invalid name")


if __name__ == "__main__":
    unittest.main()
