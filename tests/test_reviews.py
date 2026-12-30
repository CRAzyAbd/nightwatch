"""Exercise real proxy outcomes, operator labels and isolation with inert requests."""
import json
import os
import unittest
from unittest.mock import patch

from app import create_app
from core import engine
from api.audit import AuditEvent
from storage.db import Feedback

PROFILE = json.dumps({"GET /posts": {"limits": {"query.page": 1}, "numeric": ["query.page"]}})


def client(name, role="admin", mode="shadow"):
    with patch.dict(os.environ, POLICY_APP=name, POLICY_ALLOW_BLOCKS="1", WAF_MODE=mode):
        c = create_app().test_client()
    res = c.post("/auth/login", json=dict(username=role, password=os.environ[role.upper() + "_PASSWORD"]))
    c.environ_base["HTTP_AUTHORIZATION"] = "Bearer " + res.json["token"]
    return c


def publish(c, base=0):
    res = c.post("/api/policies", json=dict(base=base, mode="known_routes", document=PROFILE))
    if res.status_code != 201:
        raise AssertionError("Could not set up fixture policy")


def visit(c):
    with patch("api.proxy._forward_request", return_value="ok"):
        # Keep the operator bearer token out of simulated visitor traffic.
        return c.application.test_client().get("/posts?page=last")


class ReviewTests(unittest.TestCase):
    def test_scope_and_corrections(self):
        c = client("blog")
        publish(c)
        with patch.dict(c.environ_base, HTTP_AUTHORIZATION="Bearer fixture--only"), \
                patch("api.proxy.analyze", wraps=engine.analyze) as analyze:
            self.assertEqual(visit(c).status_code, 200)
        self.assertNotIn("Authorization", analyze.call_args.args[0]["headers"])
        data = c.get("/api/reviews").json
        self.assertNotIn("last", str(data))
        self.assertEqual(data["rules"]["PROFILE_TYPE"]["pending"], 1)
        row = data["items"][0]
        self.assertTrue(row["shadow"])
        self.assertEqual(row["risk"], .7)
        self.assertEqual(row["guidance"][0]["rule"], "PROFILE_TYPE")
        self.assertEqual(row["revision"], 1)
        path = "/api/reviews/" + str(row["id"])
        other = client("store")
        self.assertEqual(other.get("/api/reviews").json["items"], [])
        self.assertEqual(other.post(path, json=dict(base=0, label="benign")).status_code, 404)
        viewer = client("blog", "viewer")
        self.assertEqual(viewer.get("/api/reviews").status_code, 403)
        self.assertEqual(viewer.post(path, json={}).status_code, 403)
        for body in (dict(label="allow", base=0), dict(label="benign", base=True), {}):
            self.assertEqual(c.post(path, json=body).status_code, 400)
        self.assertEqual(c.post(path, json=dict(label="benign", base=0)).status_code, 201)
        self.assertEqual(c.post(path, json=dict(label="malicious", base=0)).status_code, 409)
        self.assertEqual(c.post(path, json=dict(label="uncertain", base=1)).status_code, 201)
        self.assertEqual(c.get("/api/reviews").json["labels"], {"uncertain": 1})
        with c.application.app_context():
            self.assertEqual(Feedback.query.filter_by(case_id=row["id"]).count(), 2)
            self.assertGreaterEqual(AuditEvent.query.filter_by(action="api.feedback", status=201).count(), 2)

    def test_advice_is_scoped_and_never_published(self):
        c = client("weekly")
        publish(c)
        url = "/api/reviews/recommendations"
        self.assertEqual(client("weekly", "viewer").get(url).status_code, 403)
        for _ in range(3):
            visit(c)
        rows = c.get("/api/reviews").json["items"]
        for row in rows:
            self.assertEqual(c.get(url).json["suggestions"], [])
            c.post(f"/api/reviews/{row['id']}", json=dict(base=0, label="benign"))
        advice = c.get(url).json
        self.assertEqual(advice["suggestions"][0]["cases"], 3)
        self.assertEqual(advice["suggestions"][0]["rule"], "PROFILE_TYPE")
        self.assertEqual(c.get("/api/policies").json["version"], 1)
        path = f"/api/reviews/{rows[0]['id']}"
        c.post(path, json=dict(base=1, label="malicious"))
        self.assertEqual(c.get(url).json["suggestions"], [])
        c.post(path, json=dict(base=2, label="benign"))
        publish(c, base=1)
        self.assertEqual(c.get(url).json["considered"], 0)
        self.assertEqual(c.get(url).json["suggestions"], [])

    def test_daily_history_and_drilldown(self):
        from datetime import datetime, timezone, timedelta
        from storage.db import RequestLog, db
        c = client("archive")
        publish(c)
        for _ in range(3):
            visit(c)
        url = "/api/reviews/history"
        self.assertEqual(client("archive", "viewer").get(url).status_code, 403)
        self.assertEqual(c.get(url + "?days=1").status_code, 400)
        self.assertEqual(c.get("/api/reviews?day=bad").status_code, 400)
        rows = c.get("/api/reviews").json["items"]
        for version, label in enumerate(("malicious", "benign")):
            c.post("/api/reviews/" + str(rows[0]["id"]), json=dict(base=version, label=label))
        with c.application.app_context():
            for row, age in zip(rows, (1, 10, 31)):
                db.session.get(RequestLog, row["id"]).timestamp = datetime.now(timezone.utc) - timedelta(days=age)
            db.session.commit()
        week = c.get(url).json["days"]
        self.assertEqual(len(week), 7)
        self.assertEqual(week[-2]["benign"], 1)
        self.assertEqual(week[-2]["malicious"], 0)
        self.assertEqual(sum(d["would_block"] for d in week), 1)
        self.assertEqual(sum(d["would_block"] for d in c.get(url+"?days=30").json["days"]), 2)
        selected = c.get("/api/reviews?day=" + week[-2]["day"]).json["items"]
        self.assertEqual([item["id"] for item in selected], [rows[0]["id"]])
        other = client("another").get(url).json["days"]
        self.assertEqual(sum(d["would_block"] for d in other), 0)

    def test_incident_aggregates(self):
        from datetime import datetime, timezone, timedelta
        from storage.db import RequestLog, db
        from api.operations import REGISTRY
        c = client("tickets")
        publish(c)
        for _ in range(3):
            visit(c)
        path = "/api/reviews/report"
        self.assertEqual(client("tickets", "viewer").get(path).status_code, 403)
        rows = c.get("/api/reviews").json["items"]
        before = REGISTRY.get_sample_value("nightwatch_feedback_total", {"label": "benign"})
        for version, label in enumerate(("uncertain", "benign")):
            c.post("/api/reviews/" + str(rows[0]["id"]), json=dict(base=version, label=label))
        self.assertEqual(REGISTRY.get_sample_value("nightwatch_feedback_total", {"label": "benign"}), before+1)
        with c.application.app_context():
            db.session.get(RequestLog, rows[-1]["id"]).timestamp = datetime.now(timezone.utc) - timedelta(days=2)
            db.session.commit()
        report = c.get(path)
        self.assertEqual(report.json["engine_cases"], 2)
        self.assertEqual({r["label"] for r in report.json["groups"]}, {"benign", "pending"})
        self.assertTrue(all(r["decision"] == "would_block" for r in report.json["groups"]))
        self.assertNotIn(b"posts", report.data)
        self.assertNotIn(b"admin", report.data)
        self.assertEqual(client("unrelated").get(path).json["groups"], [])

    def test_enforced_and_paging(self):
        c = client("journal", mode="enforce")
        publish(c)
        self.assertEqual(visit(c).status_code, 403)
        first = c.get("/api/reviews").json["items"][0]
        self.assertFalse(first["shadow"])
        c.post(f"/api/reviews/{first['id']}", json=dict(base=0, label="benign"))
        self.assertEqual(visit(c).status_code, 403)
        with patch("api.reviews.WINDOW", 1):
            page = c.get("/api/reviews").json
            older = c.get("/api/reviews?before=" + str(page["before"])).json
            self.assertEqual(older["items"][0]["id"], first["id"])
        self.assertEqual(c.get("/api/reviews?before=bad").status_code, 400)


if __name__ == "__main__":
    unittest.main()
