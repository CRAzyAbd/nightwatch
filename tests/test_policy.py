"""Regression checks for scoring, dashboard data and local configuration."""
import os
import unittest
from unittest.mock import Mock, patch

from app import create_app
from core import engine


class PolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = create_app()
        cls.client = cls.app.test_client()
        credentials = {"username": "admin", "password": os.environ["ADMIN_PASSWORD"]}
        session = cls.client.post("/auth/login", json=credentials)
        cls.headers = {"Authorization": "Bearer " + session.get_json()["token"]}

    def test_health_is_public(self):
        self.assertEqual(self.client.get("/api/health").status_code, 200)

    def test_management_requires_login(self):
        for rule in self.app.url_map.iter_rules():
            if not rule.endpoint.startswith("api.") or rule.endpoint == "api.health":
                continue
            path = rule.rule.replace("<ip>", "192.0.2.1").replace("<int:case_id>", "1")
            with self.subTest(path=path):
                method = "GET" if "GET" in rule.methods else "POST"
                self.assertEqual(self.client.open(path, method=method).status_code, 401)

    def test_invalid_input(self):
        for data in (["request"], {"body": 1}, {"headers": []}, {"headers": {"X": None}}, {"ip": "invalid"}):
            with self.subTest(data=data):
                response = self.client.post("/api/analyze", json=data, headers=self.headers)
                self.assertEqual(response.status_code, 400)

    def test_login_rejects_invalid_shapes(self):
        for data in (["login"], {"username": [], "password": 1}):
            self.assertEqual(self.client.post("/auth/login", json=data).status_code, 400)

    def test_missing_secret_stops_startup(self):
        with patch.dict(os.environ, JWT_SECRET_KEY=""):
            with self.assertRaisesRegex(RuntimeError, "JWT_SECRET_KEY"):
                create_app()

    def test_review_is_advisory_and_logged(self):
        model = Mock()
        model.predict.return_value = {"attack_probability": 0.85, "agreement": "majority_attack"}
        with patch.multiple(engine, ML_AVAILABLE=True, _ensemble=model, DRIFT_AVAILABLE=False):
            response = self.client.post("/api/analyze", json={"url": "/books"}, headers=self.headers)
        result = response.get_json()
        self.assertTrue(result["ml_review"])
        self.assertEqual(result["verdict"], "ALLOW")
        self.assertEqual(result["scoring_mode"], "hybrid")
        dash = self.client.get("/api/dashboard/data", headers=self.headers)
        self.assertTrue(dash.get_json()["recent_logs"][0]["ml_review"])
        self.assertIn("no-store", dash.headers["Cache-Control"])

    def test_review_boundaries(self):
        self.assertFalse(engine.needs_ml_review([], 0.8499))
        self.assertFalse(engine.needs_ml_review(["rule"], 1.0))
        self.assertFalse(engine.needs_ml_review([], None))

    def test_failed_inference_preserves_rule_score(self):
        rule = Mock(id="test", attack_type="test", severity="HIGH", description="fixture")
        rule.name = "fixture"
        rule.pattern.search.return_value = True
        model = Mock()
        model.predict.side_effect = RuntimeError("offline")
        with patch.multiple(engine, ML_AVAILABLE=True, _ensemble=model, RULES=[rule]):
            with self.assertLogs(engine.logger, level="ERROR"):
                result = engine.analyze({"url": "/books"})
        self.assertEqual(result["scoring_mode"], "rules_only")
        self.assertEqual(result["risk_score"], engine.SEVERITY_SCORE["HIGH"])
        self.assertEqual(result["verdict"], "BLOCK")

    def test_browser_accept_ranges(self):
        for accept in ("*/*", "text/html, image/*, */*;q=0.8"):
            with self.subTest(accept=accept):
                result = engine.analyze({"url": "/books", "headers": {"Accept": accept}})
                self.assertEqual(result["verdict"], "ALLOW")
                self.assertFalse(result["matched_rules"])

    def test_restart_preserves_active_blocks_and_expiry(self):
        from core.threat_intel import get_blocked_ips
        from storage.db import db_block_ip, db_unblock_ip

        with self.app.app_context():
            db_block_ip("192.0.2.19", ttl_minutes=5)
            db_block_ip("192.0.2.20", ttl_minutes=-1)
            db_block_ip("192.0.2.21")
        with create_app().app_context():
            blocks = {row["ip"]: row for row in get_blocked_ips()}
        self.assertFalse(blocks["192.0.2.19"]["permanent"])
        self.assertNotIn("192.0.2.20", blocks)
        self.assertTrue(blocks["192.0.2.21"]["permanent"])
        with self.app.app_context():
            for ip in ("192.0.2.19", "192.0.2.21"):
                db_unblock_ip(ip)
        with create_app().app_context():
            self.assertFalse(get_blocked_ips())

    def test_runtime_mode(self):
        if os.getenv("EXPECT_ML") is not None:
            self.assertEqual(engine.ML_AVAILABLE, os.environ["EXPECT_ML"] == "1")
        result = engine.analyze({"url": "/books"})
        self.assertEqual(result["scoring_mode"], "hybrid" if engine.ML_AVAILABLE else "rules_only")


if __name__ == "__main__":
    unittest.main()
