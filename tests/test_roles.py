"""Server-side permissions and token lifecycle."""
import os
import unittest
from unittest.mock import patch

from redis.exceptions import ConnectionError
from app import create_app


class RoleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = create_app().test_client()

    def login(self, role="viewer"):
        response = self.client.post("/auth/login", json={
            "username": role, "password": os.environ[role.upper() + "_PASSWORD"]})
        self.assertEqual(response.get_json()["role"], role)
        return {"Authorization": "Bearer " + response.get_json()["token"]}

    def test_viewer_access(self):
        headers = self.login()
        for path in ("dashboard/data", "logs", "rules", "stats", "blocklist"):
            self.assertEqual(self.client.get("/api/" + path, headers=headers).status_code, 200)
        for path in ("analyze", "playground", "blocklist/add", "blocklist/remove"):
            self.assertEqual(self.client.post("/api/" + path, headers=headers).status_code, 403)
        self.assertEqual(self.client.get("/api/threat/check/192.0.2.1", headers=headers).status_code, 403)

    def test_playground_isolated(self):
        headers = self.login("admin")
        with patch("api.routes.log_request") as log, patch("core.engine._drift_detector") as drift:
            result = self.client.post("/api/playground", headers=headers, json={"url": "/catalog"})
            self.assertEqual(result.status_code, 200)
            self.assertIn("elapsed_ms", result.json)
            self.assertNotIn("features", result.json)
            self.assertTrue(result.json["explanation"])
            matched = self.client.post("/api/playground", headers=headers, json={"body": "<script>example</script>"})
            self.assertTrue(matched.json["matched_rules"][0]["guidance"])
            self.assertEqual(matched.json["decision_source"], "rule")
            detail = matched.json["decision_details"]
            self.assertEqual(detail["final"], "BLOCK")
            self.assertEqual(detail["without_model"], "BLOCK")
            self.assertTrue(detail["independent_blockers"])
            self.assertNotIn("example", str(detail))
            log.assert_not_called()
            drift.record.assert_not_called()
            self.client.post("/api/analyze", headers=headers, json={"url": "/catalog"})
            log.assert_called_once()

    def test_logout_invalidates_existing_tokens(self):
        for role in ("admin", "viewer"):
            headers = self.login(role)
            self.assertEqual(self.client.post("/auth/logout", headers=headers).status_code, 200)
            self.assertEqual(self.client.get("/api/stats", headers=headers).status_code, 401)
            self.assertFalse(self.client.get("/auth/status", headers=headers).json["authenticated"])

    def test_refresh_rotates_without_escalation(self):
        old = self.login()
        result = self.client.post("/auth/refresh", headers=old)
        fresh = {"Authorization": "Bearer " + result.json["token"]}
        self.assertEqual(self.client.post("/auth/refresh", headers=old).status_code, 401)
        self.assertEqual(self.client.get("/api/logs", headers=fresh).status_code, 200)
        self.assertEqual(self.client.post("/api/analyze", headers=fresh).status_code, 403)

    def test_session_store_outage(self):
        headers = self.login("admin")
        with patch("core.sessions.backend", side_effect=ConnectionError()):
            self.assertEqual(self.client.get("/api/logs", headers=headers).status_code, 503)


if __name__ == "__main__":
    unittest.main()
