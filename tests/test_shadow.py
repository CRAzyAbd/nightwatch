"""Proxy behavior under a controlled, inert engine verdict."""
import os
import unittest
from unittest.mock import patch

from app import create_app
from storage.db import get_recent_logs
from api.operations import REGISTRY

DECISION = dict(verdict="BLOCK", blocked=True, risk_score=1.0,
                matched_rules=[dict(id="fixture", attack_type="fixture", severity="CRITICAL")])


class ShadowTests(unittest.TestCase):
    def test_reject_invalid(self):
        with patch.dict(os.environ, WAF_MODE="observe"):
            with self.assertRaises(RuntimeError):
                create_app()

    def test_shadow(self):
        with patch.dict(os.environ, WAF_MODE="shadow", MAX_BODY_BYTES="40"):
            app = create_app()
        client = app.test_client()
        metric = lambda: REGISTRY.get_sample_value("nightwatch_shadow_total", {"verdict": "BLOCK"}) or 0
        before = metric()
        with patch("api.proxy.analyze", return_value=DECISION), patch("api.proxy.block_ip") as ban, \
                patch("api.proxy._forward_request", return_value="ok") as forward:
            self.assertEqual(client.get("/catalog?private=42").status_code, 200)
            forward.assert_called_once_with("127.0.0.1", "MONITOR")
            ban.assert_not_called()
            self.assertEqual(metric(), before + 1)
            with app.app_context():
                row = get_recent_logs(1)[0]
                self.assertEqual((row["verdict"], row["shadow_verdict"]), ("MONITOR", "BLOCK"))
                self.assertEqual(row["rules_fired"], ["fixture"])
                self.assertEqual(row["url"], "/catalog")
            self.assertEqual(client.post("/catalog", data="a"*41).status_code, 413)
            for source in ("manual", "rate"):
                with patch("api.proxy.check_ip", return_value=dict(is_blocked=True, source=source)):
                    self.assertEqual(client.get("/catalog").status_code, 403)
            self.assertEqual(forward.call_count, 1)
            self.assertEqual(metric(), before + 1)
            self.assertEqual(client.get("/api/dashboard/data").status_code, 401)

    def test_enforcement_is_default(self):
        app = create_app()
        with patch("api.proxy.analyze", return_value=DECISION), patch("api.proxy.block_ip") as ban, \
                patch("api.proxy._forward_request") as forward:
            self.assertEqual(app.test_client().get("/catalog", headers={"WAF-Mode": "shadow"}).status_code, 403)
            ban.assert_called_once()
            forward.assert_not_called()
            with app.app_context():
                self.assertIsNone(get_recent_logs(1)[0]["shadow_verdict"])


if __name__ == "__main__":
    unittest.main()
