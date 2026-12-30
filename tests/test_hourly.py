import json
import os
import unittest
from unittest.mock import patch

from app import create_app
from benchmark.hourly import draft
from core import profile

ROUTE = "GET /shop"
SPEC = dict(limits={}, numeric=[], shadow_burst_limit=3)
ROWS = [dict(route=ROUTE, day=f"2026-01-{d:02}", hour=12, peak=5, application="store", label="benign")
        for d in range(1, 8)]


class HourlyTests(unittest.TestCase):
    def test_support_and_outlier_resistance(self):
        routes = {ROUTE: SPEC}
        self.assertEqual(draft(routes, "store", ROWS[:-1]), {})
        changed = ROWS[:-1] + [dict(ROWS[-1], peak=3000)]
        self.assertEqual(draft(routes, "store", changed), {ROUTE: {"12": 5}})
        self.assertNotIn("shadow_hourly_limits", SPEC)
        for delta in ({}, dict(label="malicious"), dict(application="demo"), dict(peak=True), dict(hour=24)):
            with self.assertRaises(ValueError):
                draft(routes, "store", ROWS + [dict(ROWS[0], **delta)])

    def test_invalid_profile(self):
        for hours in ({}, {"5": 7}, {"00": True}, {"24": 3}, {"12": 301}, []):
            with self.assertRaises(ValueError):
                profile.parse(json.dumps({ROUTE: dict(SPEC, shadow_hourly_limits=hours)}))
        with self.assertRaises(ValueError):
            profile.parse(json.dumps({ROUTE: dict(limits={}, numeric=[], shadow_hourly_limits={"09": 4})}))

    def test_transition_and_fallback(self):
        limits = draft({ROUTE: SPEC}, "store", ROWS)
        routes = profile.parse(json.dumps({ROUTE: dict(SPEC, shadow_hourly_limits=limits[ROUTE])}))
        with patch.dict(os.environ, WAF_MODE="shadow"):
            client = create_app().test_client()
        with (patch("core.profile.configured", return_value=(routes, "known_routes")),
              patch("api.proxy._forward_request", return_value="ok"),
              patch("api.proxy.observe_decision") as observed,
              patch("core.repeats.monotonic", return_value=1),
              patch("api.proxy.time") as clock):
            for hour, limit in (("11", 3), ("12", 5)):
                clock.strftime.return_value = hour
                for i in range(limit + 1):
                    self.assertEqual(client.get("/shop").status_code, 200)
                    decision = observed.call_args.args[0]
                    self.assertEqual(decision["verdict"], "ALLOW")
                    self.assertEqual(decision.get("route_burst", False), i == limit)


if __name__ == "__main__":
    unittest.main()
