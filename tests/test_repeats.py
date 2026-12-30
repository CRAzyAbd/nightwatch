from concurrent.futures import ThreadPoolExecutor
import os
import unittest
from unittest.mock import patch

from api.operations import REGISTRY
from app import create_app
from core.repeats import RepeatWindow


class RepeatTests(unittest.TestCase):
    def test_window_boundaries_and_capacity(self):
        counter = RepeatWindow(2, capacity=2)
        def observe(path="/a", rev=1):
            return counter.observe(rev, "GET", path, "", "")
        with patch("core.repeats.monotonic", side_effect=[0, 1, 59, 61, 62, 63, 64]):
            self.assertEqual([observe() for _ in range(4)], [False, False, True, False])
            self.assertFalse(observe(rev=2))
            self.assertFalse(observe(path="/b"))
            self.assertFalse(observe())
        self.assertEqual(len(counter._buckets), 2)

    def test_concurrency_and_field_boundaries(self):
        counter = RepeatWindow(5)
        with ThreadPoolExecutor(6) as pool:
            results = pool.map(lambda _: counter.observe(1, "POST", "/a", "bc", ""), range(80))
            self.assertEqual(sum(results), 75)
        self.assertFalse(counter.observe(1, "POST", "/ab", "c", ""))
        self.assertFalse(counter.observe(1, "POST", "/a", "bc", "text/plain"))

    def test_exact_route_burst_signals_only_in_shadow(self):
        from core import profile
        import json
        spec = dict(limits={}, numeric=[], shadow_burst_limit=3)
        routes = profile.parse(json.dumps({"GET /catalog": spec}))
        for invalid in (True, 2, 301):
            with self.assertRaises(ValueError):
                profile.parse(json.dumps({"GET /catalog": dict(spec, shadow_burst_limit=invalid)}))
        with patch.dict(os.environ, WAF_MODE="shadow"):
            app = create_app()
        client = app.test_client()
        with (patch("core.profile.configured", return_value=(routes, "known_routes")),
              patch("api.proxy._forward_request", return_value="ok"),
              patch("api.proxy.observe_decision") as observe,
              patch("core.repeats.monotonic", side_effect=[0, .1, .2, .3, 1.2])):
            for expected in (False, False, False, True, False):
                self.assertEqual(client.get("/catalog").status_code, 200)
                self.assertEqual(observe.call_args.args[0].get("route_burst", False), expected)
            self.assertEqual(client.get("/other").status_code, 200)
            self.assertFalse(observe.call_args.args[0].get("route_burst"))

    def test_shared_shadow_configuration_and_unavailable_telemetry(self):
        from redis.exceptions import ConnectionError
        from core.repeats import SharedBurstWindow
        with patch.dict(os.environ, SHADOW_BURST_SHARED="1", REDIS_URL="", POLICY_APP=""):
            self.assertNotIn("burst_window", create_app().extensions)
            with patch.dict(os.environ, WAF_MODE="shadow"):
                with self.assertRaises(ValueError):
                    create_app()
                with patch("api.operations.backend") as backend:
                    with self.assertRaises(ValueError):
                        create_app()
                    with patch.dict(os.environ, POLICY_APP="demo"):
                        app = create_app()
                    self.assertIsInstance(app.extensions["burst_window"], SharedBurstWindow)
                    record = backend.return_value.register_script.return_value
                    record.side_effect = [ConnectionError(), -1, 1]
        routes = {"GET /catalog": dict(limits={}, numeric=[], shadow_burst_limit=3)}
        def skipped(reason):
            return REGISTRY.get_sample_value("nightwatch_shadow_burst_skips_total", {"reason": reason})
        initial = [skipped(reason) for reason in ("redis", "capacity")]
        def active():
            from flask import g
            g.policy_revision = 1
            return routes, "known_routes"
        with (patch("api.proxy.active", side_effect=active),
              patch("api.proxy._forward_request", return_value="ok") as forward,
              patch("api.proxy.observe_decision") as observe):
            client = app.test_client()
            for flag in (False, False, True):
                self.assertEqual(client.get("/catalog").status_code, 200)
                forward.assert_called_with("127.0.0.1", "ALLOW")
                self.assertEqual(observe.call_args.args[0].get("route_burst", False), flag)
            self.assertEqual([skipped(k) for k in ("redis", "capacity")], [n+1 for n in initial])
            self.assertEqual(client.get("/catalog?unexpected=1").status_code, 200)
            self.assertEqual(record.call_count, 3)

    def test_only_shadow_forwardable_requests_are_counted(self):
        self.assertNotIn("repeat_window", create_app().extensions)
        with patch.dict(os.environ, SHADOW_REPEAT_LIMIT="1"):
            self.assertNotIn("repeat_window", create_app().extensions)
        with patch.dict(os.environ, SHADOW_REPEAT_LIMIT="301"):
            with self.assertRaises(ValueError):
                create_app()
        with patch.dict(os.environ, WAF_MODE="shadow", SHADOW_REPEAT_LIMIT="1"):
            app = create_app()
        metric = "nightwatch_shadow_repeats_total"
        before = REGISTRY.get_sample_value(metric) or 0
        client = app.test_client()
        with patch("api.proxy._forward_request", return_value="ok") as forward:
            for _ in range(3):
                self.assertEqual(client.get("/catalog?page=1").status_code, 200)
                forward.assert_called_with("127.0.0.1", "ALLOW")
            decision = dict(verdict="BLOCK", blocked=True, risk_score=1.0, matched_rules=[])
            with patch("api.proxy.analyze", return_value=decision):
                self.assertEqual(client.get("/catalog?page=1").status_code, 200)
                forward.assert_called_with("127.0.0.1", "MONITOR")
        self.assertEqual(REGISTRY.get_sample_value(metric), before + 2)


if __name__ == "__main__":
    unittest.main()
