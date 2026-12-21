"""Check scoring and explicit opt-in route contracts with benign inputs."""
import os
import unittest
from unittest.mock import Mock, patch

from core import engine, profile


class ProfileTests(unittest.TestCase):
    def setUp(self):
        self.routes = profile.learn([{"url": "/items?page=512"}] * 50)

    def test_rule_floor(self):
        rule = Mock(id="fixture", attack_type="test", severity="HIGH", description="example")
        rule.name = "fixture"
        rule.pattern.search.return_value = True
        model = Mock()
        model.predict.return_value = {"attack_probability": 0.01}
        with patch.multiple(engine, RULES=[rule], ML_AVAILABLE=True, _ensemble=model, DRIFT_AVAILABLE=False):
            self.assertTrue(engine.analyze({"url": "/items"})["blocked"])

    def test_incomplete_inventory(self):
        policy = self.routes, "known_routes"
        with patch.object(engine, "ML_AVAILABLE", False):
            for path, expected in (("/new-post", "MONITOR"), ("/items?page=next", "BLOCK"),
                                   ("/items?page=1", "ALLOW"), ("/items?size=s", "BLOCK")):
                self.assertEqual(engine.analyze({"url": path}, route_policy=policy)["verdict"], expected)
            rule = Mock(id="fixture", attack_type="test", severity="HIGH", description="test")
            with patch.object(engine, "RULES", [rule]):
                self.assertTrue(engine.analyze({"url": "/new-post"}, route_policy=policy)["blocked"])
        with patch.dict(os.environ, ROUTE_PROFILE="", PROFILE_MODE="known_routes"):
            with self.assertRaises(ValueError):
                profile.configured()

    def test_shapes(self):
        for url, reason in [("/items?page=11", None), ("/items?page=next", "TYPE"),
                            ("/items?page=1&page=2", "MULTIPLICITY"), ("/other", "ROUTE"),
                            ("/items?size=s", "FIELD"), ("/items?" + "page=1&" * 130, "FIELD_COUNT")]:
            self.assertEqual(profile.deviation(self.routes, {"url": url}), reason)

    def test_modes(self):
        req = {"url": "/items?page=next"}
        with patch.object(engine, "ML_AVAILABLE", False):
            self.assertEqual(engine.analyze(req)["verdict"], "ALLOW")
            for mode, verdict in (("monitor", "MONITOR"), ("block", "BLOCK")):
                result = engine.analyze(req, route_policy=(self.routes, mode))
                self.assertEqual(result["verdict"], verdict)
                self.assertEqual(result["matched_rules"][-1]["id"], "PROFILE_TYPE")

    def test_form_fields_separate(self):
        req = {"method": "POST", "url": "/items", "body": "category=history",
               "headers": {"Content-Type": "application/x-www-form-urlencoded; charset=utf-8"}}
        routes = profile.learn([req])
        self.assertNotIn("history", str(routes))
        self.assertIsNone(profile.deviation(routes, req))
        self.assertEqual(profile.deviation(routes, dict(req, url="/items?category=history")), "FIELD")

    def test_missing_profile_stops_enforcement(self):
        with patch.dict(os.environ, ROUTE_PROFILE="", PROFILE_MODE="block"):
            with self.assertRaises(ValueError):
                profile.configured()


if __name__ == "__main__":
    unittest.main()
