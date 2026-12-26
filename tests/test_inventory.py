import json
import unittest

from api.policies import candidate
from core import engine, profile

NORMAL = {"limits": {"query.page": 1}, "numeric": ["query.page"]}
CLOSED = {"closed": True}


class InventoryTests(unittest.TestCase):
    def test_method_and_segment_scope(self):
        document = {"!GET /catalog/api": CLOSED, "GET /catalog/api/items": NORMAL,
                    "@GET /catalog/api/items/{id}": NORMAL}
        routes = profile.parse(candidate(json.dumps(document)))
        for path in ("/catalog/api", "/catalog/api/", "/catalog/api/other?x=1"):
            request = {"url": path}
            self.assertEqual(profile.deviation(routes, request), "UNLISTED")
            self.assertEqual(profile.deviation(routes, dict(request, method="POST")), "ROUTE")
            for mode, blocked in (("monitor", False), ("known_routes", True), ("block", True)):
                result = engine.analyze(request, route_policy=(routes, mode))
                self.assertEqual(result["blocked"], blocked)
                self.assertEqual(result["matched_rules"][-1]["id"], "PROFILE_UNLISTED")
        for path in ("/catalog/api2", "/other", "/catalog"):
            self.assertEqual(profile.deviation(routes, {"url": path}), "ROUTE")
        self.assertIsNone(profile.deviation(routes, {"url": "/catalog/api/items/42?page=1"}))
        self.assertEqual(profile.deviation(routes, {"url": "/catalog/api/items?page=last"}), "TYPE")

    def test_no_implicit_or_unbounded_closure(self):
        for key in ("!GET /", "!GET /missing", "!POST /catalog", "!GET /catalog/", "!GET /{id}",
                    "!GET /a/../catalog", "!GET /*", "!ANY /catalog"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                profile.parse(json.dumps({key: CLOSED, "GET /catalog/items": NORMAL}))
        for invalid in ({"closed": 1}, {}, {"closed": False}, {"closed": True, "limits": {}}):
            with self.assertRaises(ValueError):
                candidate(json.dumps({"!GET /catalog": invalid, "GET /catalog/items": NORMAL}))
        self.assertFalse(profile.enforces("known_routes", "ROUTE"))


if __name__ == "__main__":
    unittest.main()
