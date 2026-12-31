"""Check scoring and explicit opt-in route contracts with benign inputs."""
import json
import os
import re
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

    def test_read_only_is_explicit_and_exact(self):
        spec = dict(limits={}, numeric=[], read_only=True)
        routes = profile.parse(json.dumps({"GET /site.css": spec}))
        for method in profile.WRITE_METHODS:
            req = dict(method=method, url="/site.css?ver=1")
            self.assertEqual(profile.deviation(routes, req), "READ_ONLY")
            for mode in profile.MODES:
                result = engine.analyze(req, route_policy=(routes, mode))
                self.assertEqual(result["blocked"], mode != "monitor")
                self.assertEqual(result["matched_rules"][-1]["id"], "PROFILE_READ_ONLY")
        self.assertIsNone(profile.deviation(routes, dict(url="/site.css")))
        self.assertEqual(profile.deviation(routes, dict(url="/site.css?other=1")), "FIELD")
        for method, path in (("OPTIONS", "/site.css"), ("HEAD", "/site.css"),
                             ("POST", "/site.css/other"), ("PUT", "/other.css")):
            self.assertEqual(profile.deviation(routes, dict(method=method, url=path)), "ROUTE")
        for value in (False, 1, "true", None):
            with self.assertRaises(ValueError):
                profile.parse(json.dumps({"GET /": dict(spec, read_only=value)}))
        plain = dict(limits={}, numeric=[])
        for invalid in ({"POST /a": spec}, {"@GET /{id}": spec},
                        {"GET /a": spec, "DELETE /a": plain},
                        {"GET /a/2": spec, "@PATCH /a/{id}": plain}):
            with self.assertRaises(ValueError):
                profile.parse(json.dumps(invalid))

    def test_reviewed_resource_flags(self):
        spec = {"limits": {"query.page": 1}, "numeric": ["query.page"], "review_bare_flag": True}
        routes = profile.parse(json.dumps({"GET /catalog": spec}))
        policy = routes, "known_routes"
        req = {"url": "/catalog?preview"}
        with patch.object(engine, "ML_AVAILABLE", False):
            result = engine.analyze(req, route_policy=policy)
            self.assertEqual(result["verdict"], "MONITOR")
            self.assertEqual(result["matched_rules"][-1]["id"], "PROFILE_BARE_FLAG")
            self.assertTrue(engine.analyze(req, route_policy=(routes, "block"))["blocked"])
            for query in ("preview=", "preview=true", "preview&page=3", "%70review",
                          "preview&preview", "page", "x"*33, "page=wrong"):
                self.assertTrue(engine.analyze({"url": "/catalog?" + query}, route_policy=policy)["blocked"])
            self.assertTrue(engine.analyze(dict(req, body="data"), route_policy=policy)["blocked"])
            rule = Mock(id="fixture", attack_type="test", severity="HIGH", description="test")
            with patch.object(engine, "RULES", [rule]):
                rule.pattern = re.compile("preview")
                decision = engine.analyze(req, route_policy=policy)
                self.assertTrue(decision["blocked"])
                self.assertEqual(decision["matched_rules"][0]["location"], "query")
        for route in ("POST /catalog", "GET /", "@GET /catalog/{id}"):
            with self.assertRaises(ValueError):
                profile.parse(json.dumps({route: spec}))
        for bad in (False, "true", 1):
            with self.assertRaises(ValueError):
                profile.parse(json.dumps({"GET /catalog": dict(spec, review_bare_flag=bad)}))

    def test_reviewed_wordpress_rsd(self):
        route = "GET /blog/xmlrpc.php"
        spec = dict(limits={}, numeric=[], review_rsd=True)
        policy = profile.parse(json.dumps({route: spec})), "known_routes"
        req = {"url": "/blog/xmlrpc.php?rsd"}
        self.assertEqual(engine.analyze(req, route_policy=policy)["verdict"], "MONITOR")
        self.assertTrue(engine.analyze(req, route_policy=(policy[0], "block"))["blocked"])
        for query in ("rsd=", "rsd&page=1", "%72sd", "RSD"):
            self.assertTrue(engine.analyze({"url": "/blog/xmlrpc.php?" + query}, route_policy=policy)["blocked"])
        self.assertTrue(engine.analyze(dict(req, body="data"), route_policy=policy)["blocked"])
        for key in ("GET /", "POST /blog/xmlrpc.php", "GET /{name}/xmlrpc.php"):
            with self.assertRaises(ValueError):
                profile.parse(json.dumps({key: spec}))
        with self.assertRaises(ValueError):
            profile.parse(json.dumps({route: dict(spec, read_only=True)}))

    def test_reviewed_empty_comment(self):
        spec = dict(limits={}, numeric=[], review_empty_comment=True)
        routes = profile.parse(json.dumps({"GET /wp-comments-post.php": spec}))
        url = "/wp-comments-post.php?comment=&comment_parent=0&comment_post_ID=12&submit=Post+Comment"
        policy = routes, "known_routes"
        result = engine.analyze({"url": url}, route_policy=policy)
        self.assertEqual(result["verdict"], "MONITOR")
        self.assertEqual(result["matched_rules"][-1]["id"], "PROFILE_EMPTY_COMMENT")
        self.assertTrue(engine.analyze({"url": url}, route_policy=(routes, "block"))["blocked"])
        for req in ({"url": url, "body": "text"}, {"url": url + "&comment="},
                    {"url": url.replace("comment=", "comment=text")},
                    {"url": url, "headers": {"X-Test": "<script>demo</script>"}}):
            self.assertTrue(engine.analyze(req, route_policy=policy)["blocked"])
        with self.assertRaises(ValueError):
            profile.parse(json.dumps({"GET /other": spec}))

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

    def test_required_form_is_an_explicit_draft(self):
        row = {"method": "POST", "url": "/contact", "body": "name=Ada&color=blue",
               "headers": {"Content-Type": "application/x-www-form-urlencoded; charset=UTF-8"}}
        shorter = dict(row, body="name=")
        key = "POST /contact"
        self.assertNotIn("required_form", profile.learn([row] * 35, structured=True)[key])
        self.assertNotIn("required_form", profile.learn([row] * 29, required_forms=True)[key])
        routes = profile.learn([row] * 29 + [shorter], structured=True, required_forms=True)
        self.assertEqual(routes[key]["required_form"], ["form.name"])
        self.assertNotIn("Ada", str(routes))
        self.assertEqual(profile.parse(json.dumps(routes)), routes)
        self.assertIsNone(profile.deviation(routes, shorter))
        missing = dict(row, body="color=green")
        self.assertEqual(profile.deviation(routes, missing), "FORM_REQUIRED")
        with patch.object(engine, "ML_AVAILABLE", False):
            for mode, expected in (("monitor", "MONITOR"), ("known_routes", "BLOCK"), ("block", "BLOCK")):
                result = engine.analyze(missing, route_policy=(routes, mode))
                self.assertEqual(result["verdict"], expected)
                self.assertEqual(result["matched_rules"][-1]["id"], "PROFILE_FORM_REQUIRED")
        for bad in (None, ["form.missing"], ["query.name"], ["form.name"]*2, [], [1]):
            routes[key]["required_form"] = bad
            with self.assertRaises(ValueError):
                profile.parse(json.dumps(routes))

    def test_missing_profile_stops_enforcement(self):
        with patch.dict(os.environ, ROUTE_PROFILE="", PROFILE_MODE="block"):
            with self.assertRaises(ValueError):
                profile.configured()


if __name__ == "__main__":
    unittest.main()
