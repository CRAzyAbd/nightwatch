"""Benign editorial regression fixtures and boundaries."""
import json
import os
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from benchmark import wordpress_shadow as shadow

from core import engine, wordpress


def post(content, **other):
    return dict(url="/?rest_route=/wp/v2/posts/12", method="POST",
                headers={"Content-Type": "application/json; charset=UTF-8"},
                body=json.dumps(dict(content=content, **other)))


class SoakTests(unittest.TestCase):
    def test_logs_must_cover_the_whole_run(self):
        row = dict(method="GET", url="/", verdict="ALLOW", shadow_verdict="ALLOW")
        logs = [dict(row, id=i) for i in range(900, 0, -1)]
        ok = SimpleNamespace(status_code=200, request=SimpleNamespace(method="GET"),
                             headers={"X-Nightwatch-Verdict": "ALLOW"}, content=b"Bookshop")
        with (patch.dict(os.environ, EDITOR_PASSWORD=""),
              patch.object(shadow, "visitors", return_value=[("home", "/", None)]),
              patch.object(shadow.requests, "Session") as sessions,
              patch.object(shadow, "sleep")):
            sessions.return_value.__enter__.return_value.request.return_value = ok
            result = shadow.soak("http://fixture.invalid", lambda: logs, 0)
            self.assertEqual(result["verified_logs"], 900)
            self.assertEqual(result["decisions"]["ALLOW"], 900)
            logs[50]["shadow_verdict"] = "BLOCK"
            with self.assertRaisesRegex(RuntimeError, "decision"):
                shadow.soak("http://fixture.invalid", lambda: logs, 0)
            with self.assertRaisesRegex(RuntimeError, "count"):
                shadow.soak("http://fixture.invalid", lambda: logs[1:], 0)


class EditorTests(unittest.TestCase):
    text = "<!-- wp:paragraph -->\n<p>New arrivals</p>\n<!-- /wp:paragraph -->"

    def test_explicit_setting(self):
        req = post(self.text)
        with patch.object(engine, "ML_AVAILABLE", False):
            self.assertTrue(engine.analyze(req)["blocked"])
            with patch.dict(os.environ, WORDPRESS_BLOCKS="1"):
                for path in (req["url"], "/wp-json/wp/v2/posts"):
                    self.assertEqual(engine.analyze(dict(req, url=path))["verdict"], "ALLOW")
                self.assertIn(wordpress.START, req["body"])

    def test_other_content_still_checked(self):
        with patch.dict(os.environ, WORDPRESS_BLOCKS="1"), patch.object(engine, "ML_AVAILABLE", False):
            for req in (post(self.text, title="Item #5"),
                        post(self.text.replace("New arrivals", "Item #5")),
                        dict(post(self.text), headers={"Content-Type": "application/json", "X-Note": "#5"})):
                self.assertIn("NW-SQL-003", [r["id"] for r in engine.analyze(req)["matched_rules"]])

    def test_scope(self):
        record = post(self.text)
        for req in (dict(record, method="GET"), dict(record, url="/news"), dict(record, headers={}),
                    dict(record, body=record["body"][:-1]), post(self.text + self.text),
                    post(self.text.replace(wordpress.END, "")), post("hi", title=self.text),
                    dict(record, body='{"content":"hi",' + record["body"][1:])):
            self.assertIsNone(wordpress.comment_body(req))


if __name__ == "__main__":
    unittest.main()
