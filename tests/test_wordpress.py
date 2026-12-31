"""Benign editorial regression fixtures and boundaries."""
from base64 import urlsafe_b64encode
import json
import os
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from benchmark import wordpress_shadow as shadow, wordpress_compare
from core import profile

from core import engine, wordpress


def post(content, **other):
    return dict(url="/?rest_route=/wp/v2/posts/12", method="POST",
                headers={"Content-Type": "application/json; charset=UTF-8"},
                body=json.dumps(dict(content=content, **other)))


class ComparisonTests(unittest.TestCase):
    def test_offset_profile_is_local_and_typed(self):
        proposed = wordpress_compare.candidate(shadow.POLICY)
        request = {"url": "/?rest_route=/wp/v2/posts&offset=1", "method": "GET"}
        self.assertEqual(profile.deviation(shadow.POLICY, request), "FIELD")
        self.assertIsNone(profile.deviation(proposed, request))
        for query, reason in (("offset=unknown", "TYPE"), ("offset=0&offset=1", "MULTIPLICITY"),
                              ("unknown=1", "FIELD")):
            self.assertEqual(profile.deviation(proposed, dict(request, url="/?" + query)), reason)
        self.assertNotIn("query.offset", shadow.POLICY["GET /"]["numeric"])

    def test_requires_single_exact_public_selector(self):
        proposed = wordpress_compare.candidate(shadow.POLICY)
        profile.parse(json.dumps(proposed))
        for query, reason in (("offset=1", "QUERY_CONTEXT"),
                              ("rest_route=/wp/v2/pages&offset=1", "QUERY_CONTEXT"),
                              ("rest_route=%2Fwp%2Fv2%2Fposts&offset=1", None),
                              ("rest_route=/wp/v2/posts&rest_route=/wp/v2/posts&offset=1", "MULTIPLICITY"),
                              ("rest_route=/wp/v2/posts&offset=1&extra=x", "FIELD")):
            self.assertEqual(profile.deviation(proposed, {"url": "/?" + query}), reason)
        for rule in ({}, [], {"query.offset": {"query.offset": "1"}},
                     {"query.offset": {"query.rest_route": []}}, {"query.unlisted": {"query.p": "1"}}):
            proposed["GET /"]["query_requires"] = rule
            with self.assertRaises(ValueError):
                profile.parse(json.dumps(proposed))

    def test_plan_keeps_protocol_controls_separate(self):
        cases = list(wordpress_compare.actions())
        self.assertEqual(len(cases), 76)
        self.assertEqual(len({path for kind, path, _ in cases if kind == "offset"}), 12)
        self.assertEqual([c[0] for c in cases[-2:]], ["invalid_number", "missing_field"])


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


class CartTests(unittest.TestCase):
    @patch.object(engine, "ML_AVAILABLE", False)
    def test_comment_rule_only_on_store_cart_signature(self):
        claims = b'{"user_id":"t_fixture","exp":1800000000,"iss":"store-api","iat":1700000000}'
        token = ("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." +
                 urlsafe_b64encode(claims).decode().rstrip("=") + ".--" + "A" * 41)
        req = dict(url="/?rest_route=/wc/store/v1/cart", method="GET", headers={"Cart-Token": token})

        def matches(record):
            return {r["id"] for r in engine.analyze(record)["matched_rules"]}

        self.assertIn("NW-SQL-003", matches(req))
        with patch.dict(os.environ, WOOCOMMERCE_CART_TOKENS="1"):
            self.assertEqual(matches(req), set())
            self.assertEqual(matches(dict(req, method="POST", url="/wp-json/wc/store/v1/cart/add-item")), set())
            for bad in (dict(req, method="POST"), dict(req, url="/news"), dict(req, body="Item #5"),
                        dict(req, headers={"Cart-Token": token, "X-Note": "#5"}),
                        dict(req, headers={"Cart-Token": token, "cart-token": token}),
                        dict(req, headers={"Cart-Token": token.replace(token.split(".")[1], "YQ")}),
                        dict(req, headers={"Cart-Token": token[:-1]}),
                        dict(req, headers={"Cart-Token": token + "#"})):
                self.assertIn("NW-SQL-003", matches(bad))
        self.assertEqual(req["headers"]["Cart-Token"], token)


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

    def test_bounded_paragraphs_preserve_free_text_checks(self):
        for count in (2, 4, 12, 32):
            text = "\n\n".join([self.text] * count)
            self.assertTrue(engine.analyze(post(text))["blocked"])
            with patch.dict(os.environ, WORDPRESS_BLOCKS="1"):
                self.assertNotIn("NW-SQL-003", [r["id"] for r in engine.analyze(post(text))["matched_rules"]])
                for altered in (text.replace("New arrivals", "Book #5", 1),
                                text + "\n\n" + self.text.replace("New arrivals", "Book #5")):
                    self.assertIn("NW-SQL-003", [r["id"] for r in engine.analyze(post(altered))["matched_rules"]])
                self.assertIsNone(wordpress.comment_body(post(text, title=self.text)))
        for invalid in ("\n\n".join([self.text] * 33), self.text + "\n\nplain",
                        self.text + "\n\n" + self.text.replace("<p>", "<b>")):
            self.assertIsNone(wordpress.comment_body(post(invalid)))

    @patch.object(engine, "ML_AVAILABLE", False)
    def test_plain_headings_with_paragraphs(self):
        heading = '<!-- wp:heading -->\n<h2 class="wp-block-heading">News</h2>\n<!-- /wp:heading -->'
        for blocks in ([heading], [heading, self.text], [self.text, heading] * 16):
            req = post("\n\n".join(blocks))
            original = req["body"]
            with patch.dict(os.environ, WORDPRESS_BLOCKS="0"):
                self.assertTrue(engine.analyze(req)["blocked"])
            with patch.dict(os.environ, WORDPRESS_BLOCKS="1"):
                self.assertEqual(engine.analyze(req)["verdict"], "ALLOW")
                self.assertEqual(req["body"], original)
        with patch.dict(os.environ, WORDPRESS_BLOCKS="1"):
            for req in (post(heading.replace("News", "Issue #3")), post(heading, title=heading),
                        post(heading.replace("News", "<em>News</em>")),
                        post(heading.replace("/wp:heading", "/wp:paragraph")),
                        post(heading.replace("h2", "h3")), post("\n\n".join([heading] * 33)),
                        post(heading + self.text), dict(post(heading), url="/news")):
                self.assertIn("NW-SQL-003", [r["id"] for r in engine.analyze(req)["matched_rules"]])

    @patch.object(engine, "ML_AVAILABLE", False)
    def test_separator_is_literal_and_scoped(self):
        from benchmark.wordpress_causes import classify
        separator = wordpress.SEPARATOR
        for text in (separator, "\n\n".join([self.text, separator, self.text])):
            req = post(text)
            with patch.dict(os.environ, WORDPRESS_BLOCKS="0"):
                result = engine.analyze(req)
                self.assertTrue(result["blocked"])
                self.assertEqual(classify(result, ("POST", req["url"], req["body"], "application/json")),
                                 "NW-SQL-003/body")
            with patch.dict(os.environ, WORDPRESS_BLOCKS="1"):
                self.assertFalse(engine.analyze(req)["blocked"])
                for bad in (post(text, title=separator), post(text, title="Issue #3"),
                            post(text.replace("<hr", "<hr id=1")), post(text.replace("/wp:separator", "/wp:heading")),
                            dict(req, url="/other")):
                    self.assertTrue(engine.analyze(bad)["blocked"])

    @patch.object(engine, "ML_AVAILABLE", False)
    def test_preformatted_blocks_are_plain_and_bounded(self):
        for kind in ("preformatted", "verse"):
            text = f'<!-- wp:{kind} -->\n<pre class="wp-block-{kind}">New books</pre>\n<!-- /wp:{kind} -->'
            with patch.dict(os.environ, WORDPRESS_BLOCKS="1", WORDPRESS_PREFORMATTED="0"):
                self.assertTrue(engine.analyze(post(text))["blocked"])
            with patch.dict(os.environ, WORDPRESS_BLOCKS="1", WORDPRESS_PREFORMATTED="1"):
                self.assertFalse(engine.analyze(post(text))["blocked"])
                self.assertFalse(engine.analyze(post(text + "\n\n" + self.text))["blocked"])
                for bad in ("Issue #3", "<i>Books</i>", "x"*4097, "a -- b"):
                    self.assertTrue(engine.analyze(post(text.replace("New books", bad)))["blocked"])
                for req in (post(text.replace("wp-block-", "other-")), post(text, title=text),
                            post(text.replace("/wp:", "/wp:other")), dict(post(text), url="/news")):
                    self.assertTrue(engine.analyze(req)["blocked"])

    @patch.object(engine, "ML_AVAILABLE", False)
    def test_reviewed_list_scope_and_limits(self):
        item = '<!-- wp:list-item -->\n<li>Book</li>\n<!-- /wp:list-item -->'
        def listing(n):
            return '<!-- wp:list -->\n<ul class="wp-block-list">' + "\n\n".join([item]*n) + '</ul>\n<!-- /wp:list -->'
        for enabled, lists in (("0","1"),("1","0")):
            with patch.dict(os.environ, WORDPRESS_BLOCKS=enabled, WORDPRESS_LISTS=lists):
                self.assertTrue(engine.analyze(post(listing(1)))["blocked"])
        with patch.dict(os.environ, WORDPRESS_BLOCKS="1", WORDPRESS_LISTS="1"):
            good = listing(16)
            self.assertFalse(engine.analyze(post(self.text + "\n\n" + good))["blocked"])
            for req in (post(listing(17)), post(listing(0)), post(good.replace("<li>", "<li hidden>")),
                        post(good, title=item), post(good.replace("Book", "Book #1")),
                        post(good.replace("Book", "{{ template }}")), post("\n\n".join([good]*4)),
                        dict(post(good), url="/other")):
                self.assertTrue(engine.analyze(req)["blocked"])

    @patch.object(engine, "ML_AVAILABLE", False)
    def test_numbered_editor_list(self):
        item = "<!-- wp:list-item -->\n<li>Book</li>\n<!-- /wp:list-item -->"
        opening = '<!-- wp:list {"ordered":true} -->\n<ol class="wp-block-list">'
        closing = '</ol>\n<!-- /wp:list -->'
        listing = opening + item + closing
        with patch.dict(os.environ, WORDPRESS_BLOCKS="1", WORDPRESS_LISTS="0"):
            self.assertTrue(engine.analyze(post(listing))["blocked"])
        with patch.dict(os.environ, WORDPRESS_BLOCKS="1", WORDPRESS_LISTS="1"):
            for n in (1, 3, 16):
                req = post(opening + "\n\n".join([item] * n) + closing)
                self.assertFalse(engine.analyze(req)["blocked"])
            for req in (post(listing.replace("true", "false")), post(listing.replace("</ol>", "</ul>")),
                        post(listing, title=wordpress.ORDERED_LIST), dict(post(listing), url="/other"),
                        post(opening + "\n\n".join([item] * 17) + closing)):
                self.assertTrue(engine.analyze(req)["blocked"])

    @patch.object(engine, "ML_AVAILABLE", False)
    def test_inline_policy_keeps_other_checks(self):
        def styled(words):
            return post(self.text.replace("New arrivals", words))
        for words in ("<strong>New</strong> books", "A <em>short</em> list",
                      "<strong>New</strong> <em>today</em>", "<em>hi</em>"*16):
            req = styled(words)
            original = req["body"]
            for blocks, inline in (("0", "1"), ("1", "0"), ("1", "1")):
                with patch.dict(os.environ, WORDPRESS_BLOCKS=blocks, WORDPRESS_INLINE=inline):
                    self.assertEqual(engine.analyze(req)["blocked"], blocks != "1" or inline != "1")
                    self.assertEqual(req["body"], original)
        with patch.dict(os.environ, WORDPRESS_BLOCKS="1", WORDPRESS_INLINE="1"):
            for words in ("<em>hi</strong>", "<em>Issue #3</em>", "<em>hi</em>"*17,
                          "<strong><em>hi</em></strong>", "<em id=x>hi</em>", "<b>hi</b>"):
                self.assertTrue(engine.analyze(styled(words))["blocked"])
            req = styled("<em>hi</em>")
            self.assertTrue(engine.analyze(dict(req, url="/other"))["blocked"])
            self.assertTrue(engine.analyze(dict(req, headers={**req["headers"], "X-Test": "#3"}))["blocked"])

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
