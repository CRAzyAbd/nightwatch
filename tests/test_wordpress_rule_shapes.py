import re
import unittest
from unittest.mock import patch

from benchmark.wordpress_rule_shapes import match_family, shape


class RuleShapeTests(unittest.TestCase):
    def test_one_blocker_and_bounded_depth(self):
        rule = {"id": "fixture", "location": "path", "severity": "HIGH"}
        key = ("GET", "/a/b/c/d/e/f", "", "")
        self.assertEqual(shape(key, {"blocked": True, "matched_rules": [rule]}),
                         ("fixture", "path", "GET", "5", "no-query", "no-body"))
        for blocked, rules in ((False, [rule]), (True, []), (True, [rule, dict(rule, id="other")])):
            self.assertIsNone(shape(key, {"blocked": blocked, "matched_rules": rules}))

    def test_match_family_requires_agreement_across_fields(self):
        with patch.dict("benchmark.wordpress_rule_shapes.PATTERNS", fixture=re.compile(r"book\d+")):
            group = ("fixture", "path")
            first = match_family(group, {"url": "/book1"})
            self.assertIsNotNone(first)
            self.assertEqual(first, match_family(group, {"url": "/archive/book1"}))
            self.assertNotEqual(first, match_family(group, {"url": "/book1", "body": "book2"}))
            self.assertIsNone(match_family(group, {"url": "/book" + "1" * 129}))
            self.assertIsNone(match_family(group, {"url": "/" + "/".join(f"book{i}" for i in range(9))}))


if __name__ == "__main__":
    unittest.main()
