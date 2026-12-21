import unittest

from benchmark.regression import verify


class GateTests(unittest.TestCase):
    def test_detects_rule_loss_even_with_same_verdict(self):
        result = dict(verdict="BLOCK", matched_rules=[{"id": "one"}])
        verify(result, "BLOCK", ["one"], "case")
        with self.assertRaisesRegex(ValueError, "two"):
            verify(result, "BLOCK", ["one", "two"], "case")

    def test_review_load_is_visible(self):
        result = dict(verdict="MONITOR", matched_rules=[])
        with self.assertRaisesRegex(ValueError, "visitor"):
            verify(result, "ALLOW", [], "visitor")


if __name__ == "__main__":
    unittest.main()
