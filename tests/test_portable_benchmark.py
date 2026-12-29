import unittest
from unittest.mock import Mock

from benchmark.portable import select, compare
from core import engine
from benchmark.scoring_trial import compare as scoring_trial


class ComparisonTests(unittest.TestCase):
    def test_unique_nonconflicting_only(self):
        records = [("app", "benign", {"url": "/a"})] * 2 + [
            ("app", "benign", {"url": "/b"}), ("app", "malicious", {"url": "/b"}),
            ("app", "malicious", {"url": "/c"})]
        selected = list(select(records, 2))
        self.assertEqual(selected, list(select(reversed(records), 2)))
        self.assertEqual(selected, [("app", 1, [("benign", {"url": "/a"}), ("malicious", {"url": "/c"})])])

    def test_cache_and_skip_keep_rule_decisions(self):
        model = Mock()
        model.probabilities.return_value = {"RandomForest": .95, "LightGBM": .92, "XGBoost": .93}
        cases = [{"url": "/shop"}, {"url": "/shop"}, {"body": "<script>demo</script>"}]
        results = scoring_trial(cases, model)
        self.assertEqual(results["full"]["counts"]["predictions"], 3)
        self.assertEqual(results["cached"]["counts"]["risk_changes"], 0)
        self.assertEqual(results["both"]["counts"]["skipped"], 1)
        self.assertEqual(results["both"]["counts"]["cache_hits"], 1)

    def test_review_is_separate_and_inference_is_required(self):
        original = engine._ensemble
        model = Mock()
        model.predict.return_value = {"attack_probability": 0.98, "agreement": "unanimous_attack"}
        rows = [("benign", {"url": "/a"}), ("malicious", {"url": "/b"})]
        result = compare(rows, model)
        self.assertEqual(result["benign_review_rate"], 1)
        self.assertEqual(result["candidate"]["confusion"]["fp"], 0)
        model.predict.side_effect = RuntimeError("fixture")
        with self.assertLogs(level="ERROR"), self.assertRaisesRegex(RuntimeError, "fallback"):
            compare(rows, model)
        self.assertIs(engine._ensemble, original)


if __name__ == "__main__":
    unittest.main()
