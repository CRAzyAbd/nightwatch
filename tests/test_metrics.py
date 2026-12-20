import unittest
from unittest.mock import patch

from benchmark.metrics import Decisions, assess, interval
from benchmark.field_validation import labelled


class MetricTests(unittest.TestCase):
    def test_forwarded_and_blocked(self):
        d = Decisions()
        for label in ("benign", "malicious"):
            for verdict in ("MONITOR", "ALLOW", "BLOCK"):
                d.add(label, verdict)
        report = d.report()
        self.assertEqual(report["confusion"], {"tp": 1, "fn": 2, "fp": 1, "tn": 2})
        self.assertEqual(report["balanced_accuracy"], .5)
        self.assertEqual(report["benign_monitor_rate"], 1/3)

    def test_small_clean_sample_still_has_uncertainty(self):
        self.assertAlmostEqual(interval(0, 100)[1], .0369935, places=6)
        self.assertIsNone(interval(0, 0))

    def test_paired_screen(self):
        rows = ['{"url":"/a","label":"benign"}', '{"url":"/b","label":"malicious"}']
        with patch("benchmark.field_validation.decide", side_effect=["ALLOW", "ALLOW", "ALLOW", "BLOCK"]):
            report = labelled(rows, {"demo": {}}, (.01, .8))
        self.assertIsNone(report["baseline"]["precision"])
        self.assertEqual(report["screen"]["status"], "hold")
        self.assertEqual(len(report["screen"]["reasons"]), 2)
        self.assertEqual(assess(report["baseline"], report, 1, 0)["status"], "review")

    def test_no_gain_and_bad_budget(self):
        fixed = {"wilson95": {"false_block_rate": [0, .001], "recall": [.8, 1]}, "recall": .9}
        self.assertEqual(assess(fixed, fixed, .01, .7)["reasons"], ["no_recall_gain"])
        with self.assertRaises(ValueError):
            assess(fixed, fixed, -1, .7)


if __name__ == "__main__":
    unittest.main()
