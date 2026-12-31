import importlib.util
import unittest

from benchmark.app_calibration import compare, metrics
from benchmark.calibrate import screen, summarize, unique_training
from benchmark.portable import candidates


class CalibrationTests(unittest.TestCase):
    def test_no_duplicates_conflicts_or_evaluation_features(self):
        rows = [((x,), cls) for x, cls in [(1, 0), (1, 0), (2, 0), (2, 1), (3, 1), (4, 1)]]
        training, counts = unique_training(rows, {(3,)})
        self.assertEqual(training, [((1,), 0), ((4,), 1)])
        self.assertEqual(counts, dict(selected=6, conflicting_vectors=1, reserved_rows=1))

    def test_rule_hits_excluded_from_review_only(self):
        rows = [("demo", cls, (), matched) for cls in (0, 1) for matched in (False, True)]
        self.assertEqual(summarize(rows, [.85, 1, .849, 1]),
                         dict(benign_reviews=1, positive_reviews=0, brier=.43633))
        with self.assertRaises(ValueError):
            summarize(rows, [0])

    def test_no_net_change_can_still_lose_signals(self):
        rows = [("demo", x, (), False) for x in [1, 1, 0, 0]]
        result = screen(rows, [1, 0, 0, 1], [0, 1, 1, 0], 1)
        self.assertEqual(result["hold"], ["lost_positive_reviews", "new_benign_reviews"])
        self.assertEqual(set(result["changes"].values()), {1})

    def test_small_sample_and_missing_class_fail_closed(self):
        rows = [("demo", x, (), False) for x in [1, 0]]
        self.assertEqual(screen(rows, [1, 1], [1, 0], .01)["hold"], ["benign_review_budget"])
        self.assertFalse(screen(rows, [1, 1], [1, 0], 1)["hold"])
        self.assertIn("no_positive_reviews", screen([], [], [], 1)["hold"])
        with self.assertRaises(ValueError):
            screen([], [], [], float("nan"))

    def test_calibration_bins_and_minimum(self):
        rows = [("demo", x, (x,), False) for x in (0, 1)]
        self.assertEqual(metrics(rows, [0, 1])["ece10"], 0)
        self.assertEqual(metrics(rows, [.25, 1])["ece10"], .125)
        self.assertEqual(compare([], rows, lambda key: key[0])["hold"],
                         ["insufficient_development", "insufficient_test"])
        self.assertEqual(compare([], [], None)["test"], [0, 0])

    @unittest.skipUnless(importlib.util.find_spec("sklearn"), "offline ML only")
    def test_calibration_rejects_inversion_and_lost_reviews(self):
        train = [(x, x) for x in (0, 1)] * 30
        test = [("demo", y, x, False) for x, y in train]
        self.assertEqual(compare(train, test, lambda x: 1-x)["hold"], ["non_increasing"])
        report = compare(train, test, lambda x: .84 + .02*x)
        self.assertIn("lost_positive_reviews", report["hold"])
        self.assertEqual(report["changes"]["lost_positive"], 30)

    def test_invalid_partition(self):
        with self.assertRaises(ValueError):
            next(candidates(None, {}, "typo"))


if __name__ == "__main__":
    unittest.main()
