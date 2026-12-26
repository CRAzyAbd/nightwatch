import unittest

from benchmark.calibrate import summarize, unique_training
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

    def test_invalid_partition(self):
        with self.assertRaises(ValueError):
            next(candidates(None, {}, "typo"))


if __name__ == "__main__":
    unittest.main()
