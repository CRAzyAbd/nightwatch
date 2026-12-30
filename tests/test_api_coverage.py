from datetime import datetime, timedelta
import unittest

from benchmark.api_shadow import fit, replay
from benchmark.api_coverage import frequencies, assess
from benchmark.public_apps import lab_partition


class CoverageTests(unittest.TestCase):
    def test_burst_is_causal_and_expires_at_boundary(self):
        start = datetime(2026, 1, 1)
        events = [(start + timedelta(seconds=t), k, "benign")
                  for t, k in ((60, "a"), (0, "a"), (1, "b"), (59, "a"), (59, "a"))]
        self.assertEqual([n for _, _, n in frequencies(events)], [1, 1, 2, 3, 3])

    def test_never_changes_blocks_or_uses_labels_for_detection(self):
        now = datetime(2026, 1, 1)
        events = [(now, "shared", k) for k in ["benign", "malicious", "benign", "malicious"]]
        events += [(now, "blocked", "malicious")] * 3
        result = assess(events, 2, lambda k: k == "blocked")
        self.assertEqual(result["positive_misses"], {"conflicting": 2})
        self.assertEqual(result["decisions"]["malicious"], dict(blocked=3, review=1, forward=1))
        self.assertEqual(result["decisions"]["benign"], dict(blocked=0, review=1, forward=1))

    def test_shadow_reviews_do_not_double_count_or_cross_workers(self):
        now = datetime(2026, 1, 1)
        key = ("POST", "/account", '{"email":"example"}', "application/json")
        spec = dict(limits={}, numeric=[], json=dict(fields={"email": ["string"]}, required=["email"]))
        routes = {"POST /account": spec}
        training = [(now - timedelta(seconds=t), key, "benign") for t in range(1, 51)]
        candidate = fit(training, routes, .25)
        self.assertNotIn("shadow_string_lengths", spec)
        self.assertNotIn("example", str(candidate))
        with self.assertRaises(ValueError):
            fit(training + [(now, key, "malicious")], routes, .25)
        short = (*key[:2], '{"email":"a"}', key[3])
        events = [(now, short, "malicious")] * 5 + [(now, key, "benign")]
        one = replay(events, candidate, 1)
        self.assertEqual(one["malicious"]["both"], 2)
        self.assertEqual(one["malicious"]["length_only"], 3)
        self.assertEqual(one["benign"]["neither"], 1)
        two = replay(events, candidate, 2)
        self.assertEqual(two["malicious"]["both"], 0)
        self.assertEqual(two["malicious"]["length_only"], 5)

    def test_timestamp_does_not_change_partition(self):
        keys = [("GET", "/" + str(i % 5), "", "") for i in range(20)]
        for split in ("development", "test"):
            for label in ("benign", "malicious"):
                timed = lab_partition(list(enumerate(keys)), label, split, timed=True)
                self.assertEqual([(stage, key) for stage, (_, key) in timed],
                                 list(lab_partition(keys, label, split)))


if __name__ == "__main__":
    unittest.main()
