"""Inert fixtures exercise the split and aggregate scoring contract."""
import unittest
from unittest.mock import patch

from benchmark.public_apps import compare, lab_partition, request
from core import engine, profile


def item(path):
    return ("GET", path, "", "")


class ValidationTests(unittest.TestCase):
    def test_positive_groups_are_exclusive(self):
        keys = [item("/catalog/" + str(i)) for i in range(100)] * 2
        a, b = [list(lab_partition(keys, "malicious", split)) for split in ("development", "test")]
        self.assertFalse(set(a) & set(b))
        self.assertEqual(len(a) + len(b), 200)

    def test_time_order_and_class_boundary(self):
        keys = [item("/" + str(i)) for i in range(10)]
        records = list(lab_partition(keys, "benign", "test"))
        self.assertEqual(records[:6], [("fit", k) for k in keys[:6]])
        self.assertEqual(records[6:], [("score", k) for k in keys[-2:]])
        with self.assertRaises(ValueError):
            compare([("demo", "fit", "malicious", keys[0])])

    def test_weighted_counts_and_isolation(self):
        rows = []
        for app in ("a", "b"):
            rows.append((app, "fit", "benign", item("/" + app)))
            rows.extend([(app, "score", "benign", item("/" + app))] * 5)
            rows.append((app, "score", "malicious", item("/unknown")))
        rows.append(("a", "drift", "benign", item("/b")))
        with patch.object(engine, "ML_AVAILABLE", False):
            result = compare(rows)
        self.assertEqual(result["a"]["holdout"]["exact"]["confusion"]["tn"], 5)
        self.assertEqual(result["a"]["later_benign"]["exact"]["fp"], 1)
        self.assertEqual(result["b"]["holdout"]["exact"]["screen"]["status"], "hold")
        self.assertNotIn("/unknown", str(result))

    def test_block_composition_matches_engine(self):
        routes = profile.learn([request(item("/books"))])
        with patch.object(engine, "ML_AVAILABLE", False):
            for key in (item("/books"), item("/new"), item("/books?page=1")):
                req = request(key)
                baseline = engine.analyze(req, route_policy=(None, "monitor"))
                expected = "BLOCK" if profile.deviation(routes, req) else baseline["verdict"]
                self.assertEqual(engine.analyze(req, route_policy=(routes, "block"))["verdict"], expected)


if __name__ == "__main__":
    unittest.main()
