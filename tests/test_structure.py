import json
import unittest

from benchmark.structure import training_rows, supplemental
from core import feature_extractor
from ml.structure import extract


class StructureTests(unittest.TestCase):
    def test_numbers_only_and_unchanged_runtime(self):
        req = dict(method="POST", url="/orders/123?tag=a&tag=&size=12",
                   headers={"Content-Type":"application/json"},
                   body=json.dumps(dict(name="private", items=[1, 2])))
        original = feature_extractor.extract(req)
        result = extract(req)
        self.assertEqual(len(result), 16)
        self.assertTrue(all(type(v) is int and v >= 0 for v in result.values()))
        self.assertEqual(result["repeated_names"], 1)
        self.assertEqual(result["blank_values"], 1)
        self.assertEqual(result["numeric_segments"], 1)
        self.assertEqual(result["json_nested"], 1)
        self.assertEqual(result["longest_string"], 7)
        self.assertNotIn("private", json.dumps(result))
        self.assertEqual(original, feature_extractor.extract(req))

    def test_limits_and_malformed_json(self):
        req = dict(url="/?" + "a=b&"*129, headers={"Content-Type":"application/json"},
                   body='{"a":1,"a":2}')
        result = extract(req)
        self.assertEqual((result["json_object"], result["query_overflow"]), (0, 1))
        self.assertEqual(extract(dict(req, body="a"*65537))["truncated"], 1)
        self.assertEqual(extract({"url":"a"*8193})["longest_segment"], 8192)

    def test_supplemental_preserves_existing_reviews(self):
        self.assertEqual(supplemental(.9, .3), .9)
        self.assertEqual(supplemental(.5, .99), .99)
        self.assertEqual(supplemental(.49, .99), .49)
        self.assertEqual(supplemental(.5, .98), .5)

    def test_identical_training_cohorts(self):
        records = [((1,), (3,), 1), ((1,), (2,), 1), ((2,), (3,), 0),
                   ((3,), (4,), 0), ((3,), (3,), 1)]
        base, augmented, stats = training_rows(records, {(2,)})
        self.assertEqual((base, augmented), ([((1,), 1)], [((1, 2), 1)]))
        self.assertEqual(stats["reserved_rows"], 1)
        self.assertEqual(stats["conflicting_vectors"], 1)
        self.assertEqual(training_rows(reversed(records), {(2,)}), (base, augmented, stats))


if __name__ == "__main__":
    unittest.main()
