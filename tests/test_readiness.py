import unittest

from benchmark.readiness import CHECKS, MEASURES, assess, public_report


class ReadinessTests(unittest.TestCase):
    def setUp(self):
        self.evidence = dict(confusion=dict(tp=90, fp=0, tn=1000, fn=10), critical_false_blocks=0)
        self.evidence.update(dict.fromkeys(CHECKS, True))
        for key in MEASURES:
            self.evidence[key] = dict(observed=2, limit=2)

    def test_complete_evidence_only_advances_to_review(self):
        self.assertEqual(assess(self.evidence)["status"], "operator_review")
        for key in (*CHECKS, *MEASURES, "critical_false_blocks"):
            partial = self.evidence.copy()
            del partial[key]
            self.assertIn(key, assess(partial)["holds"])
        for value in (True, -1, None, 3, float("nan")):
            self.evidence["restore_seconds"]["observed"] = value
            self.assertIn("restore_seconds", assess(self.evidence)["holds"])

    def test_small_or_missing_samples(self):
        for n in (0, 180):
            self.evidence["confusion"]["tn"] = n
            self.assertIn("false_block_upper_bound", assess(self.evidence)["holds"])
        self.evidence["confusion"]["tp"] = True
        with self.assertRaises(ValueError):
            assess(self.evidence)

    def test_public_evidence_cannot_qualify_a_private_service(self):
        for row in public_report().values():
            self.assertIn("independent_later_labels", row["holds"])
            self.assertEqual(row["status"], "hold")


if __name__ == "__main__":
    unittest.main()
