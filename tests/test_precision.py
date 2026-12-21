import unittest
from benchmark.precision import Paired


class PrecisionTests(unittest.TestCase):
    def test_equal_recall_with_fewer_errors(self):
        p = Paired()
        p.add("malicious", "BLOCK", "BLOCK", 100)
        p.add("benign", "BLOCK", "MONITOR", 500)
        result = p.report()
        self.assertEqual(result["screen"], "review")
        self.assertEqual(result["changed_blocks"]["removed_benign"], 500)
        self.assertEqual(result["candidate"]["wilson95"]["precision"][1], 1)

    def test_replacements_cannot_mask_a_loss(self):
        p = Paired()
        p.add("malicious", "BLOCK", "MONITOR")
        p.add("malicious", "ALLOW", "BLOCK", 5)
        p.add("benign", "BLOCK", "BLOCK")
        p.add("benign", "MONITOR", "BLOCK")
        result = p.report()
        self.assertGreater(result["candidate"]["precision"], result["baseline"]["precision"])
        self.assertEqual(result["comparison_holds"], ["lost_detection", "new_false_block"])
        self.assertEqual(result["screen"], "hold")

    def test_undefined_or_small_sample(self):
        p = Paired()
        p.add("malicious", "ALLOW", "BLOCK")
        p.add("benign", "MONITOR", "ALLOW")
        self.assertIn("undefined_precision", p.report()["comparison_holds"])
        self.assertIsNone(p.report()["baseline"]["wilson95"]["precision"])
        p.add("benign", "BLOCK", "ALLOW")
        self.assertTrue(p.report()["observed_improvement"])
        self.assertEqual(p.report()["screen"], "hold")
        with self.assertRaises(ValueError):
            p.report(-1)


if __name__ == "__main__":
    unittest.main()
