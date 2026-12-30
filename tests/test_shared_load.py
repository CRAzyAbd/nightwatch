import unittest

from scripts.check_shared_bursts import reconcile


class LoadTests(unittest.TestCase):
    def test_per_input_accounting_and_deadline(self):
        rows = [(0, i % 2, i >= 6, i * .0048, i * .0048 + .001) for i in range(200)]
        report = reconcile(rows, 1)
        self.assertEqual(report["reviews"], 194)
        self.assertEqual(report["p99_ms"], 1)
        for invalid in (rows[:-1], [(0, 0, None, 0, .001)] + rows[1:],
                        [(0, 0, False, 0, 1.1)] + rows[1:],
                        [(0, 1, False, 0, .001)] + rows[1:],
                        [(0, 0, True, 0, .001)] + rows[1:]):
            with self.assertRaises(RuntimeError):
                reconcile(invalid, 1)


if __name__ == "__main__":
    unittest.main()
