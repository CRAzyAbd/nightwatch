"""Check that the slowest client timings retain their own Apache measurements."""
import unittest

from scripts.check_wordpress import paired_summary


class CheckoutTimings(unittest.TestCase):
    def test_pair_before_selecting_client_tail(self):
        # The slowest Apache request belongs to the third-slowest client sample.
        pairs = [(20, 18)] * 19 + [(90, 89), (100, 40), (120, 70)]
        result = paired_summary(pairs)
        self.assertEqual(result["samples"], 22)
        self.assertEqual(result["p95_ms"], 100)
        self.assertEqual(result["apache"]["p95_ms"], 70)
        self.assertEqual(result["tail_samples"], 2)
        self.assertEqual(result["tail_apache_percent"], 50)


if __name__ == "__main__":
    unittest.main()
