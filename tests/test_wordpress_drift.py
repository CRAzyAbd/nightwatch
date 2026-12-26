import unittest

from benchmark.wordpress_drift import partition


class WordPressDriftTests(unittest.TestCase):
    def test_exclusion_ignores_order_and_prior_label(self):
        a, b = ("GET", "/older", "", ""), ("GET", "/new", "", "")
        source = [("drift", "benign", a), ("drift", "benign", b),
                  ("score", "malicious", a), ("drift", "benign", b)]
        subset = partition(source)
        self.assertEqual({key: (req["url"], n) for key, req, n in subset},
                         {"seen": ("/older", 1), "unseen": ("/new", 2)})
        self.assertEqual(partition(reversed(source)), subset)
        with self.assertRaises(ValueError):
            partition([("drift", "malicious", a)])


if __name__ == "__main__":
    unittest.main()
