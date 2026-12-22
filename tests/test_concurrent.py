import unittest
from benchmark.wordpress_concurrent import reconcile, summarize, exercise_concurrent


class ConcurrentTests(unittest.TestCase):
    def test_order_independent_but_exact(self):
        expected = [("GET", "/", "ALLOW", "ALLOW"), ("POST", "/", "MONITOR", "MONITOR")]
        rows = [dict(id=i, method=m, url=url, verdict=v, shadow_verdict=s)
                for i, (m, url, v, s) in enumerate(expected, start=5)]
        self.assertEqual(reconcile(rows[::-1], expected, 4), 2)
        for changed in (rows[:1], [rows[0]] * 2, [rows[0], dict(rows[1], shadow_verdict="BLOCK")]):
            with self.assertRaises(RuntimeError):
                reconcile(changed, expected, 4)

    def test_local_fixed_target_and_percentiles(self):
        with self.assertRaises(ValueError):
            exercise_concurrent("https://example.invalid", None, 0, True)
        self.assertEqual(summarize(range(1, 101)), dict(p50=50, p95=95, p99=99, max=100))


if __name__ == "__main__":
    unittest.main()
