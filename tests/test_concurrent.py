import unittest
from unittest.mock import patch

from benchmark import wordpress_concurrent as concurrent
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

    def test_upstream_duration_stays_on_its_own_fixture_response(self):
        from flask import Flask
        from api import operations
        app = Flask(__name__)

        @app.get("/<int:ms>")
        def response(ms):
            operations.observe_stage("upstream", ms / 1000)
            return "ok"

        client = app.test_client()
        header = "X-Probe-Upstream-Us"
        with concurrent.measure_stages():
            self.assertEqual(client.get("/20").headers[header], "20000")
            self.assertEqual(client.get("/90").headers[header], "90000")
        self.assertNotIn(header, client.get("/5").headers)

    def test_partial_stage_measurements_fail(self):
        with self.assertRaises(RuntimeError):
            concurrent.stage_report({"storage": [4], "engine": [1, 2]}, 2)
        self.assertEqual(concurrent.stage_report({"storage": [1, 5]}, 2)["storage"]["p95"], 5)

    def test_scale_confirms_overlapping_clients_and_log_ranges(self):
        cursors = []

        def window(base, logs, last, shop, paced, workers, measure):
            self.assertTrue(shop and measure and not paced)
            cursors.append(last)
            count = 213 * (workers // 6)
            return dict(verified_logs=count, requests=count, carts_verified=workers,
                        probe=dict(rss_samples=20)), [], workers

        with patch.object(concurrent, "_round", side_effect=window):
            result = concurrent.exercise_scale("http://127.0.0.1:8080", None, 70)
        self.assertEqual(result["verified_logs"], 2982)
        self.assertEqual(result["carts_verified"], 84)
        self.assertEqual(cursors, [70, 283, 709, 1561, 2413, 2839])
        report, _, _ = window(None, None, 0, True, False, 6, True)
        with patch.object(concurrent, "_round", return_value=(report, [], 5)):
            with self.assertRaisesRegex(RuntimeError, "Incomplete"):
                concurrent.exercise_scale("http://127.0.0.1:8080", None, 70)
        with self.assertRaises(ValueError):
            concurrent._round("http://127.0.0.1:8080", None, 0, True, False, 48)

    def test_peak_counts_only_overlapping_intervals(self):
        self.assertEqual(concurrent.peak_in_flight([(0, 1), (1, 2)]), 1)
        self.assertEqual(concurrent.peak_in_flight([(0, 2), (1, 4), (1, 3), (3, 4)]), 3)

    def test_sustained_rolls_cursor_and_aggregates_samples(self):
        starts = []

        def window(base, read_logs, last, shop, paced):
            self.assertTrue(shop and paced)
            starts.append(last)
            report = dict(verified_logs=213, carts_verified=6, decisions={"ALLOW": 192, "MONITOR": 21})
            return report, [float(len(starts))] * 213, 5

        with patch.object(concurrent, "_round", side_effect=window), patch.object(
                concurrent, "monotonic", side_effect=[0, 316]):
            report = concurrent.exercise_sustained("http://127.0.0.1:8080", None, 70)
        self.assertEqual(starts, [70 + i * 213 for i in range(9)])
        self.assertEqual(report["verified_logs"], 1917)
        self.assertEqual(report["requests"], 1917)
        self.assertEqual(report["carts_verified"], 54)
        self.assertEqual(report["decisions"]["MONITOR"], 189)
        self.assertEqual(report["latency_ms"]["p50"], 5)

    def test_endurance_measures_every_window_and_checks_duration(self):
        def run(seconds):
            single = (dict(verified_logs=213, carts_verified=6, decisions={"ALLOW": 213},
                           probe=dict(peak_rss_mib=80)), [10] * 213, 6)
            with patch.object(concurrent, "_round", return_value=single) as call, patch.object(
                    concurrent, "monotonic", side_effect=[0, seconds]):
                report = concurrent.exercise_sustained("http://127.0.0.1:8000", None, 78, extended=True)
                self.assertEqual(len(call.call_args_list), 18)
                self.assertTrue(all(c.kwargs["measure"] for c in call.call_args_list))
                self.assertEqual(report["verified_logs"], 3834)
                self.assertEqual(report["carts_verified"], 108)
        run(630)
        with self.assertRaisesRegex(RuntimeError, "ten minutes"):
            run(599)

    def test_long_run_and_correlated_tail(self):
        report = dict(verified_logs=213, carts_verified=6, decisions={"ALLOW": 213})
        with patch.object(concurrent, "_round", return_value=(report, [1]*213, 6)), patch.object(
                concurrent, "monotonic", side_effect=[0, 946, 0, 899]):
            result = concurrent.exercise_sustained("http://127.0.0.1:8000", None, 0, long_run=True)
            self.assertEqual((len(result["windows"]), result["verified_logs"]), (27, 5751))
            with self.assertRaisesRegex(RuntimeError, "fifteen"):
                concurrent.exercise_sustained("http://127.0.0.1:8000", None, 0, long_run=True)
        paired = concurrent.paired_tail([(100, 20), (90, 80)] + [(5, 2)] * 99, 101)
        self.assertEqual(paired["slowest_upstream_ms"], 20)
        self.assertEqual(paired["tail_samples"], 2)
        for pairs in ([], [(1, 2)], [(2, -1)]):
            with self.assertRaises(RuntimeError):
                concurrent.paired_tail(pairs, 1)

    def test_rejects_serial_or_short_run(self):
        report = dict(verified_logs=213, carts_verified=6, decisions={"ALLOW": 213})
        with patch.object(concurrent, "_round", return_value=(report, [1] * 213, 1)):
            with self.assertRaisesRegex(RuntimeError, "window"):
                concurrent.exercise_sustained("http://127.0.0.1:8000", None, 0)
        with patch.object(concurrent, "_round", return_value=(report, [1] * 213, 6)):
            with self.assertRaisesRegex(RuntimeError, "five minutes"):
                concurrent.exercise_sustained("http://127.0.0.1:8000", None, 0)

    def test_local_fixed_target_and_percentiles(self):
        with self.assertRaises(ValueError):
            exercise_concurrent("https://example.invalid", None, 0, True)
        self.assertEqual(summarize(range(1, 101)), dict(p50=50, p95=95, p99=99, max=100))


if __name__ == "__main__":
    unittest.main()
