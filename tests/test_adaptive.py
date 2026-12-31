from datetime import date, timedelta
import unittest

from benchmark.adaptive import demo, evaluate, limit_for
from tests.test_hourly import ROUTE, ROWS, SPEC


class AdaptiveTests(unittest.TestCase):
    def test_future_and_positive_windows_cannot_train(self):
        day = date(2026, 2, 1)
        samples = {day-timedelta(days=i): (50, "benign") for i in range(1, 8)}
        self.assertEqual(limit_for(samples, day, 8), 10)
        samples[day] = (1, "benign")
        samples[day+timedelta(days=1)] = (1, "benign")
        samples[day-timedelta(days=1)] = (5, "malicious")
        self.assertIsNone(limit_for(samples, day, 8))
        self.assertIsNone(limit_for(samples, day+timedelta(days=12), 8))

    def test_isolation_and_cold_start(self):
        for delta in (dict(application="other"), dict(label="uncertain"), dict(day="2026-01-08")):
            with self.assertRaises(ValueError):
                evaluate({ROUTE: SPEC}, "store", ROWS + [dict(ROWS[0], **delta)], date(2026,1,8))
        result = evaluate({ROUTE: SPEC}, "store", reversed(ROWS), date(2026,1,8))
        self.assertEqual(result["review_only"], {})
        self.assertEqual(result["totals"]["fallback"], 7)

    def test_lost_alert_holds_hour(self):
        data = [dict(ROWS[0], day=f"2026-01-{i:02}", peak=4, label="malicious" if i in (12,17) else "benign")
                for i in range(1, 21)]
        result = evaluate({ROUTE: SPEC}, "store", data, date(2026,1,21))
        self.assertEqual(result["totals"]["lost_malicious"], 2)
        self.assertEqual(result["review_only"], {})

    def test_synthetic_hourly_patterns(self):
        result = demo()
        self.assertEqual(result["review_only"], {"GET /demo": {"09":6, "17":9}})
        self.assertEqual(result["totals"]["rolling_malicious"], 10)
        self.assertEqual(result["totals"]["rolling_benign"], 0)


if __name__ == "__main__":
    unittest.main()
