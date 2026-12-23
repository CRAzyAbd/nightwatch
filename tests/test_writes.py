"""Exercise more simultaneous requests than the default SQLite pool size."""
from concurrent.futures import ThreadPoolExecutor
import json
import unittest
from unittest.mock import patch

from app import create_app
from storage.db import db, log_request, RequestLog, ReviewCase, StatsDaily


class LogTransactions(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = create_app()

    def test_concurrent_writes(self):
        def write(i):
            with self.app.app_context():
                db.session.query(RequestLog.id).first()
                verdict = ("ALLOW", "MONITOR", "BLOCK")[i % 3]
                result = dict(verdict=verdict)
                if verdict == "BLOCK":
                    result.update(review_scope=("store", 7),
                                  matched_rules=[dict(id="test", attack_type="RouteProfile")] * 2)
                log_request(result, {"url": f"/item/{i}"})

        with ThreadPoolExecutor(max_workers=24) as pool:
            list(pool.map(write, range(96)))
        with self.app.app_context():
            self.assertEqual(RequestLog.query.count(), 96)
            self.assertEqual(ReviewCase.query.filter_by(application="store", revision=7).count(), 32)
            cases = {case.id for case in ReviewCase.query.all()}
            for log in RequestLog.query.all():
                index = int(log.url.rsplit("/", 1)[-1])
                self.assertIsNotNone(log.timestamp)
                self.assertEqual(log.verdict, ("ALLOW", "MONITOR", "BLOCK")[index % 3])
                self.assertEqual(log.id in cases, log.verdict == "BLOCK")
            rows = StatsDaily.query.all()
            for field, expected in (("total", 96), ("allowed", 32), ("monitored", 32), ("blocked", 32)):
                self.assertEqual(sum(getattr(row, field) for row in rows), expected)
            self.assertEqual(sum(json.loads(row.attack_breakdown).get("RouteProfile", 0) for row in rows), 32)

    def test_rollback_releases_writer(self):
        with self.app.app_context():
            count = RequestLog.query.count()
            cases = ReviewCase.query.count()
            with patch("storage.db._update_daily_stats", side_effect=RuntimeError), self.assertRaises(RuntimeError):
                log_request(dict(verdict="BLOCK", review_scope=("store", 7)), {})
            self.assertFalse(self.app.extensions["nightwatch_writer"].locked())
            self.assertEqual(ReviewCase.query.count(), cases)
            self.assertEqual(RequestLog.query.count(), count)
            log_request(dict(verdict="ALLOW"), {})
            self.assertEqual(RequestLog.query.count(), count + 1)


if __name__ == "__main__":
    unittest.main()
