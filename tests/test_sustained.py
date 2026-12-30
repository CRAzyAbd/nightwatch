"""Check local load accounting without sending any traffic."""
from unittest import TestCase, main
from unittest.mock import Mock, patch

import requests

from benchmark import sustained


class SustainedTests(TestCase):
    def test_requires_verdict_and_payload(self):
        response = Mock(status_code=200, headers={"X-Nightwatch-Verdict": "ALLOW"})
        response.json.return_value = {"query": "books"}
        with patch.object(sustained, "call", return_value=response):
            self.assertTrue(sustained.sample(1)[1])
            response.json.return_value = {"query": "other"}
            self.assertFalse(sustained.sample(1)[1])
            response.json.return_value = {"query": "books"}
            response.headers.clear()
            self.assertFalse(sustained.sample(1)[1])

    def test_timeout_is_an_error(self):
        with patch.object(sustained, "call", side_effect=requests.Timeout()):
            self.assertFalse(sustained.sample(2)[1])

    def test_percentile_and_error_counts(self):
        summary = sustained.summary([(10, True), (20, False), (30, True)])
        self.assertEqual(summary["completed"], 3)
        self.assertEqual(summary["errors"], 1)
        self.assertEqual(summary["ms"]["p50"], 20)

    def test_replica_and_storage_accounting(self):
        report = dict(completed=10, errors=0, skipped=0, recorded=10, replicas={"waf": 4, "peer": 6})
        sustained.verify(report)
        for change in (dict(errors=1), dict(skipped=1), dict(recorded=9),
                       dict(replicas={"waf": 10}), dict(replicas={"waf": 10, "peer": 0}),
                       dict(replicas={"waf": 5, "peer": 6})):
            with self.assertRaises(RuntimeError):
                sustained.verify(report | change)

    def test_no_catch_up_when_generator_is_late(self):
        with patch.multiple(sustained, SECONDS=1, RATE=2), \
                patch.object(sustained, "perf_counter", side_effect=[0, 1, 1, 1, 1, 1, 1]), \
                patch.object(sustained, "sleep"), patch.object(sustained, "sample") as sample:
            report = sustained.run()
            self.assertEqual(report["skipped"], 2)
            self.assertEqual(report["completed"], 0)
            sample.assert_not_called()


if __name__ == "__main__":
    main()
