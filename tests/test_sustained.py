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

    def test_extended_configuration_and_quota(self):
        login = Mock()
        login.json.return_value = {"token": "test"}
        quota = Mock()
        stats = Mock()
        records = [dict(total_requests=n) for n in (10, 27010)]
        stats.json.side_effect = records
        report = dict(completed=27000, skipped=0, errors=0, per_minute=[{"completed":4500}]*6)
        with (patch("sys.argv", ["sustained", "--extended"]), patch("builtins.print"),
              patch.object(sustained, "credentials"), patch.object(sustained, "datetime") as date,
              patch.object(sustained, "call", side_effect=[login, quota, login, login, quota, stats, stats, login]),
              patch.object(sustained, "replica_counts", side_effect=[dict(waf=4, peer=6),
                                                                   dict(waf=13504, peer=13506)]),
              patch.object(sustained, "sample", return_value=(1, True)) as sample,
              patch.object(sustained, "run", return_value=report) as run):
            date.now.return_value.hour = 12
            quota.json.return_value = dict(max_requests=4000, window_seconds=60)
            with self.assertRaisesRegex(SystemExit, "6000"):
                sustained.main()
            sample.assert_not_called()
            quota.json.return_value["max_requests"] = 6000
            sustained.main()
            run.assert_called_once_with(360, 16, 75)
            self.assertEqual(report["recorded"], 27000)
            self.assertEqual(report["replicas"], dict(waf=13500, peer=13500))
            with self.assertRaises(RuntimeError):
                sustained.verify(report | dict(per_minute=report["per_minute"][:-1]))

    def test_scale_stage_accounting_and_error_stop(self):
        response = Mock()
        response.json.return_value = dict(token="test", max_requests=12000, window_seconds=60)
        def stats(n):
            result = Mock()
            result.json.return_value = {"total_requests": n}
            return result
        for error in (1, 0):
            first = dict(completed=17999, skipped=1, errors=error, per_minute=[dict(completed=17999)])
            second = dict(completed=27000, skipped=0, errors=0, per_minute=[dict(completed=9000)]*3)
            with (patch("sys.argv", ["sustained","--scale"]), patch("builtins.print"),
                  patch.object(sustained, "credentials"), patch.object(sustained, "datetime") as date,
                  patch.object(sustained, "call", side_effect=[response,response,stats(0),stats(17999),
                                                               stats(17999),stats(44999),response]),
                  patch.object(sustained, "replica_counts", side_effect=[
                      dict(waf=1,peer=1),dict(waf=9000,peer=9001),
                      dict(waf=9000,peer=9001),dict(waf=22500,peer=22501)]),
                  patch.object(sustained, "sample", return_value=(1, True)),
                  patch.object(sustained, "run", side_effect=[first,second]) as run):
                date.now.return_value.hour=12
                with self.assertRaisesRegex(RuntimeError, "response failures" if error else "Missed scheduled"):
                    sustained.main()
                self.assertEqual(run.call_args_list[0].args,(180,20,100))
                self.assertEqual(run.call_count,1 if error else 2)
                if not error:
                    self.assertEqual(run.call_args_list[1].args,(180,30,150))
                    self.assertEqual(second["replicas"],dict(waf=13500,peer=13500))

    def test_late_completion_stays_in_scheduled_minute(self):
        from concurrent.futures import Future

        class Pool:
            def __enter__(self):
                return self

            def submit(self, fn, index):
                task = Future()
                if index == 59:
                    self.last = task
                else:
                    task.set_result((5., True))
                return task

            def __exit__(self, *args):
                self.last.set_result((100., False))

        now = 0

        def advance(seconds):
            nonlocal now
            now += seconds

        with (patch.object(sustained, "ThreadPoolExecutor", new=lambda **kw: Pool()),
              patch.object(sustained, "perf_counter", new=lambda: now),
              patch.object(sustained, "sleep", new=advance)):
            report = sustained.run(seconds=120, workers=2, rate=1)
        self.assertEqual(report["completed"], 120)
        self.assertEqual(report["dispatch_lag_ms"]["p100"], 0)
        self.assertEqual([m["errors"] for m in report["per_minute"]], [1, 0])
        self.assertEqual([m["completed"] for m in report["per_minute"]], [60, 60])

    def test_busy_worker_skips_without_queueing(self):
        with (patch.object(sustained, "ThreadPoolExecutor") as executor,
              patch.object(sustained, "perf_counter", side_effect=[0,0,0,.1,.49,.5,.5,1]),
              patch.object(sustained, "sleep")):
            task = executor.return_value.__enter__.return_value.submit.return_value
            task.done.return_value = False
            task.result.return_value = (600, True)
            report = sustained.run(seconds=1, workers=1, rate=2)
        self.assertEqual(report["completed"], 1)
        self.assertEqual(report["missed_slots"], {"late": 0, "busy": 1})

    def test_no_catch_up_when_generator_is_late(self):
        with patch.multiple(sustained, SECONDS=1, RATE=2), \
                patch.object(sustained, "perf_counter", side_effect=[0, 1, 1, 1, 1, 1, 1]), \
                patch.object(sustained, "sleep"), patch.object(sustained, "sample") as sample:
            report = sustained.run()
            self.assertEqual(report["skipped"], 2)
            self.assertEqual(report["missed_slots"], {"late": 2, "busy": 0})
            self.assertEqual(report["completed"], 0)
            sample.assert_not_called()


if __name__ == "__main__":
    main()
