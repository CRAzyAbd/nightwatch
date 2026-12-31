import unittest

from core.alerts import advisories
from storage.db import log_request
from tests.test_reviews import client


class AdvisoryTests(unittest.TestCase):
    def test_independent_sources_and_scores(self):
        base = dict(url="/catalog", method="GET", ip="192.0.2.10", verdict="ALLOW",
                    shadow_verdict=None, ml_score=.92, ml_agreement=None, risk_score=.4,
                    timestamp="2026-01-01T12:00:00+00:00", ml_review=True)
        rows = [dict(base, id=i) | diff for i, diff in enumerate([
            {}, {}, {"ip": "192.0.2.11"}, {"ml_score": .93}, {"shadow_verdict": "ALLOW"},
            {"url": "/books"}, {"ml_review": False}])]
        data = advisories(rows)
        self.assertEqual((data["rows"], data["collapsed"]), (5, 1))
        self.assertNotIn("catalog", str(data))
        self.assertNotIn("192.0", str(data))

    def test_replay_never_groups_across_pages(self):
        from benchmark.alert_volume import measure
        row = dict(url="/catalog", method="GET", verdict="ALLOW", shadow_verdict=None,
                   ml_score=.92, ml_agreement=None, risk_score=.4, ml_review=True)
        events = [("2026-01-01T00:00:00+00:00", i, 0, row) for i in range(51)]
        self.assertEqual(measure(events, 50), dict(pages=2, alerts=51, folded=49, visible=2))

    def test_ground_truth_cannot_change_the_representative(self):
        from benchmark.alert_volume import measure
        row = dict(url="/catalog", method="GET", verdict="ALLOW", shadow_verdict=None,
                   ml_score=.92, ml_agreement=None, risk_score=.4, ml_review=True)
        events = [("2026-01-01T00:00:00+00:00", i, 0, row) for i in range(4)]
        labels = {0: "malicious", 1: "benign", 2: "benign", 3: "malicious"}
        result = measure(events, 2, labels)
        self.assertEqual(result, dict(pages=2, alerts=4, visible=2, folded=2, positive_advisories=2,
                                      positive_representatives=1, mixed_groups=2, positives_behind_benign=1))

    def test_only_aggregate_behavior(self):
        from api.operations import DENIALS, AUTH_CONTEXT
        c = client("shop")
        def sample():
            return c.get("/api/dashboard/data").json["behavior"]
        before = sample()
        AUTH_CONTEXT.labels("service", "deny", "denied_success").inc()
        DENIALS.labels("repeated").inc()
        DENIALS.labels("unattributed").inc()
        after = sample()
        self.assertEqual(after["instance"], before["instance"])
        self.assertEqual(after["scope"], "worker")
        self.assertNotIn("service", str(after))
        for key in ("denied", "mismatch", "repeated_denials", "gaps"):
            self.assertEqual(after["counts"][key], before["counts"][key]+1)

    def test_dashboard_limits_to_visible_page(self):
        c = client("shop")
        with c.application.app_context():
            for i in range(55):
                log_request(dict(verdict="ALLOW", ml_score=.91), dict(ip="192.0.2.1", url="/cart?hidden=1"))
        report = c.get("/api/dashboard/data").json
        self.assertEqual(len(report["recent_logs"]), 50)
        self.assertEqual(report["advisory_groups"]["collapsed"], 49)
        self.assertEqual(set(report["advisory_groups"]["groups"][0]["ids"]),
                         {row["id"] for row in report["recent_logs"]})
        self.assertNotIn("hidden=1", str(report))


if __name__ == "__main__":
    unittest.main()
