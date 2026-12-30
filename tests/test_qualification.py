import json
from datetime import datetime, timedelta, timezone
import unittest

from benchmark.qualification import qualify, reconciled
from benchmark.readiness import CHECKS, MEASURES, assess


class QualificationTests(unittest.TestCase):
    def setUp(self):
        self.now = datetime.now(timezone.utc)
        scope = dict(application="bookshop", policy_revision=7, image="sha256:"+"1"*64, revision="a"*40)
        self.plan = dict(scope, verified_at=self.now.isoformat(), critical_journeys=["checkout"],
                         frozen_at=(self.now - timedelta(hours=2)).isoformat())
        self.plan.update(dict.fromkeys(CHECKS, True))
        self.plan.update({k: dict(observed=1, limit=2) for k in MEASURES})
        self.plan["p95_added_ms"] = dict(limit=3)
        self.row = dict(scope, journey="checkout", timestamp=(self.now-timedelta(minutes=10)).isoformat(),
                        label="benign", shadow_verdict="MONITOR", direct_ms=10, proxy_ms=12, event_id="b"*32)

    def test_mixed_outcomes_and_paired_percentile(self):
        rows = [dict(self.row, event_id=f"{i:032x}", direct_ms=i, proxy_ms=i+2) for i in range(1100)]
        for row in rows[-100:]:
            row["label"] = "malicious"
        for row in rows[-90:]:
            row["shadow_verdict"] = "BLOCK"
        rows[0]["proxy_ms"] = 999
        evidence = qualify(self.plan, map(json.dumps, rows), self.now)
        self.assertEqual(evidence["confusion"], dict(tp=90, tn=1000, fp=0, fn=10))
        self.assertEqual(evidence["p95_added_ms"]["observed"], 2)
        self.assertEqual(assess(evidence)["status"], "operator_review")
        self.assertTrue(reconciled(evidence, self.now, 1))
        self.assertFalse(reconciled(evidence, self.now+timedelta(hours=2), 1))
        self.assertNotIn("event_id", json.dumps(evidence))
        evidence["qualification"]["samples"] += 1
        self.assertFalse(reconciled(evidence, self.now, 1))

    def test_hold_missing_or_blocked_journeys(self):
        row = dict(self.row, shadow_verdict="BLOCK")
        evidence = qualify(self.plan, [json.dumps(row)], self.now)
        self.assertIn("critical_false_blocks", assess(evidence)["holds"])
        evidence = qualify(self.plan, [json.dumps(dict(row, label="malicious"))], self.now)
        self.assertIn("critical_journeys_verified", assess(evidence)["holds"])

    def test_reject_unscoped_reused_or_early_observations(self):
        for delta in (dict(application="other"), dict(policy_revision=True), dict(timestamp=self.plan["frozen_at"]),
                      dict(label="pending"), dict(proxy_ms=float("nan")), dict(body="private")):
            with self.assertRaisesRegex(ValueError, "line 1"):
                qualify(self.plan, [json.dumps(self.row | delta)], self.now)
        with self.assertRaisesRegex(ValueError, "line 2"):
            qualify(self.plan, [json.dumps(self.row)] * 2, self.now)
        with self.assertRaises(ValueError):
            qualify(dict(self.plan, private="value"), [], self.now)


if __name__ == "__main__":
    unittest.main()
