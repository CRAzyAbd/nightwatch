import json
import unittest

from benchmark.health import public_health, score
from benchmark.readiness import CHECKS, DOCS, MEASURES, assess, public_report


class ReadinessTests(unittest.TestCase):
    def setUp(self):
        self.evidence = dict(confusion=dict(tp=90, fp=0, tn=1000, fn=10), critical_false_blocks=0)
        self.evidence.update(dict.fromkeys(CHECKS, True))
        for key in MEASURES:
            self.evidence[key] = dict(observed=2, limit=2)

    def test_complete_evidence_only_advances_to_review(self):
        self.assertEqual(assess(self.evidence)["status"], "operator_review")
        for key in (*CHECKS, *MEASURES, "critical_false_blocks"):
            partial = self.evidence.copy()
            del partial[key]
            self.assertIn(key, assess(partial)["holds"])
        for value in (True, -1, None, 3, float("nan")):
            self.evidence["restore_seconds"]["observed"] = value
            self.assertIn("restore_seconds", assess(self.evidence)["holds"])

    def test_check_counts_keep_failures_and_missing_evidence_separate(self):
        self.assertEqual(score(assess(self.evidence), self.evidence)["percent"], 100)
        del self.evidence["operator_assigned"]
        self.evidence["restore_seconds"]["observed"] = 3
        self.evidence["confusion"]["tn"] = 0
        report = assess(self.evidence)
        result = score(report, self.evidence)
        self.assertEqual(result["passed"], 12)
        self.assertEqual(result["failed"], 1)
        self.assertEqual(result["missing"], 2)
        self.assertEqual(result["groups"]["recovery"]["failed"], ["restore_seconds"])
        self.assertEqual(result["groups"]["detection"]["missing"], ["false_block_upper_bound"])
        self.assertEqual(report["status"], "hold")
        with self.assertRaises(ValueError):
            score(report | dict(holds=["new_gate"]), self.evidence)

    def test_public_health_matches_sources(self):
        report = public_health()
        self.assertEqual(json.loads((DOCS / "deployment-health.json").read_text()), report)
        for data in report["applications"].values():
            self.assertEqual(data["status"], "hold")
            self.assertEqual(data["health"]["total"], 15)
            self.assertEqual(data["health"]["missing"], 13)
        for run in report["isolated_https"].values():
            self.assertEqual(run["failures"], ["schedule"])

    def test_small_or_missing_samples(self):
        for n in (0, 180):
            self.evidence["confusion"]["tn"] = n
            self.assertIn("false_block_upper_bound", assess(self.evidence)["holds"])
        self.evidence["confusion"]["tp"] = True
        with self.assertRaises(ValueError):
            assess(self.evidence)

    def test_published_counts_exclude_advisories(self):
        report = public_report()
        self.assertEqual(json.loads((DOCS / "readiness.json").read_text()), report)
        api = json.loads((DOCS / "api-shadow.json").read_text())["test"]
        for row in [*api["workers"].values(), api["wider_margin"]]:
            for label, hits, misses in (("benign", "fp", "tn"), ("malicious", "tp", "fn")):
                counts = report["crapi"]["confusion"]
                self.assertEqual(row[label]["block"], counts[hits])
                self.assertEqual(sum(row[label].values()), counts[hits] + counts[misses])
        assets = json.loads((DOCS / "wordpress-assets.json").read_text())
        previous = json.loads((DOCS / "empty-comment.json").read_text())
        for split in ("development", "test"):
            self.assertEqual(assets[split]["baseline"]["confusion"], previous[split]["candidate"]["confusion"])
            changes = assets[split]["changed_blocks"]
            self.assertEqual(changes["added_benign"], 0)
            self.assertEqual(changes["removed_malicious"], 0)
            self.assertGreater(changes["added_malicious"], 0)

    def test_public_evidence_cannot_qualify_a_private_service(self):
        for row in public_report().values():
            self.assertIn("independent_later_labels", row["holds"])
            self.assertEqual(row["status"], "hold")


if __name__ == "__main__":
    unittest.main()
