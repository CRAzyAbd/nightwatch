"""Check model identity and replay stored shadow observations."""
import hashlib
import json
from pathlib import Path
import unittest

from benchmark.wordpress_sql_challenger import probability

ROOT = Path(__file__).resolve().parents[1]


class ShadowEvidenceTests(unittest.TestCase):
    def test_frozen_bundle_matches_both_rehearsals(self):
        raw = (ROOT / "benchmark/wordpress-sql-challenger.json").read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        model = json.loads(raw)
        replay = json.loads((ROOT / "docs/wordpress-sql-model-replay.json").read_text())
        self.assertEqual(replay["bundle_sha256"], digest)
        live = json.loads((ROOT / "docs/wordpress-sql-live-shadow.json").read_text())["sql_validation"]
        self.assertEqual(len(live["observations"]), sum(live["counts"].values()))
        for row in live["observations"]:
            self.assertEqual(row["bundle_sha256"], digest)
            score = probability(model, row["features"])
            self.assertAlmostEqual(score, row["score"])
            self.assertEqual(score < model["review_below"], row["proposed_review"])


if __name__ == "__main__":
    unittest.main()
