from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import subprocess as sp
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from benchmark.readiness import CHECKS, MEASURES
from benchmark.release_check import check
from scripts.release_signature import sign
from scripts.rollout import roll, verify_recovery


class CandidateTests(unittest.TestCase):
    def setUp(self):
        self.now = datetime.now(timezone.utc)
        identity = dict(image="sha256:" + "1"*64, revision="a"*40)
        self.inventory = dict(identity, profile="rules")
        original = dict.fromkeys(("peer", "waf"), "sha256:" + "2"*64)
        self.receipt = dict(identity, schema="nightwatch.rollback.v2", verified_at=self.now.isoformat(),
                            https_ready=True, replica_decisions_verified=True, policy_revision=2,
                            previous=original, restored=original.copy())
        self.evidence = dict(identity, policy_revision=4, application="demo", verified_at=self.now.isoformat(),
                             confusion=dict(tp=90, fp=0, tn=1000, fn=10), critical_false_blocks=0)
        self.evidence.update(frozen_at=(self.now - timedelta(hours=1)).isoformat(), critical_journeys=["login"],
                             qualification=dict(samples=1100, covered=["login"], first=self.now.isoformat(),
                                                last=self.now.isoformat()))
        self.evidence.update(dict.fromkeys(CHECKS, True))
        self.evidence.update({k: dict(observed=1, limit=2) for k in MEASURES})

    def test_reject_incomplete_mismatched_or_stale_records(self):
        for delta in (dict(schema="nightwatch.rollback.v1"), dict(replica_decisions_verified=1),
                      dict(policy_revision=-1), dict(policy_revision=False), dict(https_ready=1), dict(previous={}), dict(image="other"), dict(restored={}),
                      dict(verified_at=(self.now - timedelta(hours=2)).isoformat()),
                      dict(verified_at=(self.now + timedelta(hours=1)).isoformat())):
            result = check(self.inventory, self.receipt | delta, self.evidence, "demo", 4, 1, self.now)
            self.assertEqual(result["status"], "hold")
        for delta in (dict(qualification={}), dict(application="other"), dict(policy_revision=True), dict(verified_at="invalid"),
                      dict(revision="0"*40), dict(rollback_verified=False), dict(critical_false_blocks=1)):
            result = check(self.inventory, self.receipt, self.evidence | delta, "demo", 4, 1, self.now)
            self.assertEqual(result["status"], "hold")

    def test_high_score_never_clears_a_scope_failure(self):
        result = check(self.inventory, self.receipt, self.evidence, "other", 4, 1, self.now)
        self.assertEqual(result["health"]["passed"], 22)
        self.assertEqual(result["health"]["total"], 23)
        self.assertEqual(result["health"]["groups"]["release"]["failed"], ["application_scope"])
        self.assertEqual(result["status"], "hold")

    def test_signed_files_and_modified_evidence(self):
        with TemporaryDirectory() as tmp:
            key, public = Path(tmp)/"key", Path(tmp)/"pub"
            sp.run(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                    "-out", key], check=True)
            sp.run(["openssl", "pkey", "-in", key, "-pubout", "-out", public], check=True)
            args = [sys.executable, "-m", "benchmark.release_check", "--trusted-key", public,
                    "--application", "demo", "--policy-revision", "4", "--max-age-hours", "1"]
            for name in ("inventory", "receipt", "evidence"):
                path = Path(tmp)/name
                path.write_text(json.dumps(getattr(self, name)))
                sign(path, key)
                args.extend(["--" + name, path])
            result = json.loads(sp.check_output(args))
            self.assertEqual(result["status"], "operator_review")
            self.assertEqual(result["health"]["percent"], 100)
            (Path(tmp)/"evidence").write_text("{}")
            self.assertNotEqual(sp.run(args, capture_output=True).returncode, 0)

    def test_readiness_exit_restores_every_replica_and_rechecks_health(self):
        originals = {"peer": "one", "waf": "two"}
        active = originals.copy()
        verify = Mock()
        with self.assertRaises(SystemExit):
            roll(originals, "next", active.__setitem__, Mock(side_effect=[None, SystemExit(1)]), verify)
        self.assertEqual(active, originals)
        verify.assert_called_once()
        with patch("scripts.rollout.current", side_effect=active.get), patch("scripts.rollout.ready") as ready:
            self.assertEqual(verify_recovery(originals), originals)
            ready.assert_called_once()
            active["peer"] = "wrong"
            with self.assertRaises(RuntimeError):
                verify_recovery(originals)


if __name__ == "__main__":
    unittest.main()
