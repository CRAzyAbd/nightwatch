import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from benchmark.draft_profile import draft
from benchmark.field_validation import labelled
from core import engine, profile


class DraftTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.source = Path(temp.name) / "input.jsonl"
        self.out = Path(temp.name) / "policy.json"

    def test_draft_round_trip(self):
        rows = [json.dumps({"url": f"/items/{i}?color=blue", "label": "benign"}) for i in range(60)]
        self.source.write_text("\n".join(rows))
        summary = draft(self.source, self.out, structured=True)
        self.assertEqual(summary["templates"], 1)
        self.assertNotIn("blue", self.out.read_text())
        self.assertEqual(self.out.stat().st_mode & 0o077, 0)
        with self.assertRaises(FileExistsError):
            draft(self.source, self.out)
        cases = ['{"url":"/items/101?color=red","label":"benign"}',
                 '{"url":"/unlisted","label":"malicious"}']
        with patch.object(engine, "ML_AVAILABLE", False):
            result = labelled(cases, profile.load(self.out), (.01, .5))
        self.assertEqual(result["decision_changes"], {"malicious_ALLOW_to_BLOCK": 1})
        self.assertEqual(result["screen"]["status"], "hold")

    def test_untrusted_rows_never_write_a_profile(self):
        for row in ('{"url":"/","label":"malicious"}',
                    '{"url":"/","label":"malicious","label":"benign"}',
                    '{"url":"/","label":"benign","headers":{"Cookie":"private"}}'):
            self.source.write_text(row)
            with self.assertRaises(ValueError):
                draft(self.source, self.out)
            self.assertFalse(self.out.exists())


if __name__ == "__main__":
    unittest.main()
