import unittest
from pathlib import Path
from unittest.mock import patch

from benchmark import public_apps, recovery


class RecoveryTests(unittest.TestCase):
    def test_added_and_recovered_are_separate(self):
        data = recovery.compare([(1, True, False, True), (1, False, False, True),
                                 (1, True, True, False), (1, True, False, False),
                                 (0, False, False, True), (0, True, True, False)])
        self.assertEqual(data["added_positive"], 2)
        self.assertEqual(data["recovered_positive"], 1)
        self.assertEqual(data["combined_positive"], 3)
        self.assertEqual(data["lost_vs_original_positive"], 1)
        self.assertEqual(data["added_benign"], 1)
        self.assertEqual(data["combined_benign"], 2)

    def test_excludes_overlap_duplicates_and_conflicts(self):
        def key(i):
            return ("GET", "/" + str(i), "", "")
        rows = [("wordpress", "score", label, key(i)) for i, label in
                [(1, "benign"), (2, "malicious"), (2, "benign"), (3, "benign"), (3, "benign")]]
        with patch.object(public_apps, "sr_rows", return_value=rows):
            data, stats = recovery.development(Path("."), {recovery.text(public_apps.request(key(1)))})
        self.assertEqual(data, [(recovery.text(public_apps.request(key(3))), 0)])
        self.assertEqual(stats, dict(conflicting_inputs=1, overlap_removed=1))


if __name__ == "__main__":
    unittest.main()
