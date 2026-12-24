import unittest

from scripts.release import apk_versions, verify_lock, version_tag
from scripts.rollout import roll


class ReleaseTests(unittest.TestCase):
    def test_apk2_records_and_lock_coverage(self):
        self.assertEqual(apk_versions("P:a\nV:1\nF:path\n\nP:b\nV:3-r1"), {"a": "1", "b": "3-r1"})
        for database in ("", "V:1", "P:a\nV:1\n\nP:a\nV:2"):
            with self.assertRaises(ValueError):
                apk_versions(database)
        expected = [{"name": "my_pkg", "version": "1"}]
        verify_lock(expected, "# example\nMy-Pkg==1 --hash=sha256:example")
        for lock in ("", "my-pkg==2", "my-pkg==1\nother==5"):
            with self.assertRaises(ValueError):
                verify_lock(expected, lock)

    def test_rollback_includes_a_partial_update(self):
        previous = {"peer": "a", "waf": "b"}
        calls = []

        def replace(name, image):
            calls.append((name, image))
            if name == "waf" and image == "new":
                raise ValueError("Unhealthy")

        with self.assertRaises(ValueError):
            roll(previous, "new", replace, lambda name: None)
        self.assertEqual(calls, [("peer", "new"), ("waf", "new"), ("waf", "b"), ("peer", "a")])

    def test_rollback_failure_is_not_success(self):
        calls = []

        def replace(name, image):
            calls.append((name, image))
            if image == "b":
                raise ValueError("Cannot restore")

        def reject(name):
            if name == "waf":
                raise ValueError("Candidate rejected")

        with self.assertRaisesRegex(RuntimeError, "Incomplete rollback"):
            roll({"peer": "a", "waf": "b"}, "new", replace, reject)
        self.assertEqual(calls[-1], ("peer", "a"))

    def test_success_keeps_candidate(self):
        active = {}
        roll({"peer": "a", "waf": "b"}, "next", active.__setitem__, lambda name: None)
        self.assertEqual(active, {"peer": "next", "waf": "next"})

    def test_version_names_are_qualified(self):
        self.assertEqual(version_tag("v1.3.0", "a" * 40), "nightwatch-local:v1.3.0-aaaaaaaaaaaa")
        for name in ("latest", "v01.0.0", "v1.2", "other/image:v1.0.0", "v1.2.3 extra"):
            with self.assertRaises(ValueError):
                version_tag(name, "a" * 40)
        with self.assertRaises(ValueError):
            version_tag("v1.0.0", "HEAD")


if __name__ == "__main__":
    unittest.main()
