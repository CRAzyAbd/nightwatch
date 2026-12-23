from datetime import datetime, timezone
import unittest

from scripts.scan_release import check_db, summarize, os_version


class ScanTests(unittest.TestCase):
    def test_missing_or_mismatched_evidence(self):
        data = dict(image="local", system={"lib:arm64": "1"}, python=[dict(name="Foo_Bar", version="2")])
        os = dict(Type="debian", Packages=[dict(Name="lib", Version="1")])
        py = dict(Type="python-pkg", Packages=[dict(Name="foo-bar", Version="2")], Vulnerabilities=[
            dict(Severity="HIGH"), dict(Severity="LOW", FixedVersion="2")])
        report = dict(Metadata=dict(ImageID="local", OS=dict(Family="debian")), Results=[os, py])
        self.assertEqual(summarize(data, report)["python-pkg"],
                         dict(packages=1, findings={"HIGH": 1, "LOW": 1}, with_fix=1))
        with self.assertRaises(ValueError):
            summarize(dict(image="other"), report)
        for results in ([os], [py], [], [os, os, py], [os, dict(py, Packages=[])]):
            with self.assertRaises(ValueError):
                summarize(data, dict(report, Results=results))

        alpine = dict(data, distribution="alpine")
        with self.assertRaises(ValueError):
            summarize(alpine, report)
        report["Metadata"]["OS"]["Family"] = "alpine"
        os["Type"] = "alpine"
        self.assertEqual(summarize(alpine, report)["alpine"]["packages"], 1)
        with self.assertRaises(ValueError):
            summarize(dict(alpine, system={"lib": "2"}), report)
        with self.assertRaises(ValueError):
            summarize(dict(alpine, python=[dict(name="other", version="2")]), report)

    def test_debian_epoch_and_revision(self):
        self.assertEqual(os_version(dict(Version="2.5.2", Epoch=1, Release="3")), "1:2.5.2-3")

    def test_expired_or_future_database(self):
        metadata = dict(UpdatedAt="2025-01-02T00:00:00Z", NextUpdate="2025-01-03T00:00:00Z")
        check_db(metadata, datetime(2025, 1, 2, tzinfo=timezone.utc))
        for day in (1, 3):
            with self.assertRaises(ValueError):
                check_db(metadata, datetime(2025, 1, day, tzinfo=timezone.utc))


if __name__ == "__main__":
    unittest.main()
