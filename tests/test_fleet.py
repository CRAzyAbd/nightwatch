import unittest
from unittest.mock import patch
from pathlib import Path
from tempfile import TemporaryDirectory

from scripts.fleet import compose, init, summarize, validate
from scripts.check_fleet import demo


class Applications(unittest.TestCase):
    def test_duplicate_ports_and_names(self):
        first, second = demo()
        for bad in (dict(second, name=first["name"]), dict(second, ports=[10000, 10001, 10000]),
                    dict(second, ports=first["ports"]), dict(second, target="http://example.invalid"),
                    dict(second, target="https://example.invalid/path"), dict(second, name="../outside")):
            with self.assertRaises(ValueError):
                validate([first, bad])

    def test_projects_do_not_inherit_shared_credentials(self):
        with TemporaryDirectory() as folder, patch("scripts.fleet.setup_tls.issue"), patch.dict(
                "os.environ", JWT_SECRET_KEY="shared", TARGET_URL="https://other.invalid"):
            path = Path(folder) / "apps"
            init(path, demo())
            with self.assertRaises(FileExistsError):
                init(path, demo())
            self.assertNotEqual((path/"editorial/.env.staging").read_bytes(), (path/"store/.env.staging").read_bytes())
            with patch("scripts.fleet.subprocess.run") as run:
                compose(path, "store", "config", "--quiet")
                settings = run.call_args.kwargs["env"]
                self.assertNotIn("JWT_SECRET_KEY", settings)
                self.assertEqual(settings["TARGET_URL"], "http://target:5001")
                self.assertEqual(settings["POLICY_APP"], "store")
                with self.assertRaises(ValueError):
                    compose(path, "absent", "ps")

    def test_report_summary_keeps_applications_distinct(self):
        apps = validate(demo())
        first, second = [dict(application=name, groups=[], engine_cases=0, start="begin", end="end")
                         for name in apps]
        self.assertEqual(set(summarize(apps, [first, second])), set(apps))
        for records in ([first], [first, first], [first, dict(second, engine_cases=2)]):
            with self.assertRaises(ValueError):
                summarize(apps, records)


if __name__ == "__main__":
    unittest.main()
