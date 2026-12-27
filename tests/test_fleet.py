import unittest
from unittest.mock import patch
from pathlib import Path
from tempfile import TemporaryDirectory

from scripts.fleet import compose, init, rollout, summarize, wait_ready, validate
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

    def test_rollout_checks_every_project_then_stops_on_failure(self):
        with TemporaryDirectory() as tmp:
            folder = Path(tmp) / "apps"
            init(folder, demo())
            with patch("scripts.fleet.compose") as run, patch("scripts.fleet.wait_ready") as ready:
                rollout(folder)
                self.assertEqual([c.args[2] for c in run.call_args_list], ["config", "config"])
                ready.assert_not_called()
                run.reset_mock()
                ready.side_effect = RuntimeError("unready")
                with self.assertRaises(RuntimeError):
                    rollout(folder, deploy=True)
                self.assertEqual([(c.args[1], c.args[2]) for c in run.call_args_list],
                                 [("editorial", "config"), ("store", "config"), ("editorial", "up")])
                run.reset_mock()
                (folder / "store/.env.mfa").unlink()
                with self.assertRaises(ValueError):
                    rollout(folder, deploy=True)
                self.assertEqual([c.args[2] for c in run.call_args_list], ["config"])

    def test_readiness_rejects_redirects_and_uses_only_own_certificate(self):
        with patch("scripts.fleet.requests.Session") as session, patch("scripts.fleet.sleep"):
            client = session.return_value.__enter__.return_value
            response = client.get.return_value
            response.json.return_value = {"status": "ready"}
            from unittest.mock import PropertyMock
            type(response).status_code = PropertyMock(side_effect=[302, 200])
            wait_ready(Path("store"), 29080)
            self.assertEqual(client.get.call_count, 2)
            self.assertFalse(client.trust_env)
            client.get.assert_called_with("https://127.0.0.1:29080/readyz", verify="store/.tls/server.crt",
                                          timeout=5, allow_redirects=False)

    def test_report_summary_keeps_applications_distinct(self):
        apps = validate(demo())
        first, second = [dict(application=name, groups=[], engine_cases=0, start="begin", end="end")
                         for name in apps]
        data = summarize(apps, [dict(first, active_escalations=2), second])
        self.assertEqual(set(data), set(apps))
        self.assertEqual(data[first["application"]]["active_escalations"], 2)
        self.assertIsNone(data[second["application"]]["active_escalations"])
        for bad in (-1, True, None, "1"):
            with self.assertRaises(ValueError):
                summarize(apps, [dict(first, active_escalations=bad), second])
        for records in ([first], [first, first], [first, dict(second, engine_cases=2)]):
            with self.assertRaises(ValueError):
                summarize(apps, records)


if __name__ == "__main__":
    unittest.main()
