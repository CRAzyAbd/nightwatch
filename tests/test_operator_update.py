import json
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import bcrypt
import pyotp

from scripts.operator_update import update


class OperatorChanges(unittest.TestCase):
    def test_scoped_replacement(self):
        with TemporaryDirectory() as folder:
            source, output = Path(folder) / "active", Path(folder) / "next"
            users = {n: dict(role=r, seed=pyotp.random_base32(), version=secrets.token_hex(16),
                             hash=bcrypt.hashpw(secrets.token_bytes(16), bcrypt.gensalt()).decode())
                     for n, r in (("alice", "admin"), ("bob", "viewer"))}
            source.write_text(json.dumps(users))
            for action, role in (("remove", None), ("role", "reviewer")):
                with self.assertRaises(ValueError):
                    update(source, output, "alice", action, role)
                self.assertFalse(output.exists())
            for action, role in (("revoke", None), ("role", "reviewer"), ("rotate", None),
                                 ("remove", None), ("add", "viewer")):
                name = "casey" if action == "add" else "bob"
                with patch("scripts.operator_update.getpass", return_value="fixture-only-password"), patch(
                        "sys.stdin.isatty", return_value=True):
                    update(source, output, name, action, role)
                self.assertEqual(output.stat().st_mode & 0o077, 0)
                new = json.loads(output.read_text())
                self.assertEqual(json.loads(source.read_text()), users)
                self.assertEqual(new["alice"], users["alice"])
                if action == "remove":
                    self.assertNotIn("bob", new)
                elif action == "add":
                    self.assertEqual(new["casey"]["role"], "viewer")
                else:
                    self.assertNotEqual(new[name]["version"], users[name]["version"])
                    self.assertEqual(new[name]["role"], role or "viewer")
                    for key in ("hash", "seed"):
                        self.assertEqual(new[name][key] == users[name][key], action != "rotate")
                output.unlink()
            with self.assertRaises(FileExistsError):
                update(source, source, "bob", "remove")
            self.assertEqual(json.loads(source.read_text()), users)


if __name__ == "__main__":
    unittest.main()
