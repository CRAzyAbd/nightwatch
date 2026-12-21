import json
import os
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import bcrypt
import pyotp

from app import create_app
from core.operators import directory


class NamedOperators(unittest.TestCase):
    def test_named_login(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / "private"
            users = {"alice": "admin", "bob": "admin", "casey": "viewer"}
            passwords = {name: secrets.token_hex(16) for name in users}
            rows = {name: dict(role=role, hash=bcrypt.hashpw(passwords[name].encode(), bcrypt.gensalt()).decode(),
                               version=secrets.token_hex(16), seed=pyotp.random_base32())
                    for name, role in users.items()}
            path.write_text(json.dumps(rows))
            with patch.dict(os.environ, OPERATOR_FILE=str(path), ADMIN_PASSWORD=""):
                client = create_app().test_client()
            from api import auth
            self.assertEqual(set(auth._ACCOUNTS), set(users))
            for name, role in users.items():
                data = dict(username=name, password=passwords[name])
                self.assertEqual(client.post("/auth/login", json=data).status_code, 401)
                data["otp"] = pyotp.TOTP(rows[name]["seed"]).now()
                response = client.post("/auth/login", json=data)
                self.assertEqual(response.json["role"], role)
                self.assertEqual(client.post("/auth/login", json=data).status_code, 401)
                headers = {"Authorization": "Bearer " + response.json["token"]}
                self.assertEqual(client.get("/api/policies", headers=headers).status_code,
                                 200 if role == "admin" else 403)
                with patch.dict(auth._VERSIONS, {name: secrets.token_hex(16)}):
                    self.assertEqual(client.get("/api/stats", headers=headers).status_code, 401)
            for invalid in ({"casey": rows["casey"]}, {"admin": rows["alice"]},
                            {"alice": rows["alice"], "bob": rows["alice"]}):
                path.write_text(json.dumps(invalid))
                with self.assertRaises(ValueError):
                    directory(path)


if __name__ == "__main__":
    unittest.main()
