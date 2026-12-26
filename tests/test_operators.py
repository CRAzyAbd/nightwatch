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
from storage.db import log_request
from api.audit import AuditEvent


class NamedOperators(unittest.TestCase):
    def test_named_login(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / "private"
            users = {"alice": "admin", "bob": "admin", "casey": "viewer", "drew": "reviewer"}
            passwords = {name: secrets.token_hex(16) for name in users}
            rows = {name: dict(role=role, hash=bcrypt.hashpw(passwords[name].encode(), bcrypt.gensalt()).decode(),
                               version=secrets.token_hex(16), seed=pyotp.random_base32())
                    for name, role in users.items()}
            path.write_text(json.dumps(rows))
            with patch.dict(os.environ, OPERATOR_FILE=str(path), ADMIN_PASSWORD=""):
                client = create_app().test_client()
            with client.application.app_context():
                log_request(dict(verdict="BLOCK", review_scope=(client.application.config["POLICY_APP"], 0)), {})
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
                if role == "reviewer":
                    for url in ("stats", "reviews", "reviews/history", "reviews/recommendations"):
                        self.assertEqual(client.get("/api/" + url, headers=headers).status_code, 200)
                    for url in ("audit", "reviews/report"):
                        self.assertEqual(client.get("/api/" + url, headers=headers).status_code, 403)
                    for url in ("analyze", "policies", "blocklist/add", "blocklist/remove"):
                        self.assertEqual(client.post("/api/" + url, headers=headers, json={}).status_code, 403)
                    case = client.get("/api/reviews", headers=headers).json["items"][0]
                    claimed = client.post(f"/api/reviews/{case['id']}/workflow", headers=headers,
                                          json={"base": 0, "action": "claim"})
                    self.assertEqual(claimed.status_code, 201)
                    self.assertEqual(claimed.json["owner"], name)
                    path_action = f"/api/reviews/{case['id']}/workflow"
                    escalated = client.post(path_action, headers=headers, json={"base": 1, "action": "escalate"})
                    self.assertEqual(escalated.status_code, 201)
                    self.assertEqual(escalated.json["actions"], [])
                    denied = client.post(path_action, headers=headers, json={"base": 2, "action": "accept"})
                    self.assertEqual(denied.status_code, 403)
                    labeled = client.post(f"/api/reviews/{case['id']}", headers=headers,
                                          json={"base": 0, "label": "benign"})
                    self.assertEqual(labeled.status_code, 201)
                    with client.application.app_context():
                        event = AuditEvent.query.filter_by(action="api.feedback", actor=name).one()
                        self.assertEqual((event.role, event.status), ("reviewer", 201))
                with patch.dict(auth._VERSIONS, {name: secrets.token_hex(16)}):
                    self.assertEqual(client.get("/api/stats", headers=headers).status_code, 401)
            for invalid in ({"casey": rows["casey"]}, {"admin": rows["alice"]},
                            {"alice": rows["alice"], "bob": rows["alice"]}):
                path.write_text(json.dumps(invalid))
                with self.assertRaises(ValueError):
                    directory(path)


if __name__ == "__main__":
    unittest.main()
