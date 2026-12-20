import os
import unittest
from unittest.mock import patch

import pyotp

from app import create_app
from api import auth


class MfaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = create_app()
        cls.client = cls.app.test_client()
        cls.login = dict(username="admin", password=os.environ["ADMIN_PASSWORD"])

    def test_counter_is_consumed_once(self):
        seed = pyotp.random_base32()
        data = dict(self.login, otp=pyotp.TOTP(seed).now())
        with patch.object(auth, "_MFA", {"admin": seed}):
            self.assertEqual(self.client.post("/auth/login", json=self.login).status_code, 401)
            self.assertEqual(self.client.post("/auth/login", json=data).status_code, 200)
            self.assertEqual(self.client.post("/auth/login", json=data).status_code, 401)

    def test_old_password_session_invalid_after_enabling(self):
        token = self.client.post("/auth/login", json=self.login).json["token"]
        with patch.object(auth, "_MFA", {"admin": pyotp.random_base32()}):
            self.assertEqual(self.client.get("/api/stats", headers={"Authorization": "Bearer "+token}).status_code, 401)

    def test_bad_enrollment_stops_startup(self):
        with patch.dict(os.environ, REQUIRE_MFA="1", ADMIN_TOTP_SECRET="", VIEWER_TOTP_SECRET=""):
            with self.assertRaises(RuntimeError):
                auth.mfa_settings()


if __name__ == "__main__":
    unittest.main()
