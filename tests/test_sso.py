"""Synthetic OIDC provider. No network calls or retained identity material."""
import base64
import hashlib
import json
import os
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import bcrypt
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
import jwt
import pyotp

from app import create_app
from api import sso


class ProviderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.cfg = dict(issuer="https://id.example.invalid", client_id="nightwatch",
                       authorization_endpoint="https://id.example.invalid/start",
                       token_endpoint="https://id.example.invalid/exchange",
                       client_secret=secrets.token_urlsafe(), subjects={"stable-id": "casey"},
                       public_key=cls.key.public_key().public_bytes(
                           Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode(),
                       redirect_uri="https://ops.example.invalid/auth/sso/callback", acr="fixture-mfa")
        cls.rows = {}
        cls.password = secrets.token_hex(16)
        for user, role in (("casey", "reviewer"), ("operator", "admin")):
            cls.rows[user] = dict(role=role, hash=bcrypt.hashpw(cls.password.encode(), bcrypt.gensalt()).decode(),
                                  seed=pyotp.random_base32(), version=secrets.token_hex(16))
        with TemporaryDirectory() as tmp:
            path, directory = Path(tmp) / "provider", Path(tmp) / "users"
            path.write_text(json.dumps(cls.cfg))
            directory.write_text(json.dumps(cls.rows))
            with patch.dict(os.environ, OIDC_FILE=str(path), OPERATOR_FILE=str(directory)), patch.object(
                    sso, "backend"):
                cls.app = create_app()
        cls.client = cls.app.test_client()

    def setUp(self):
        self.states = {}
        self.cache = self.enterContext(patch.object(sso, "backend")).return_value
        self.cache.set.side_effect = lambda k, v, ex: self.states.update({k: v})
        self.cache.getdel.side_effect = lambda k: self.states.pop(k, None)
        self.enterContext(patch.object(sso, "count_attempt", return_value=1))
        self.send = self.enterContext(patch.object(sso.requests, "Session")).return_value.__enter__.return_value.post

    def start(self, **claims):
        result = self.client.post("/auth/sso/start")
        self.assertEqual(result.status_code, 200)
        self.assertEqual(self.cache.set.call_args.kwargs["ex"], 300)
        url = result.json["url"]
        self.assertNotIn(result.json["proof"], url)
        params = parse_qs(urlsplit(url).query)
        self.assertEqual(params["code_challenge_method"], ["S256"])
        self.challenge = params["code_challenge"][0]
        now = int(time.time())
        data = dict(sub="stable-id", iss=self.cfg["issuer"], aud="nightwatch", nonce=params["nonce"][0],
                    iat=now, exp=now+1800, acr="fixture-mfa", role="admin")
        data.update(claims)
        self.send.return_value.status_code = 200
        self.send.return_value.headers = {"Content-Type": "application/json; charset=utf-8"}
        body = json.dumps({"id_token": jwt.encode(data, self.key, algorithm="RS256")}).encode()
        self.send.return_value.iter_content.return_value = [body[:100], body[100:]]
        return dict(code="fixture", proof=result.json["proof"], state=params["state"][0])

    def finish(self, data):
        return self.client.post("/auth/sso/complete", json=data)

    def test_mapped_operator_session(self):
        flow = self.start()
        result = self.finish(flow)
        self.assertEqual(result.status_code, 200)
        self.assertEqual(result.json["role"], "reviewer")
        self.assertEqual(result.json["expires_in"], 600)
        verifier = self.send.call_args.kwargs["data"]["code_verifier"]
        self.assertEqual(base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("="),
                         self.challenge)
        self.assertFalse(self.send.call_args.kwargs["allow_redirects"])
        self.assertEqual(self.finish(flow).status_code, 401)
        self.send.assert_called_once()
        headers = dict(Authorization="Bearer " + result.json["token"])
        self.assertEqual(self.client.get("/api/reviews", headers=headers).status_code, 200)
        self.assertEqual(self.client.get("/api/policies", headers=headers).status_code, 403)
        self.assertEqual(self.client.post("/auth/refresh", headers=headers).status_code, 403)
        with patch.dict(self.app.extensions["oidc"]["bindings"], clear=True):
            self.assertEqual(self.client.get("/api/stats", headers=headers).status_code, 401)
        self.assertEqual(self.client.post("/auth/logout", headers=headers).status_code, 200)
        self.assertEqual(self.client.get("/api/stats", headers=headers).status_code, 401)

    def test_provider_and_browser_checks(self):
        for bad in (dict(acr="password"), dict(sub="unknown"), dict(nonce="wrong"),
                    dict(aud="other"), dict(iss="https://other.invalid"), dict(azp="other"),
                    dict(exp=int(time.time())-1), dict(iat=int(time.time())-400)):
            self.assertEqual(self.finish(self.start(**bad)).status_code, 401)
        flow = self.start()
        self.send.reset_mock()
        self.assertEqual(self.finish(dict(flow, proof=secrets.token_urlsafe(32))).status_code, 401)
        self.send.assert_not_called()
        self.send.return_value.status_code = 302
        self.assertEqual(self.finish(flow).status_code, 401)
        callback = self.client.get("/auth/sso/callback?code=example-only")
        self.assertNotIn(b"example-only", callback.data)
        self.assertEqual(callback.headers["Cache-Control"], "no-store")
        self.assertIn("frame-ancestors 'none'", callback.headers["Content-Security-Policy"])

    def test_provider_failure_consumes_state_and_closes_response(self):
        for kind in ("oversize", "duplicate", "malformed", "error", "media", "timeout"):
            with self.subTest(kind=kind):
                flow = self.start()
                reply = self.send.return_value
                reply.close.reset_mock()
                body = b"".join(reply.iter_content.return_value)
                if kind == "oversize":
                    reply.iter_content.return_value = [body, b" " * sso.MAX_RESPONSE]
                elif kind == "duplicate":
                    reply.iter_content.return_value = [b'{"id_token": "bad",', body[1:]]
                elif kind == "malformed":
                    reply.iter_content.return_value = [b"[" * 2000]
                elif kind == "error":
                    reply.iter_content.return_value = [b'{"error":"failed",', body[1:]]
                elif kind == "media":
                    reply.headers = {"Content-Type": "text/html"}
                else:
                    reply.iter_content.side_effect = sso.requests.Timeout()
                self.send.reset_mock()
                self.assertEqual(self.finish(flow).status_code, 401)
                self.assertEqual(self.finish(flow).status_code, 401)
                self.send.assert_called_once()
                reply.close.assert_called_once()
                self.assertTrue(self.send.call_args.kwargs["stream"])
                reply.iter_content.side_effect = None

    def test_untrusted_key_and_insecure_configuration(self):
        other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        with patch.dict(self.app.extensions["oidc"], key=other.public_key()):
            self.assertEqual(self.finish(self.start()).status_code, 401)
        with TemporaryDirectory() as folder:
            path = Path(folder) / "provider"
            for change in (dict(issuer="http://id.example.invalid"),
                           dict(redirect_uri="https://ops.example.invalid/ui"),
                           dict(subjects={"one": "casey", "two": "casey"}),
                           dict(subjects={"one": "unknown"})):
                path.write_text(json.dumps(dict(self.cfg, **change)))
                with patch.dict(os.environ, OIDC_FILE=str(path)), self.assertRaises(ValueError):
                    sso.configure(self.app, self.rows)

    def test_mapped_password_login_disabled(self):
        data = dict(username="casey", password=self.password, otp=pyotp.TOTP(self.rows["casey"]["seed"]).now())
        self.assertEqual(self.client.post("/auth/login", json=data).status_code, 401)


if __name__ == "__main__":
    unittest.main()
