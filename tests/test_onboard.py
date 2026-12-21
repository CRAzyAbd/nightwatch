import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from app import create_app
from core.deployment import origin
from scripts.onboard import prepare


class OnboardingTests(unittest.TestCase):
    def test_private_overlay(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            with self.assertRaises(ValueError):
                prepare(root, "blog", "http://target:5001")
            path = prepare(root, "blog", "http://target:5001/", True)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertIn("WAF_MODE=shadow\nPOLICY_ALLOW_BLOCKS=0", path.read_text())
            with self.assertRaises(FileExistsError):
                prepare(root, "blog", "https://another.example")
            with self.assertRaises(ValueError):
                prepare(root, "../blog", "https://example.test")

    def test_origin(self):
        self.assertEqual(origin("https://[::1]:8443/"), "https://[::1]:8443")
        for value in ("", "https://host:0", "https://host:65536", "https://user@host",
                      "https://host/path", "https://host?x", "https://host#x", "https://host\nX=2",
                      "https://host:", "file:///tmp", "https://$host"):
            with self.assertRaises(ValueError):
                origin(value)

    def test_target_is_fixed(self):
        with patch.dict(os.environ, TARGET_URL="https://Shop.example:8443/"):
            client = create_app().test_client()
        with patch("api.proxy.req_lib.request") as send:
            send.return_value.content = b"books"
            send.return_value.status_code = 200
            client.get("/books?page=2", headers={"Host": "blog.example"})
            self.assertEqual(send.call_args.kwargs["url"], "https://shop.example:8443/books?page=2")
            self.assertEqual(send.call_args.kwargs["headers"]["Host"], "shop.example:8443")


if __name__ == "__main__":
    unittest.main()
