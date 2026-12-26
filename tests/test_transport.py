"""Verify transport reuse separately from per-request state on loopback."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from threading import Thread
import unittest
from unittest.mock import patch

from app import create_app
from benchmark.wordpress_shadow import transport


class UpstreamTests(unittest.TestCase):
    def test_new_visitors_share_no_auth_or_cookies(self):
        received = []

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self):
                received.append((self.client_address, self.headers.get("Cookie"), self.headers.get("Authorization")))
                self.send_response(200)
                self.send_header("Set-Cookie", "session=local")
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args):
                pass

        with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                with patch.dict(os.environ, TARGET_URL=f"http://127.0.0.1:{server.server_port}"):
                    app = create_app()
                with transport(1):
                    first = app.test_client(use_cookies=False).get(
                        "/books", headers={"Authorization": "Bearer fixture", "Cookie": "cart=A"})
                    second = app.test_client().get("/books")
                    self.assertEqual((first.status_code, second.status_code), (200, 200))
                    self.assertEqual(first.headers.get("Set-Cookie"), "session=local")
                    self.assertEqual(received, [(received[0][0], "cart=A", "Bearer fixture"),
                                                (received[0][0], None, None)])
            finally:
                server.shutdown()
                thread.join()


if __name__ == "__main__":
    unittest.main()
