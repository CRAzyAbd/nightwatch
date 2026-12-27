"""Exercise connection reuse through the proxy's forwarding path and verify its scope."""
import os
import unittest
from unittest.mock import patch

from flask import Flask
from requests import Request, Session
from requests.adapters import HTTPAdapter

from api.proxy import _forward_request
from app import create_app
from benchmark.upstream_tls import BODY, Catalog, catalog
from core.upstream import ReadConnections, ReadSession, configure


class SecureReads(unittest.TestCase):
    def test_origin_receives_independent_visitor_state(self):
        seen = []

        class Inspect(Catalog):
            def do_GET(self):
                seen.append((self.client_address, self.headers.get("Cookie"), self.headers.get("Authorization")))
                super().do_GET()

        with catalog(Inspect) as server:
            app = Flask(__name__)
            app.config.update(TARGET_URL=f"https://127.0.0.1:{server.server_port}", TRACE_PERCENT=0)
            with patch.dict(os.environ, UPSTREAM_TLS_REUSE="1"):
                configure(app)
            for headers in ({}, {"Cookie": "cart=alpha"}, {"Authorization": "Bearer fixture"}, {}):
                with app.test_request_context("/catalog", headers=headers):
                    response = _forward_request("127.0.0.1", "ALLOW")
                    self.assertEqual((response.status_code, response.data), (200, BODY))
                    self.assertEqual(response.headers["Set-Cookie"], "fixture=example")
            self.assertEqual([v[1:] for v in seen], [(None, None), ("cart=alpha", None),
                                                     (None, "Bearer fixture"), (None, None)])
            self.assertEqual(seen[0][0], seen[3][0])
            self.assertEqual(len(set(v[0] for v in seen)), 3)
            # A fresh TLS handshake must reject the fixture without its trust anchor.
            with patch.dict(os.environ, REQUESTS_CA_BUNDLE="", CURL_CA_BUNDLE=""), app.test_request_context("/catalog"):
                self.assertEqual(_forward_request("127.0.0.1", "ALLOW").status_code, 502)
            self.assertEqual(len(seen), 4)
            app.extensions["upstream_read_connections"].adapter.close()

    def test_proxy_recovers_after_origin_closes_keepalive(self):
        seen = []

        class Closing(Catalog):
            def do_GET(self):
                seen.append(self.client_address)
                if len(seen) == 2:
                    self.close_connection = True
                super().do_GET()

            def end_headers(self):
                if self.close_connection:
                    self.send_header("Connection", "close")
                super().end_headers()

        with catalog(Closing) as server, patch.dict(
                os.environ, UPSTREAM_TLS_REUSE="1", TARGET_URL=f"https://127.0.0.1:{server.server_port}"):
            app = create_app()
            # Each request represents a fresh anonymous visitor through the full WAF route.
            for _ in range(4):
                response = app.test_client(use_cookies=False).get("/catalog")
                self.assertEqual((response.status_code, response.data), (200, BODY))
                self.assertEqual(response.headers["X-Nightwatch-Verdict"], "ALLOW")
            self.assertEqual(len(seen), 4)
            self.assertEqual(seen[0], seen[1])
            self.assertNotEqual(seen[1], seen[2])
            self.assertEqual(seen[2], seen[3])
            app.extensions["upstream_read_connections"].adapter.close()

    def test_only_direct_credential_free_reads_are_eligible(self):
        origin = "https://catalog.invalid"
        connections = ReadConnections(origin)
        with ReadSession(connections) as client, patch.object(Session, "send") as send:
            for method, url, headers, data, proxies in [
                ("POST", origin, {}, b"cart", {}), ("GET", origin, {}, b"data", {}),
                ("GET", origin, {"X-Api-Key": "fixture"}, None, {}),
                ("GET", origin + ".other.invalid", {}, None, {}),
                ("GET", origin, {}, None, {"https": "http://proxy.invalid"})]:
                prepared = Request(method, url, headers=headers, data=data).prepare()
                client.send(prepared, proxies=proxies)
                send.assert_called_with(prepared, proxies=proxies)
                self.assertIsNone(connections.adapter)
            client.send(Request("HEAD", origin).prepare(), proxies={})
            self.assertIsInstance(connections.adapter, HTTPAdapter)
            connections.adapter.close()

    def test_rotation_and_configuration(self):
        app = Flask(__name__)
        app.config["TARGET_URL"] = "http://catalog.invalid"
        with patch.dict(os.environ, UPSTREAM_TLS_REUSE="0"):
            configure(app)
            self.assertNotIn("upstream_read_connections", app.extensions)
        for setting in ("1", "bad"):
            with patch.dict(os.environ, UPSTREAM_TLS_REUSE=setting), self.assertRaises(ValueError):
                configure(app)
        connections = ReadConnections("https://catalog.invalid")
        with patch("core.upstream.monotonic", side_effect=[100, 159, 160]):
            first = connections.acquire((True, None))
            self.assertIs(first, connections.acquire((True, None)))
            with patch.object(first, "close") as close:
                self.assertIsNot(first, connections.acquire((True, None)))
                close.assert_called_once()
            connections.adapter.close()


if __name__ == "__main__":
    unittest.main()
