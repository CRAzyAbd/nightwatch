"""Time buffered upstream forwarding on a loopback HTTP/1.1 TLS server."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import math
import os
from pathlib import Path
import socket
import ssl
from tempfile import TemporaryDirectory
from threading import Lock, Thread
from time import perf_counter
from unittest.mock import patch

from flask import Flask
from scripts.setup_tls import issue

BODY = b"catalog item\n" * 128


class Catalog(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def setup(self):
        # Negotiate TLS inside each handler thread so handshakes can overlap.
        self.request = self.server.tls.wrap_socket(self.request, server_side=True)
        super().setup()

    def finish(self):
        try:
            super().finish()
        finally:
            self.request.close()

    def do_GET(self):
        with self.server.guard:
            self.server.visits[self.client_address] += 1
        self.send_response(200)
        self.send_header("Content-Length", str(len(BODY)))
        self.send_header("Set-Cookie", "fixture=example")
        self.end_headers()
        self.wfile.write(BODY)

    def log_message(self, *args):
        pass


class Server(ThreadingHTTPServer):
    request_queue_size = 64

    # Avoid benchmarking the interaction of delayed ACKs and two small writes.
    def get_request(self):
        conn, address = super().get_request()
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        return conn, address


@contextmanager
def catalog(handler=Catalog):
    with TemporaryDirectory() as tmp:
        folder = Path(tmp)
        issue(folder)
        with Server(("127.0.0.1", 0), handler) as server:
            server.visits = Counter()
            server.guard = Lock()
            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls.load_cert_chain(folder / "server.crt", folder / "server.key")
            server.tls = tls
            worker = Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                with patch.dict(os.environ, REQUESTS_CA_BUNDLE=str(folder / "server.crt"),
                                NO_PROXY="*", no_proxy="*", NETRC=str(folder / "absent")):
                    yield server
            finally:
                server.shutdown()
                worker.join()


def window(server, clients, count, reuse=False):
    from core.upstream import configure
    from api.proxy import _forward_request
    app = Flask(__name__)
    app.config.update(TARGET_URL=f"https://127.0.0.1:{server.server_port}", TRACE_PERCENT=0)
    with patch.dict(os.environ, UPSTREAM_TLS_REUSE=str(int(reuse))):
        configure(app)
    with server.guard:
        server.visits.clear()

    def fetch(_):
        with app.test_request_context("/catalog"):
            start = perf_counter()
            response = _forward_request("127.0.0.1", "ALLOW")
            elapsed = (perf_counter() - start) * 1000
            if response.status_code != 200 or response.data != BODY or response.headers.get("Set-Cookie") != "fixture=example":
                raise RuntimeError("Unexpected fixture response")
            return elapsed

    with ThreadPoolExecutor(max_workers=clients) as executor:
        timings = sorted(executor.map(fetch, range(count)))
    with server.guard:
        if sum(server.visits.values()) != count:
            raise RuntimeError("Upstream request count mismatch")
        connections = len(server.visits)
    return dict(reuse=reuse, requests=count, clients=clients, connections=connections,
                **{f"p{p}_ms": round(timings[math.ceil(count*p/100)-1], 3) for p in (50, 95, 99)})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--requests", type=int, default=240)
    parser.add_argument("--clients", type=int, choices=range(1, 17), default=4)
    parser.add_argument("--compare", action="store_true", help="Run baseline, reuse, reuse, baseline")
    parser.add_argument("--reverse", action="store_true", help="Start and finish a comparison with reuse")
    args = parser.parse_args()
    if not args.clients <= args.requests <= 10000:
        parser.error("Choose at least one request per client and at most 10000 requests")
    if args.reverse and not args.compare:
        parser.error("--reverse requires --compare")
    with catalog() as server:
        modes = (False, True, True, False) if args.compare else (False,)
        if args.reverse:
            modes = tuple(not mode for mode in modes)
        print(json.dumps([window(server, args.clients, args.requests, mode) for mode in modes], indent=2))


if __name__ == "__main__":
    main()
