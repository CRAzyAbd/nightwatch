"""Compare direct HTTPS forwarding of catalog reads to the private WooCommerce fixture."""
from concurrent.futures import ThreadPoolExecutor
import json
import math
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from time import perf_counter
from unittest.mock import patch

from flask import Flask

from api.proxy import _forward_request
from core.upstream import configure


def measure(reuse, index, product=None):
    app = Flask(__name__)
    app.config.update(TARGET_URL="https://wordpress", TRACE_PERCENT=0)
    with patch.dict(os.environ, UPSTREAM_TLS_REUSE=str(int(reuse))):
        configure(app)
    if product is not None:
        from benchmark.wordpress_checkout import checkout_window
        return checkout_window(app, reuse, index, product)
    path = f"/?rest_route=/wc/store/v1/products&window={index}"

    def read(_):
        with app.test_request_context(path):
            start = perf_counter()
            response = _forward_request("127.0.0.1", "ALLOW")
            elapsed = (perf_counter() - start) * 1000
            if response.status_code != 200:
                raise RuntimeError(f"Catalog returned {response.status_code}")
            products = response.get_json()
            if len(products) != 1 or products[0]["name"] != "Field notes":
                raise RuntimeError("Unexpected catalog contents")
            return elapsed

    with ThreadPoolExecutor(max_workers=4) as executor:
        timings = sorted(executor.map(read, range(100)))
    return dict(window=index, clients=4, reuse=reuse, requests=len(timings),
                **{f"p{p}_ms": round(timings[math.ceil(p*len(timings)/100)-1], 3) for p in (50, 95, 99)})


def main():
    if os.getenv("POLICY_APP") != "wordpress-fixture" or os.getenv("TARGET_URL") != "http://wordpress":
        raise SystemExit("Use the disposable WordPress fixture")
    product = int(sys.argv[1]) if len(sys.argv) >= 2 else None
    with TemporaryDirectory() as folder:
        cert = Path(folder) / "wordpress.crt"
        cert.write_bytes(sys.stdin.buffer.read(8192))
        with patch.dict(os.environ, REQUESTS_CA_BUNDLE=str(cert), NO_PROXY="*", no_proxy="*"):
            modes = (False, True, True, False, True, False, False, True)
            if sys.argv[2:] == ["--reuse-first"]:
                modes = tuple(not v for v in modes)
            print(json.dumps([measure(mode, i, product) for i, mode in enumerate(modes)]))


if __name__ == "__main__":
    main()
