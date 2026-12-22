"""Fixed concurrency on the loopback WordPress fixture. No external target option."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from math import ceil
import re
from threading import Barrier
from time import monotonic

import requests

WORKERS = 6
STORE = "/?rest_route=/wc/store/v1/"


def summarize(timings):
    ordered = sorted(timings)
    return {name: round(ordered[ceil(len(ordered) * pct) - 1], 2)
            for name, pct in (("p50", .5), ("p95", .95), ("p99", .99), ("max", 1))}


def reconcile(rows, expected, last_id):
    current = [r for r in rows if r["id"] > last_id]
    ids = sorted(r["id"] for r in current)
    actual = Counter((r["method"], r["url"], r["verdict"], r["shadow_verdict"]) for r in current)
    if ids != list(range(last_id + 1, last_id + 1 + len(expected))) or actual != Counter(expected):
        raise RuntimeError("Concurrent log count, decision or path mismatch")
    return len(current)


def exercise_concurrent(base, read_logs, last_id, shop):
    from benchmark.wordpress_shadow import check_response, require, visitors

    if not re.fullmatch(r"http://127\.0\.0\.1:[0-9]{1,5}", base):
        raise ValueError("Local fixture required")
    barrier = Barrier(WORKERS, timeout=45)
    plan = list(visitors())

    def visitor(index):
        timings, expected = [], []
        with requests.Session() as client:
            client.trust_env = False

            def send(path, *, data=None, payload=None, status=200):
                method = "GET" if data is None and payload is None else "POST"
                start = monotonic()
                result = client.request(method, base + path, data=data, json=payload, timeout=20,
                                        allow_redirects=False)
                timings.append((monotonic() - start) * 1000)
                verdict = "MONITOR" if path == "/wp-login.php" or method == "POST" and payload else "ALLOW"
                require(result.status_code == status and result.headers.get("X-Nightwatch-Verdict") == verdict,
                        f"Unexpected concurrent response on visitor {index + 1}: HTTP {result.status_code}")
                expected.append((method, path.partition("?")[0], verdict, verdict))
                return result

            barrier.wait()
            for i in range(index, len(plan) * 3, WORKERS):
                kind, path, data = plan[i % len(plan)]
                check_response(kind, send(path, data=data))
            if shop:
                products = send(STORE + "products").json()
                require(len(products) == 1, "Unexpected catalog")
                cart = send(STORE + "cart")
                require(cart.json()["items_count"] == 0, "Unexpected cart state")
                client.headers["Cart-Token"] = cart.headers["Cart-Token"]
                amount = index + 1
                added = send(STORE + "cart/add-item", payload={"id": products[0]["id"],
                                                              "quantity": amount}, status=201).json()
                require(added["items_count"] == amount, "Cart add failed")
                barrier.wait()
                check = send(STORE + "cart").json()
                require(check["items_count"] == amount, "Cart isolation failed")
                key = check["items"][0]["key"]
                updated = send(STORE + "cart/update-item", payload={"key": key, "quantity": amount+1}).json()
                require(updated["items_count"] == amount + 1, "Cart update failed")
                removed = send(STORE + "cart/remove-item", payload={"key": key}).json()
                require(removed["items_count"] == 0, "Cart removal failed")
        return timings, expected

    start = monotonic()
    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        results = list(pool.map(visitor, range(WORKERS)))
    duration = monotonic() - start
    timings = [v for t, _ in results for v in t]
    expected = [v for _, cases in results for v in cases]
    logged = reconcile(read_logs(), expected, last_id)
    return dict(clients=WORKERS, carts_verified=WORKERS if shop else 0, seconds=round(duration, 3),
                requests=len(timings), requests_per_second=round(len(timings)/duration, 2),
                latency_ms=summarize(timings), verified_logs=logged,
                decisions=Counter(row[-1] for row in expected))
