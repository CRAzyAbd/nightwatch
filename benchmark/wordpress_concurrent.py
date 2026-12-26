"""Fixed concurrency on the loopback WordPress fixture. No external target option."""
from collections import Counter
from contextlib import contextmanager, nullcontext
from unittest.mock import patch
from concurrent.futures import ThreadPoolExecutor
from math import ceil
import re
from pathlib import Path
from threading import Barrier, Event, Thread
from time import monotonic, process_time, sleep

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


def peak_in_flight(intervals):
    events = [(t, delta) for start, end in intervals for t, delta in ((start, 1), (end, -1))]
    active = peak = 0
    for _, delta in sorted(events):
        active += delta
        peak = max(peak, active)
    return peak


@contextmanager
def measure_stages():
    """Only the isolated probe runs both clients and the proxy in this process."""
    from api import operations
    from flask import after_this_request

    samples = {name: [] for name in operations.STAGES}
    observe = operations.observe_stage

    def record(name, seconds):
        samples[name].append(seconds * 1000)
        observe(name, seconds)
        if name == "upstream":
            # Only the disposable fixture sees this response header.
            @after_this_request
            def annotate(response):
                response.headers["X-Probe-Upstream-Us"] = str(round(seconds * 1e6))
                return response

    with patch.object(operations, "observe_stage", record):
        yield samples


def stage_report(samples, count):
    if any(len(values) != count for values in samples.values()):
        raise RuntimeError("Incomplete proxy timings")
    return {name: summarize(values) for name, values in samples.items()}


def paired_tail(pairs, count):
    if len(pairs) != count or not pairs or any(u < 0 or u > elapsed + .01 for elapsed, u in pairs):
        raise RuntimeError("Incomplete or inconsistent paired timings")
    tail = sorted(pairs, reverse=True)[:ceil(.01 * count)]
    return dict(samples=count, slowest_ms=round(tail[0][0], 2),
                slowest_upstream_ms=round(tail[0][1], 2), tail_samples=len(tail),
                tail_upstream_share=round(sum(u for _, u in tail) / sum(t for t, _ in tail), 4))


def _round(base, read_logs, last_id, shop, paced, workers=WORKERS, measure=False):
    from benchmark.wordpress_shadow import check_response, require, visitors

    if not re.fullmatch(r"http://127\.0\.0\.1:[0-9]{1,5}", base):
        raise ValueError("Local fixture required")
    if workers not in (6, 12, 24):
        raise ValueError("Unsupported fixture size")
    barrier = Barrier(workers, timeout=45)
    plan = list(visitors())
    pairs = []

    def visitor(index):
        intervals, expected = [], []
        punctuation = False
        with requests.Session() as client:
            client.trust_env = False

            def send(path, *, data=None, payload=None, status=200):
                method = "GET" if data is None and payload is None else "POST"
                if paced and intervals:
                    sleep(max(0, 1 + intervals[-1][0] - monotonic()))
                start = monotonic()
                result = client.request(method, base + path, data=data, json=payload, timeout=20,
                                        allow_redirects=False)
                intervals.append((start, monotonic()))
                if measure:
                    value = result.headers.get("X-Probe-Upstream-Us", "")
                    require(value.isdecimal(), "Missing fixture upstream duration")
                    pairs.append(((intervals[-1][1] - start) * 1000, int(value) / 1000))
                verdict = "MONITOR" if path == "/wp-login.php" or method == "POST" and payload else "ALLOW"
                require(result.status_code == status and result.headers.get("X-Nightwatch-Verdict") == verdict,
                        f"Unexpected concurrent response on visitor {index + 1}: HTTP {result.status_code}, "
                        f"expected {verdict}, received {result.headers.get('X-Nightwatch-Verdict')}")
                expected.append((method, path.partition("?")[0], verdict, verdict))
                return result

            barrier.wait()
            for i in range(index, len(plan) * (workers // 2), workers):
                kind, path, data = plan[i % len(plan)]
                check_response(kind, send(path, data=data))
            if shop:
                products = send(STORE + "products").json()
                require(len(products) == 1, "Unexpected catalog")
                cart = send(STORE + "cart")
                require(cart.json()["items_count"] == 0, "Unexpected cart state")
                client.headers["Cart-Token"] = cart.headers["Cart-Token"]
                punctuation = "--" in client.headers["Cart-Token"].rsplit(".", 1)[-1]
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
        return intervals, expected, punctuation

    done = Event()
    rss = []

    def sample():
        while not done.is_set():
            rss.append(resident_kib())
            done.wait(.05)

    if measure:
        rss.append(resident_kib())
        sampler = Thread(target=sample)
        sampler.start()
    start, cpu = monotonic(), process_time()
    try:
        with (measure_stages() if measure else nullcontext()) as stages, ThreadPoolExecutor(
                max_workers=workers) as pool:
            results = list(pool.map(visitor, range(workers)))
        duration, used = monotonic() - start, process_time() - cpu
    except RuntimeError as exc:
        # Workers have drained. Report only aggregate rule IDs, never headers or cart data.
        rules = Counter(rule for row in read_logs() if row["id"] > last_id for rule in row["rules_fired"])
        raise RuntimeError(f"{exc}. Window rule counts: {dict(rules)}") from exc
    finally:
        if measure:
            done.set()
            sampler.join()
    intervals = [v for t, _, _ in results for v in t]
    timings = [(end - start) * 1000 for start, end in intervals]
    expected = [v for _, cases, _ in results for v in cases]
    logged = reconcile(read_logs(), expected, last_id)
    report = dict(clients=workers, carts_verified=workers if shop else 0, seconds=round(duration, 3),
                  cart_signatures_with_double_dash=sum(flag for _, _, flag in results),
                requests=len(timings), requests_per_second=round(len(timings)/duration, 2),
                latency_ms=summarize(timings), verified_logs=logged,
                decisions=Counter(row[-1] for row in expected))
    if measure:
        report["stage_ms"] = stage_report(stages, logged)
        report["paired"] = paired_tail(pairs, logged)
        report["probe"] = dict(cpu_seconds=round(used, 3), average_cores=round(used / duration, 3),
                               peak_rss_mib=round(max(rss) / 1024, 2), rss_samples=len(rss))
    return report, timings, peak_in_flight(intervals)


def resident_kib():
    for line in Path("/proc/self/status").read_text().splitlines():
        if line.startswith("VmRSS:"):
            return int(line.split()[1])
    raise RuntimeError("Linux process RSS unavailable")


def exercise_scale(base, read_logs, last_id):
    """Run fixed, unpaced local workloads, reconciling before the 1,000-row API cutoff."""
    windows = []
    for workers in (6, 12, 24, 24, 12, 6):
        report, _, peak = _round(base, read_logs, last_id, True, False, workers, True)
        expected = 213 * (workers // 6)
        if (report["verified_logs"] != expected or report["requests"] != expected
                or report["carts_verified"] != workers or peak != workers or report["probe"]["rss_samples"] < 2):
            raise RuntimeError(f"Incomplete {workers}-client measurement")
        windows.append(dict(peak_in_flight=peak, **report))
        last_id += expected
    return dict(windows=windows, verified_logs=sum(w["verified_logs"] for w in windows),
                carts_verified=sum(w["carts_verified"] for w in windows))


def exercise_concurrent(base, read_logs, last_id, shop):
    return _round(base, read_logs, last_id, shop, False)[0]


def exercise_sustained(base, read_logs, last_id, *, extended=False, long_run=False):
    """Reconcile each window before the 1,000-row API limit evicts its earliest ID."""
    windows, timings = [], []
    totals = Counter()
    started = monotonic()
    rounds = 27 if long_run else 18 if extended else 9
    options = {"measure": True} if extended or long_run else {}
    for number in range(1, rounds + 1):
        report, samples, peak = _round(base, read_logs, last_id, True, True, **options)
        if peak < 2 or report["verified_logs"] != 213 or report["carts_verified"] != WORKERS:
            raise RuntimeError(f"Incomplete sustained window {number}")
        last_id += report["verified_logs"]
        totals.update(report["decisions"])
        timings.extend(samples)
        windows.append(dict(window=number, peak_in_flight=peak, **report))
    elapsed = monotonic() - started
    if long_run and elapsed < 900:
        raise RuntimeError("Long run ended before fifteen minutes")
    if extended and elapsed < 600:
        raise RuntimeError("Endurance run ended before ten minutes")
    if elapsed < 300:
        raise RuntimeError("Sustained run ended before five minutes")
    return dict(clients=WORKERS, seconds=round(elapsed, 3), requests=len(timings),
                requests_per_second=round(len(timings) / elapsed, 2),
                decisions=totals, latency_ms=summarize(timings), windows=windows,
                verified_logs=sum(w["verified_logs"] for w in windows),
                carts_verified=sum(w["carts_verified"] for w in windows))
