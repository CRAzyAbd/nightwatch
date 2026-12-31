"""Paced HTTPS test restricted to the loopback staging demo."""
from array import array
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import argparse
import json
import subprocess as sp
from time import perf_counter, sleep

import numpy as np
import requests

from scripts.check_staging import credentials, TRAFFIC, OPERATOR, call

SECONDS, RATE, WORKERS = 180, 50, 6
CASES = (
    ("/", None, "port", 5001),
    ("/search?q=books", None, "query", "books"),
    ("/api/data?category=chess", None, "params", {"category": "chess"}),
    ("/api/login", {"example": "demo"}, "received", {"example": "demo"}),
)


def sample(index):
    path, body, key, expected = CASES[index % len(CASES)]
    start = perf_counter()
    try:
        response = call(TRAFFIC + path, "POST" if body else "GET", json=body)
        ok = (response.status_code == 200 and response.headers.get("X-Nightwatch-Verdict") == "ALLOW"
              and response.json().get(key) == expected)
    except (requests.RequestException, ValueError, AttributeError):
        ok = False
    return (perf_counter() - start) * 1000, ok


def summary(rows):
    if not rows:
        return {"completed": 0}
    durations, successes = zip(*rows)
    return {"completed": len(rows), "errors": len(rows) - sum(successes),
            "ms": {f"p{p}": round(float(np.percentile(durations, p)), 2) for p in (50, 95, 99)}}


def run(seconds=None, workers=WORKERS, rate=None):
    rate = RATE if rate is None else rate
    seconds = SECONDS if seconds is None else seconds
    # Release completed Futures on each tick. Retaining thousands of Future
    # objects grows the graph visited by cyclic GC during a long paced run.
    pending = {}
    durations, dispatch_ms = array("d"), array("d")
    outcomes = bytearray()
    slots = array("I")

    def collect(done):
        for task in done:
            duration, ok = task.result()
            slots.append(pending.pop(task))
            durations.append(duration)
            outcomes.append(ok)

    misses = {"late": 0, "busy": 0}
    start = perf_counter()
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for i in range(seconds * rate):
            due = start + i / rate
            # Split longer sleeps so coarse timer coalescing affects less of
            # the final wait. Recheck the deadline instead of busy waiting.
            delay = due - perf_counter()
            if delay > .004:
                sleep(delay - .003)
                delay = due - perf_counter()
            sleep(max(0, delay))
            collect([f for f in pending if f.done()])
            lag = perf_counter() - due
            dispatch_ms.append(lag * 1000)
            if lag >= 1 / rate:
                misses["late"] += 1
                continue
            if len(pending) >= workers:
                misses["busy"] += 1
                continue
            pending[pool.submit(sample, i)] = i
        sleep(max(0, start + seconds - perf_counter()))
    elapsed = perf_counter() - start
    collect(list(pending))
    rows = list(zip(slots, zip(durations, outcomes, strict=True), strict=True))
    lag_ms = {f"p{p}": round(float(np.percentile(dispatch_ms, p)), 3) for p in (50, 95, 99, 100)}
    return dict(summary([r for _, r in rows]), seconds=round(elapsed, 2), dispatch_lag_ms=lag_ms,
                skipped=seconds * rate - len(rows), missed_slots=misses, rate=round(len(rows) / elapsed, 2),
                per_minute=[summary([r for i, r in rows if i // (60 * rate) == minute])
                            for minute in range(seconds // 60)])


def replica_counts():
    # Read the process-summed metric directly. Scrape intervals would skew a short run.
    script = """
import os
from urllib.request import Request, urlopen
req = Request("http://127.0.0.1:8000/metrics",
              headers={"Authorization": "Bearer " + os.environ["METRICS_TOKEN"]})
with urlopen(req, timeout=5) as r:
    values = [float(line.split()[1]) for line in r.read().decode().splitlines()
              if line.startswith("nightwatch_requests_total{")]
if not values:
    raise SystemExit("Missing replica metrics")
print(int(sum(values)))
"""
    return {name: int(sp.check_output(["docker", "compose", "--env-file", ".env.staging",
            "-f", "compose.staging.yml", "exec", "-T", name, "python", "-c", script], timeout=15))
            for name in ("waf", "peer")}


def verify(result):
    if result["skipped"]:
        raise RuntimeError("Missed scheduled slots")
    verify_completed(result)


def verify_completed(result):
    if "scheduled" in result and (result["completed"] + result["skipped"] != result["scheduled"]
                                  or sum(m["completed"] for m in result["per_minute"]) != result["completed"]):
        raise RuntimeError("Incomplete scheduled traffic")
    if not result["completed"] or result["errors"] or result["recorded"] != result["completed"]:
        raise RuntimeError("Missed slots, response failures or inconsistent request totals")
    if "replicas" in result:
        hits = result["replicas"]
        if (set(hits) != {"waf", "peer"} or min(hits.values()) <= 0
                or sum(hits.values()) != result["completed"]):
            raise RuntimeError("Replica totals do not reconcile")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--high-scale", action="store_true", help="200/s and 250/s followed by eight minutes at 200/s")
    modes.add_argument("--scale", action="store_true", help="Three minutes each at 100/s then 150/s in the 12000/minute lab")
    modes.add_argument("--extended", action="store_true", help="Six minutes at 75/s on the 6000/minute lab")
    modes.add_argument("--endurance", action="store_true", help="Five minutes with separate replica accounting")
    args = parser.parse_args()
    both = args.endurance or args.extended or args.scale or args.high_scale
    seconds = 360 if args.extended else 300 if args.endurance else SECONDS
    rate = 75 if args.extended else RATE
    workers = 16 if args.extended else 12 if args.endurance else WORKERS
    quota = 12000 if args.scale else 6000 if args.extended else 4000
    stages = [(180, 20, 100), (180, 30, 150)] if args.scale else [(seconds, workers, rate)]
    if args.high_scale:
        quota = 20000
        stages = [(180, 40, 200), (180, 50, 250), (480, 40, 200)]
    login = call(OPERATOR + "/auth/login", "POST",
                 json=credentials())
    login.raise_for_status()
    auth = {"Authorization": "Bearer " + login.json()["token"]}

    def totals():
        return call(OPERATOR + "/api/stats", headers=auth).json()["total_requests"]

    try:
        config = call(OPERATOR + "/api/threat/ratelimit", headers=auth).json()
        if config["max_requests"] != quota or config["window_seconds"] != 60:
            raise SystemExit(f"Use only the isolated {quota}/minute staging profile.")
        now = datetime.now(timezone.utc)
        if now.hour == 23 and now.minute >= 59 - sum(s for s, _, _ in stages) // 60:
            raise SystemExit("Wait until after UTC midnight for consistent daily counters.")
        if not all(sample(i)[1] for i in range(len(CASES))):
            raise SystemExit("Unexpected demo backend or verdict. Stopping.")
        missed = False
        for seconds, workers, rate in stages:
            before = totals()
            if both:
                baseline = replica_counts()
            print(f"Preflight passed. Measuring {seconds} seconds at {rate} scheduled requests/s.", flush=True)
            result = run(seconds, workers, rate)
            result.update(scheduled=seconds*rate, target_rps=rate, workers=workers)
            if both:
                result["replicas"] = {k: v - baseline[k] for k, v in replica_counts().items()}
            result["recorded"] = totals() - before
            print(json.dumps(result, indent=2), flush=True)
            # An isolated scheduling miss still fails the overall gate. Only
            # proceed if every dispatched request reconciled without errors.
            verify_completed(result)
            if result["skipped"]:
                missed = True
            else:
                verify(result)
        if missed:
            raise RuntimeError("Missed scheduled slots")
    finally:
        call(OPERATOR + "/auth/logout", "POST", headers=auth)


if __name__ == "__main__":
    main()
