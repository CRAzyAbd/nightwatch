"""Paced HTTPS test restricted to the loopback staging demo."""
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


def run(seconds=None, workers=WORKERS):
    seconds = SECONDS if seconds is None else seconds
    pending, results = [], []
    start = perf_counter()
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for i in range(seconds * RATE):
            due = start + i / RATE
            sleep(max(0, due - perf_counter()))
            pending = [f for f in pending if not f.done()]
            if len(pending) >= workers or perf_counter() - due >= 1 / RATE:
                continue  # Never build an unbounded queue or catch up with a burst.
            task = pool.submit(sample, i)
            results.append((i, task))
            pending.append(task)
        sleep(max(0, start + seconds - perf_counter()))
    elapsed = perf_counter() - start
    rows = [(i, task.result()) for i, task in results]
    return dict(summary([r for _, r in rows]), seconds=round(elapsed, 2),
                skipped=seconds * RATE - len(rows), rate=round(len(rows) / elapsed, 2),
                per_minute=[summary([r for i, r in rows if i // (60 * RATE) == minute])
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
    if result["skipped"] or result["errors"] or result["recorded"] != result["completed"]:
        raise RuntimeError("Missed slots, response failures or inconsistent request totals")
    if "replicas" in result:
        hits = result["replicas"]
        if (set(hits) != {"waf", "peer"} or min(hits.values()) <= 0
                or sum(hits.values()) != result["completed"]):
            raise RuntimeError("Replica totals do not reconcile")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--endurance", action="store_true", help="Five minutes with separate replica accounting")
    args = parser.parse_args()
    seconds = 300 if args.endurance else SECONDS
    login = call(OPERATOR + "/auth/login", "POST",
                 json=credentials())
    login.raise_for_status()
    auth = {"Authorization": "Bearer " + login.json()["token"]}

    def totals():
        return call(OPERATOR + "/api/stats", headers=auth).json()["total_requests"]

    try:
        config = call(OPERATOR + "/api/threat/ratelimit", headers=auth).json()
        if config["max_requests"] != 4000 or config["window_seconds"] != 60:
            raise SystemExit("Use only the isolated 4000/minute staging profile.")
        now = datetime.now(timezone.utc)
        if now.hour == 23 and now.minute >= 59 - seconds // 60:
            raise SystemExit("Wait until after UTC midnight for consistent daily counters.")
        if not all(sample(i)[1] for i in range(len(CASES))):
            raise SystemExit("Unexpected demo backend or verdict. Stopping.")
        before = totals()
        if args.endurance:
            baseline = replica_counts()
        print(f"Preflight passed. Measuring {seconds} seconds at {RATE} scheduled requests/s.", flush=True)
        result = run(seconds, 12 if args.endurance else WORKERS)
        if args.endurance:
            result["replicas"] = {k: v - baseline[k] for k, v in replica_counts().items()}
        result["recorded"] = totals() - before
        print(json.dumps(result, indent=2))
        verify(result)
    finally:
        call(OPERATOR + "/auth/logout", "POST", headers=auth)


if __name__ == "__main__":
    main()
