"""Three-minute paced test restricted to the loopback staging demo."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
from time import perf_counter, sleep

from dotenv import dotenv_values
import numpy as np
import requests

from scripts.check_staging import ROOT, TRAFFIC, OPERATOR, call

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


def run():
    pending, results = [], []
    start = perf_counter()
    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        for i in range(SECONDS * RATE):
            due = start + i / RATE
            sleep(max(0, due - perf_counter()))
            pending = [f for f in pending if not f.done()]
            if len(pending) >= WORKERS or perf_counter() - due >= 1 / RATE:
                continue  # Never build an unbounded queue or catch up with a burst.
            task = pool.submit(sample, i)
            results.append((i, task))
            pending.append(task)
        sleep(max(0, start + SECONDS - perf_counter()))
    elapsed = perf_counter() - start
    rows = [(i, task.result()) for i, task in results]
    return dict(summary([r for _, r in rows]), seconds=round(elapsed, 2),
                skipped=SECONDS * RATE - len(rows), rate=round(len(rows) / elapsed, 2),
                per_minute=[summary([r for i, r in rows if i // (60 * RATE) == minute])
                            for minute in range(SECONDS // 60)])


def main():
    env = dotenv_values(ROOT / ".env.staging")
    login = call(OPERATOR + "/auth/login", "POST",
                 json={"username": "admin", "password": env["ADMIN_PASSWORD"]})
    login.raise_for_status()
    auth = {"Authorization": "Bearer " + login.json()["token"]}

    def totals():
        return call(OPERATOR + "/api/stats", headers=auth).json()["total_requests"]

    try:
        config = call(OPERATOR + "/api/threat/ratelimit", headers=auth).json()
        if config["max_requests"] != 4000 or config["window_seconds"] != 60:
            raise SystemExit("Use only the isolated 4000/minute staging profile.")
        now = datetime.now(timezone.utc)
        if now.hour == 23 and now.minute >= 56:
            raise SystemExit("Wait until after UTC midnight for consistent daily counters.")
        if not all(sample(i)[1] for i in range(len(CASES))):
            raise SystemExit("Unexpected demo backend or verdict. Stopping.")
        before = totals()
        print("Preflight passed. Measuring 180 seconds at 50 scheduled requests/s.", flush=True)
        result = run()
        result["recorded"] = totals() - before
        print(json.dumps(result, indent=2))
        if (result["skipped"] or result["errors"] or result["recorded"] != result["completed"]):
            raise SystemExit("Missed slots, response failures or inconsistent request totals.")
    finally:
        call(OPERATOR + "/auth/logout", "POST", headers=auth)


if __name__ == "__main__":
    main()
