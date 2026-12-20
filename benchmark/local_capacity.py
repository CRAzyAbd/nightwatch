"""Small, bounded end-to-end measurement of the disposable local Compose stack."""
from concurrent.futures import ThreadPoolExecutor
import json
from time import perf_counter

import numpy as np

from scripts.check_staging import TRAFFIC, OPERATOR, ROOT, call
from dotenv import dotenv_values


def search(_):
    start = perf_counter()
    response = call(TRAFFIC + "/search?q=books")
    elapsed = perf_counter() - start
    if (response.status_code != 200 or response.headers.get("X-Nightwatch-Verdict") != "ALLOW"
            or response.json().get("query") != "books"):
        raise RuntimeError("Unexpected response. Use a fresh disposable capacity stack.")
    return elapsed * 1000


def main():
    env = dotenv_values(ROOT / ".env.staging")
    session = call(OPERATOR + "/auth/login", "POST",
                   json={"username": "admin", "password": env["ADMIN_PASSWORD"]})
    auth = {"Authorization": "Bearer " + session.json()["token"]}
    config = call(OPERATOR + "/api/threat/ratelimit", headers=auth).json()
    if config["max_requests"] < 1100:
        raise SystemExit("Use the local capacity profile described in docs/operations.md.")
    with ThreadPoolExecutor(max_workers=6) as pool:
        list(pool.map(search, range(20)))
        start = perf_counter()
        times = list(pool.map(search, range(1000)))
        seconds = perf_counter() - start
    print(json.dumps({"requests": len(times), "clients": 6, "requests_per_second": round(len(times)/seconds, 1),
                      "latency_ms": {f"p{p}": round(float(np.percentile(times, p)), 2) for p in (50, 95, 99)}}))


if __name__ == "__main__":
    main()
