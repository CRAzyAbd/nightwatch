"""Prove dependency outages stop forwarding in an isolated two-replica Compose project."""
import json
import os
from pathlib import Path
import secrets
import subprocess as sp
from tempfile import TemporaryDirectory
from time import monotonic

from scripts import setup_mfa, setup_staging

ROOT = Path(__file__).resolve().parents[1]

PROBE = """
import requests
import sys
expected = int(sys.argv[1])
with requests.Session() as client:
    client.trust_env = False
    for service in ("waf", "peer"):
        for path in ("/readyz", "/search?q=books"):
            response = client.get("http://" + service + ":8000" + path,
                                  headers={"X-Nightwatch-Surface": "traffic"},
                                  timeout=8, allow_redirects=False)
            if response.status_code != expected:
                raise SystemExit(f"{service} {path}: expected {expected}, got {response.status_code}")
            if expected == 503:
                if response.json() != {"status": "unavailable"}:
                    raise SystemExit("Unexpected failure response")
            elif path.startswith("/search") and response.json().get("query") != "books":
                raise SystemExit("Unexpected application response")
"""


def exercise(run):
    def probe(status):
        run("exec", "-T", "waf", "python", "-c", PROBE, str(status))

    def forwarded():
        lines = run("logs", "--no-log-prefix", "target").splitlines()
        return [line.strip() for line in lines if line.startswith("fixture-")]

    probe(200)
    results = {}
    for index, dependency in enumerate(("db", "redis"), 1):
        try:
            run("stop", "--timeout", "10", dependency)
            probe(503)
            if forwarded() != ["fixture-200"] * (2 * index):
                raise RuntimeError("Unexpected upstream delivery during outage")
        finally:
            restart = monotonic()
            run("up", "-d", "--wait", "--wait-timeout", "90", "--no-deps", dependency)
        probe(200)
        results[dependency] = round(monotonic() - restart, 2)
    count = run("exec", "-T", "db", "psql", "-U", "nightwatch", "-tAc",
                "SELECT (SELECT count(*) FROM request_logs),sum(total),sum(allowed) FROM stats_daily")
    if count.strip() != "6|6|6" or forwarded() != ["fixture-200"] * 6:
        raise RuntimeError("Unexpected final delivery or log count")
    return dict(restart_and_check_seconds=results, forwarded=6, denied_during_outage=4)


def main():
    with TemporaryDirectory() as tmp:
        folder = Path(tmp)
        setup_staging.generate(folder)
        setup_mfa.main(folder)
        overlay = folder / "private.json"
        overlay.write_text(json.dumps({
            "networks": {"default": {"internal": True}},
            "services": {"target": {"command": ["gunicorn", "--bind", "0.0.0.0:5001",
                                                "--access-logfile", "-", "--access-logformat",
                                                "fixture-%(s)s", "target_app:app"]}},
        }))
        base = ["docker", "compose", "-p", "nw-deps-" + secrets.token_hex(8),
                "--env-file", str(folder / ".env.staging"), "-f", "compose.staging.yml", "-f", str(overlay)]
        env = {k: v for k, v in os.environ.items() if k in (
            "HOME", "PATH", "USER", "DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG", "XDG_RUNTIME_DIR")}
        env.update(NW_STATE_DIR=tmp, TARGET_URL="http://target:5001", WEB_CONCURRENCY="2",
                   WAF_MODE="shadow", POLICY_APP="staging-fixture")

        def run(*args):
            return sp.check_output([*base, *args], cwd=ROOT, env=env, text=True, timeout=300)

        try:
            run("up", "-d", "--build", "--wait", "--wait-timeout", "150", "waf", "peer", "target")
            print(json.dumps(exercise(run), sort_keys=True))
        finally:
            run("down", "--volumes", "--rmi", "local", "--timeout", "10")


if __name__ == "__main__":
    main()
