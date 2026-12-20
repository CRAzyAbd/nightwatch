"""Manage a loopback NIGHTWATCH pilot using Python, Compose and OpenSSL."""
import argparse
import http.client
import json
import os
from pathlib import Path
import shutil
import ssl
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
COMPOSE = ["docker", "compose", "--env-file", ".env.staging", "-f", "compose.staging.yml"]


def execute(*args):
    subprocess.run(args, check=True, cwd=ROOT)


def ready():
    context = ssl.create_default_context(cafile=str(ROOT / ".tls/server.crt"))
    deadline = time.monotonic() + 45
    while True:
        conn = http.client.HTTPSConnection("127.0.0.1", 18080, timeout=4, context=context)
        try:
            conn.request("GET", "/readyz")
            response = conn.getresponse()
            if response.status == 200 and json.loads(response.read()).get("status") == "ready":
                return
        except (OSError, http.client.HTTPException, ValueError):
            pass
        finally:
            conn.close()
        if time.monotonic() >= deadline:
            raise SystemExit("HTTPS readiness failed. Check docker compose status and TLS configuration.")
        time.sleep(1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["up", "run", "status", "down"])
    args = parser.parse_args()
    os.umask(0o077)
    if not shutil.which("docker"):
        raise SystemExit("Install Docker with the Compose plugin and start its engine.")
    execute("docker", "compose", "version")
    if args.command in ("status", "down"):
        execute(*COMPOSE, "ps" if args.command == "status" else "down")
        return
    if not shutil.which("openssl"):
        raise SystemExit("Install OpenSSL 3 or later.")
    # The pilot is only for our bundled echo server and default quota.
    os.environ.update(TARGET_URL="http://target:5001", WEB_CONCURRENCY="2",
                      RATE_LIMIT_REQUESTS="30", RATE_LIMIT_WINDOW_SECONDS="60")
    for key in ("ADMIN_PASSWORD", "VIEWER_PASSWORD", "PG_PASSWORD", "REDIS_PASSWORD",
                "METRICS_TOKEN", "JWT_SECRET_KEY", "API_SECRET_KEY", "GRAFANA_PASSWORD"):
        os.environ.pop(key, None)
    execute("docker", "info", "--format", "{{.ServerVersion}}")
    for path, script in ((".env.staging", "setup_staging"), (".env.mfa", "setup_mfa"), (".tls", "setup_tls")):
        if not (ROOT / path).exists():
            execute(sys.executable, "scripts/" + script + ".py")
    execute(*COMPOSE, "config", "--quiet")
    execute(*COMPOSE, "up", "-d", "--build", "--wait", "--wait-timeout", "180")
    execute(sys.executable, "scripts/renew_tls.py")
    ready()
    print("NIGHTWATCH is ready at https://127.0.0.1:18081/ui", flush=True)
    print("Use .env.staging and enroll the matching .env.mfa seed privately. See docs/operations.md.", flush=True)
    if args.command == "run":
        print("Watching local TLS. Ctrl+C stops the watcher. Use python3 scripts/pilot.py down to stop services.", flush=True)
        os.execv(sys.executable, [sys.executable, str(ROOT / "scripts/renew_tls.py"), "--watch"])


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as exc:
        raise SystemExit("Setup command failed. See output above and docs/operations.md.") from exc
