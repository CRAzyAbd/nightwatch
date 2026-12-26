"""Exercise Prometheus and Alertmanager against an internal, disposable receiver."""
import os
from pathlib import Path
import secrets
import subprocess


def main():
    project = "nw-alert-" + secrets.token_hex(8)
    compose = ["docker", "compose", "--env-file", os.devnull, "-p", project,
               "-f", "compose.notification-test.yml", "-f", "compose.notifications.yml"]
    options = dict(cwd=Path(__file__).resolve().parents[1],
                   env=dict(os.environ, FIXTURE_METRICS="fixture",
                            NIGHTWATCH_WEBHOOK_URL="http://receiver:8000/notify"), check=True)
    try:
        subprocess.run([*compose, "up", "-d"], **options)
        subprocess.run([*compose, "wait", "receiver"], timeout=245, **options)
        output = subprocess.check_output([*compose, "logs", "--no-log-prefix", "receiver"],
                                         text=True, cwd=options["cwd"], env=options["env"])
        if ("Verified matching resolution for both replicas" not in output
                or "Verified escalation resolution" not in output):
            raise SystemExit("Missing webhook confirmation")
        print(output.strip())
    finally:
        subprocess.run([*compose, "down", "--volumes", "--timeout", "5"], **options)


if __name__ == "__main__":
    main()
