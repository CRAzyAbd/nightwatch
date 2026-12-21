"""Run a disposable, private WordPress shadow pilot. No host credentials or mounts."""
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]


def main():
    project = "nw-wp-" + secrets.token_hex(8)
    env = dict(os.environ, FIXTURE_PASSWORD=secrets.token_hex(24), FIXTURE_ROOT=secrets.token_hex(24))
    base = ["docker", "compose", "--env-file", os.devnull, "-p", project, "-f", "compose.wordpress.yml"]

    def run(*args, capture=False):
        return subprocess.run(base + list(args), cwd=ROOT, env=env, check=True, text=True,
                              stdout=subprocess.PIPE if capture else sys.stderr).stdout

    try:
        run("build", "probe")
        run("up", "-d", "--wait", "--wait-timeout", "180", "db", "wordpress")
        version = run("run", "--rm", "--no-deps", "-T", "install", capture=True).strip().splitlines()[-1]
        if not re.fullmatch(r"[0-9]+(?:\.[0-9]+){1,3}", version):
            raise RuntimeError("Unexpected WordPress version")
        result = run("run", "--rm", "--no-deps", "-T", "probe", capture=True)
        report = json.loads(result.strip().splitlines()[-1])
        report["wordpress_version"] = version
    finally:
        run("down", "--volumes", "--rmi", "local", "--timeout", "10")
    print(json.dumps(report, sort_keys=True, indent=2))
    if report["benign"]["BLOCK"]:
        raise SystemExit("Unexpected would-block on benign WordPress traffic")


if __name__ == "__main__":
    main()
