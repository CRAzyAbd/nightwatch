"""Run a disposable, private WordPress shadow pilot. No host credentials or mounts."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
from tempfile import TemporaryDirectory
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parents[1]


WOO = "11.4.1"
DIGEST = "6070f03b539574e8f74e1fecbe46f310f8319bdc5b75e67f2c080c1f0834b478"


def plugin(folder, local):
    if local is None:
        local = folder / "woocommerce.zip"
        with urlopen(f"https://downloads.wordpress.org/plugin/woocommerce.{WOO}.zip", timeout=120) as r:
            local.write_bytes(r.read(64 * 1024 * 1024))
    with local.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != DIGEST:
            raise RuntimeError("Unexpected WooCommerce package")
    return local


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--concurrent", action="store_true", help="Six local visitors and isolated carts")
    mode.add_argument("--sustained", action="store_true", help="Nine paced six-client windows with --shop")
    mode.add_argument("--scale", action="store_true", help="Compare 6, 12 and 24 local clients with --shop")
    mode.add_argument("--compare", action="store_true", help="Compare two shadow profiles on the same scripted actions")
    mode.add_argument("--soak", action="store_true", help="Repeat 900 read and heartbeat checks over five minutes")
    parser.add_argument("--shop", action="store_true", help="Add WooCommerce and an editor workflow")
    parser.add_argument("--zip", type=Path, help="Use the pinned plugin ZIP from a private local cache")
    args = parser.parse_args()
    if args.scale and not args.shop:
        parser.error("--scale requires --shop")
    if args.sustained and not args.shop:
        parser.error("--sustained requires --shop")
    if args.zip and not args.shop:
        parser.error("--zip requires --shop")
    project = "nw-wp-" + secrets.token_hex(8)
    env = dict(os.environ, WP_CONCURRENT="1" if args.concurrent or args.sustained or args.scale else "0",
               WP_SCALE="1" if args.scale else "0", WP_QUOTA="3400" if args.scale else "500",
               WP_SUSTAINED="1" if args.sustained else "0",
               WP_COMPARE="1" if args.compare else "0",
               WP_SOAK="1" if args.soak else "0", EDITOR_PASSWORD="",
               FIXTURE_PASSWORD=secrets.token_hex(24), FIXTURE_ROOT=secrets.token_hex(24))
    base = ["docker", "compose", "--env-file", os.devnull, "-p", project, "-f", "compose.wordpress.yml"]

    def run(*args, capture=False, source=None):
        return subprocess.run(base + list(args), cwd=ROOT, env=env, stdin=source, check=True, text=True,
                              stdout=subprocess.PIPE if capture else sys.stderr).stdout

    try:
        run("build", "probe")
        run("up", "-d", "--wait", "--wait-timeout", "180", "db", "wordpress")
        version = run("run", "--rm", "--no-deps", "-T", "install", capture=True).strip().splitlines()[-1]
        if not re.fullmatch(r"[0-9]+(?:\.[0-9]+){1,3}", version):
            raise RuntimeError("Unexpected WordPress version")
        if args.shop:
            env["EDITOR_PASSWORD"] = secrets.token_hex(24)
            with TemporaryDirectory() as folder:
                with plugin(Path(folder), args.zip).open("rb") as package:
                    run("run", "--rm", "--no-deps", "-T", "shop", source=package)
        result = run("run", "--rm", "--no-deps", "-T", "probe", capture=True)
        report = json.loads(result.strip().splitlines()[-1])
        report["wordpress_version"] = version
        if args.shop:
            report["woocommerce_version"] = WOO
    finally:
        run("down", "--volumes", "--rmi", "local", "--timeout", "10")
    print(json.dumps(report, sort_keys=True, indent=2))
    if report["benign"]["BLOCK"]:
        raise SystemExit("Unexpected would-block on benign WordPress traffic")


if __name__ == "__main__":
    main()
