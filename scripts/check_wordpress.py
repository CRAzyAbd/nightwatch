"""Run a disposable, private WordPress shadow pilot. No host credentials or mounts."""
import argparse
import hashlib
from http.client import IncompleteRead
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import sleep
from urllib.error import HTTPError, URLError
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parents[1]


WOO = "11.4.1"
DIGEST = "6070f03b539574e8f74e1fecbe46f310f8319bdc5b75e67f2c080c1f0834b478"


# GitHub and WordPress.org package the same 5,701 files with different ZIP metadata.
RELEASE_DIGEST = "33059bd2dec09c0574a876d29f2a03f990ab01a778d95acd086d45ff6cad298b"


def download():
    for delay in (2, 5, 10, None):
        try:
            if delay is None:
                url = f"https://github.com/woocommerce/woocommerce/releases/download/{WOO}/woocommerce.zip"
                digest = RELEASE_DIGEST
            else:
                url = f"https://downloads.wordpress.org/plugin/woocommerce.{WOO}.zip"
                digest = DIGEST
            with urlopen(url, timeout=90) as r:
                data = r.read(64 * 1024 * 1024)
            if hashlib.sha256(data).hexdigest() != digest:
                raise RuntimeError("Unexpected WooCommerce package")
            return data
        except HTTPError as error:
            error.close()
            if delay is None or error.code not in (408, 500, 502, 503, 504):
                raise
        except (TimeoutError, ConnectionError, IncompleteRead, URLError) as error:
            if delay is None or isinstance(error, URLError) and not isinstance(error.reason, (TimeoutError, ConnectionError)):
                raise
        print(f"Temporary WooCommerce download failure. Retrying in {delay}s.", file=sys.stderr)
        sleep(delay)


def plugin(folder, local):
    if local is None:
        local = folder / "woocommerce.zip"
        data = download()
        with local.open("xb") as output:
            output.write(data)
        return local
    with local.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() not in (DIGEST, RELEASE_DIGEST):
            raise RuntimeError("Unexpected WooCommerce package")
    return local


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--concurrent", action="store_true", help="Six local visitors and isolated carts")
    mode.add_argument("--sustained", action="store_true", help="Nine paced six-client windows with --shop")
    mode.add_argument("--endurance", action="store_true", help="18 paced store windows with resource sampling")
    mode.add_argument("--long-run", action="store_true", help="27 paced store windows over at least 15 minutes")
    mode.add_argument("--scale", action="store_true", help="Compare 6, 12 and 24 local clients with --shop")
    mode.add_argument("--compare", action="store_true", help="Compare two shadow profiles on the same scripted actions")
    mode.add_argument("--soak", action="store_true", help="Repeat 900 read and heartbeat checks over five minutes")
    parser.add_argument("--pool", action="store_true", help="Reuse up to 24 idle connections on this fixture")
    parser.add_argument("--shop", action="store_true", help="Add WooCommerce and an editor workflow")
    parser.add_argument("--zip", type=Path, help="Use the pinned plugin ZIP from a private local cache")
    args = parser.parse_args()
    if args.long_run and not args.shop:
        parser.error("--long-run requires --shop")
    if args.endurance and not args.shop:
        parser.error("--endurance requires --shop")
    if args.scale and not args.shop:
        parser.error("--scale requires --shop")
    if args.sustained and not args.shop:
        parser.error("--sustained requires --shop")
    if args.zip and not args.shop:
        parser.error("--zip requires --shop")
    project = "nw-wp-" + secrets.token_hex(8)
    env = dict(os.environ, WP_POOL_SIZE="24" if args.pool else "0",
               WP_CONCURRENT="1" if args.concurrent or args.sustained or args.endurance or args.long_run or args.scale else "0",
               WP_SCALE="1" if args.scale else "0", WP_QUOTA="3400" if args.scale else "500",
               WP_SUSTAINED="long" if args.long_run else "extended" if args.endurance else "1" if args.sustained else "0",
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
        report["upstream_pool_size"] = int(env["WP_POOL_SIZE"])
        if args.shop:
            report["woocommerce_version"] = WOO
    finally:
        run("down", "--volumes", "--rmi", "local", "--timeout", "10")
    print(json.dumps(report, sort_keys=True, indent=2))
    if report["benign"]["BLOCK"]:
        raise SystemExit("Unexpected would-block on benign WordPress traffic")


if __name__ == "__main__":
    main()
