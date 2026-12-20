"""Rotate only generated loopback certificates. No host trust changes."""
import argparse
import fcntl
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import tempfile
import time

if __package__:
    from .setup_tls import ROOT, issue, stamp
else:
    from setup_tls import ROOT, issue, stamp

FILES = ("server.key", "server.crt", ".managed")


def reload_edge():
    compose = ["docker", "compose", "--env-file", ".env.staging", "-f", "compose.staging.yml"]
    for option in (["-t"], ["-s", "reload"]):
        subprocess.run(compose + ["exec", "-T", "edge", "nginx", *option], cwd=ROOT, check=True)
    context = ssl.create_default_context(cafile=str(ROOT / ".tls/server.crt"))
    deadline = time.monotonic() + 15
    while True:
        try:
            with socket.create_connection(("127.0.0.1", 18080), timeout=2) as conn:
                with context.wrap_socket(conn, server_hostname="127.0.0.1"):
                    return
        except OSError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.25)


def renew(folder, force=False, reload_fn=reload_edge):
    if not (folder / ".managed").is_file():
        print("No managed certificate. Leaving TLS files unchanged.")
        return False
    with (folder / ".rotation.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if any((folder / name).is_symlink() for name in FILES) or (folder / ".managed").read_text() != stamp(folder):
            raise RuntimeError("TLS files changed outside NIGHTWATCH. Refusing automatic replacement.")
        result = subprocess.run(["openssl", "x509", "-in", str(folder / "server.crt"),
                                 "-noout", "-checkend", "604800"], stdout=subprocess.DEVNULL)
        if result.returncode == 0 and not force:
            print("Certificate valid beyond the renewal window.")
            return False
        with tempfile.TemporaryDirectory(dir=folder) as temp:
            path = Path(temp)
            issue(path)
            for name in FILES:
                shutil.copy2(folder / name, path / ("old-" + name))
            try:
                for name in FILES:
                    (path / name).replace(folder / name)
                reload_fn()
            except BaseException:
                for name in FILES:
                    (path / ("old-" + name)).replace(folder / name)
                reload_fn()
                raise
    print("Rotated local certificate and verified the new TLS connection.")
    return True


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--force", action="store_true")
    mode.add_argument("--watch", action="store_true")
    args = parser.parse_args()
    while True:
        renew(ROOT / ".tls", args.force)
        if not args.watch:
            break
        time.sleep(12 * 3600)
