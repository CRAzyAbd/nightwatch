"""Encrypted pilot snapshots and isolated restore checks. No automatic deletion."""
import argparse
import os
from pathlib import Path
import secrets
import subprocess as sp
from tempfile import TemporaryDirectory

from check_recovery import COMPOSE, rehearse, staging_source

ROOT = Path(__file__).resolve().parents[1]
RESTIC = "restic/restic:0.18.1@sha256:39d9072fb5651c80d75c7a811612eb60b4c06b32ffe87c2e9f3c7222e1797e76"
POSTGRES = "postgres:16-alpine@sha256:e7642ac3e515e24afb33f63eb6a21f3326e4c0ae6110129f5ef206ee48502c93"


def location(variable):
    value = os.environ.get(variable)
    if not value or not Path(value).is_absolute():
        raise SystemExit(f"Supply an absolute path for {variable}")
    path = Path(value).resolve(strict=True)
    if path.is_relative_to(ROOT) or "," in str(path):
        raise SystemExit(f"Keep {variable} outside the checkout and avoid commas")
    return path


def execute(action):
    repository = location("NIGHTWATCH_REPOSITORY")
    key = location("NIGHTWATCH_KEY_FILE")
    if not repository.is_dir() or ROOT.is_relative_to(repository) or key.is_relative_to(repository):
        raise SystemExit("Use a dedicated repository separate from the key and checkout")
    if not key.is_file() or key.stat().st_mode & 0o077 or not key.stat().st_size:
        raise SystemExit("Supply a nonempty private key file with permissions 0600 or 0400")
    user = f"{os.getuid()}:{os.getgid()}"
    os.environ.update(NIGHTWATCH_REPOSITORY=str(repository), NIGHTWATCH_KEY_FILE=str(key))
    restic = ["docker", "run", "--rm", "--user", user, "--network", "none", "--read-only", "--tmpfs", "/tmp",
              "--mount", f"type=bind,source={repository},target=/repository",
              "--mount", f"type=bind,source={key},target=/run/key,readonly",
              RESTIC, "--no-cache", "-r", "/repository", "--password-file", "/run/key"]
    if action in ("init", "drill"):
        if any(repository.iterdir()):
            raise SystemExit("Initialize only an empty directory")
        sp.run([*restic, "init"], check=True)
    if action in ("save", "drill"):
        staging_source()
        sp.run([*COMPOSE, "-f", "compose.backup.yml", "run", "--build", "--no-deps",
                "--rm", "-T", "--user", user, "backup"], check=True)
    if action in ("verify", "drill"):
        sp.run([*restic, "check", "--read-data"], check=True)
        source = ["docker", "exec", staging_source()] if action == "drill" else None
        rehearse(POSTGRES, source, [*restic, "dump", "--host", "nightwatch", "latest", "/nightwatch.dump"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("init", "save", "verify", "drill"))
    args = parser.parse_args()
    os.chdir(ROOT)
    if args.action != "drill":
        execute(args.action)
        return
    # Never use an operator's repository, password file or retention settings during CI.
    with TemporaryDirectory() as temp:
        key = Path(temp) / "key"
        key.touch(mode=0o600)
        key.write_text(secrets.token_hex(32))
        directory = Path(temp) / "repo"
        directory.mkdir(mode=0o700)
        os.environ.update(NIGHTWATCH_REPOSITORY=str(directory), NIGHTWATCH_KEY_FILE=str(key))
        execute("drill")
        execute("verify")


if __name__ == "__main__":
    main()
