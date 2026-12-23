"""Create a fresh private directory of named operators for a pilot."""
import argparse
from getpass import getpass
import json
import os
from pathlib import Path
import re
import secrets
import sys

import bcrypt
import pyotp


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("users", nargs="+", metavar="name=role")
    args = parser.parse_args()
    path = Path(".env.operators.json")
    if path.exists() or not sys.stdin.isatty():
        parser.error("Use an interactive terminal in a fresh private directory")
    rows = {}
    for item in args.users:
        name, _, role = item.partition("=")
        if (not re.fullmatch(r"[a-z][a-z0-9_.-]{0,15}", name) or name in ("admin", "viewer", "anonymous")
                or name in rows or role not in ("admin", "reviewer", "viewer")):
            parser.error("Use distinct names up to 16 characters and admin, reviewer or viewer roles")
        rows[name] = {"role": role}
    if len(rows) > 64 or not any(row["role"] == "admin" for row in rows.values()):
        parser.error("Include an administrator and at most 64 users")
    for name, row in rows.items():
        password = getpass(f"New password for {name}: ").encode()
        if not 12 <= len(password) <= 72 or password != getpass("Repeat password: ").encode():
            parser.error("Use matching 12–72 byte passwords")
        row.update(hash=bcrypt.hashpw(password, bcrypt.gensalt(rounds=12)).decode(),
                   seed=pyotp.random_base32(), version=secrets.token_hex(16))
    with open(path, "x", opener=lambda p, f: os.open(p, f, 0o600)) as output:
        json.dump(rows, output, indent=2)
    print("Created a private operator file. Enroll each authenticator separately.")


if __name__ == "__main__":
    main()
