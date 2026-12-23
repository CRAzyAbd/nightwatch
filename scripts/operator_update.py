"""Prepare one operator change in a new private file. Never edit the mounted secret."""
import argparse
from getpass import getpass
import json
import os
from pathlib import Path
import secrets
import sys

import bcrypt
import pyotp

from core.contracts import unique_object
from core.operators import validate


def update(source, destination, name, action, role=None):
    rows = json.loads(source.read_text(encoding="utf-8"), object_pairs_hook=unique_object)
    validate(rows)
    if action not in ("add", "remove", "revoke", "rotate", "role"):
        raise ValueError("Unknown operation")
    if (action == "add") == (name in rows):
        raise ValueError("Check the account name and operation")
    if (action in ("role", "add")) != (role is not None):
        raise ValueError("Supply --role only for add and role")
    if action == "remove":
        del rows[name]
    else:
        row = rows.setdefault(name, {})
        row["version"] = secrets.token_hex(16)
        if role is not None:
            row["role"] = role
        if action in ("add", "rotate"):
            if not sys.stdin.isatty():
                raise ValueError("Password changes require an interactive terminal")
            password = getpass("New operator password: ").encode()
            if not 12 <= len(password) <= 72 or password != getpass("Repeat password: ").encode():
                raise ValueError("Use matching 12–72 byte passwords")
            row.update(hash=bcrypt.hashpw(password, bcrypt.gensalt(rounds=12)).decode(),
                       seed=pyotp.random_base32())
    validate(rows)
    with open(
            destination, "x", encoding="utf-8", opener=lambda p, flags: os.open(p, flags, 0o600)) as output:
        json.dump(rows, output, indent=2)
        output.write("\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("add", "role", "rotate", "revoke", "remove"))
    parser.add_argument("name")
    parser.add_argument("--role", choices=("admin", "reviewer", "viewer"))
    args = parser.parse_args()
    try:
        update(Path(".env.operators.json"), Path(".env.operators.next.json"), args.name, args.action, args.role)
    except (ValueError, OSError) as error:
        parser.error(str(error))
    print("Prepared .env.operators.next.json. Deploy privately and replace every worker to apply.")


if __name__ == "__main__":
    main()
