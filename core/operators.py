"""Read the optional, deployment-owned operator directory once per worker."""
import json
from pathlib import Path
import re

import bcrypt
from core.contracts import unique_object


def directory(path):
    rows = json.loads(Path(path).read_text(encoding="utf-8"), object_pairs_hook=unique_object)
    return validate(rows)


def validate(rows):
    if not isinstance(rows, dict) or not 1 <= len(rows) <= 64:
        raise ValueError("Expected 1 to 64 named operators")
    accounts, seeds, versions = {}, {}, {}
    for user, row in rows.items():
        if (not re.fullmatch(r"[a-z][a-z0-9_.-]{0,15}", user) or user in ("admin", "viewer", "anonymous")
                or not isinstance(row, dict) or set(row) != {"role", "hash", "seed", "version"}
                or not all(isinstance(v, str) for v in row.values())
                or row["role"] not in ("admin", "reviewer", "viewer")
                or not re.fullmatch(r"\$2b\$12\$[./A-Za-z0-9]{53}", row["hash"])
                or not re.fullmatch(r"[A-Z2-7]{32}", row["seed"]) or row["seed"] in seeds.values()
                or not re.fullmatch(r"[a-f0-9]{32}", row["version"]) or row["version"] in versions.values()):
            raise ValueError("Invalid named operator or duplicate factor")
        hashed = row["hash"].encode()
        bcrypt.checkpw(b"", hashed)  # Validate salt before accepting logins.
        accounts[user] = row["role"], hashed
        seeds[user] = row["seed"]
        versions[user] = row["version"]
    if not any(role == "admin" for role, _ in accounts.values()):
        raise ValueError("At least one named administrator is required")
    return accounts, seeds, versions
