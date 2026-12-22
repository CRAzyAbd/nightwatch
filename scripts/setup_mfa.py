"""Generate independent authenticator seeds for a private staging exercise."""
import os
from pathlib import Path
import base64
import secrets


def main(folder=Path(__file__).resolve().parents[1]):
    path = folder / ".env.mfa"
    try:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        raise SystemExit(".env.mfa already exists. Keep existing enrollments.") from None
    with os.fdopen(fd, "w", encoding="ascii") as f:
        for role in ("ADMIN", "VIEWER"):
            seed = base64.b32encode(secrets.token_bytes(20)).decode("ascii")
            f.write(f"{role}_TOTP_SECRET={seed}\n")
    print("Created .env.mfa. Enroll each account privately in its authenticator.")


if __name__ == "__main__":
    main()
