"""Create unique local credentials without printing them or replacing a .env file."""
import os
from pathlib import Path
import secrets

path = Path(__file__).resolve().parents[1] / ".env"


def main():
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        raise SystemExit(".env already exists. See README.md to update it manually.") from None
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write("ADMIN_USERNAME=admin\n")
        f.write(f"ADMIN_PASSWORD={secrets.token_urlsafe(24)}\n")
        for key in ("API_SECRET_KEY", "JWT_SECRET_KEY"):
            f.write(f"{key}={secrets.token_hex(32)}\n")
        f.write("ABUSEIPDB_ENABLED=false\n")
    print("Created .env. Open it locally to find your dashboard credentials.")


if __name__ == "__main__":
    main()
