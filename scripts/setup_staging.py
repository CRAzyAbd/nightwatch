"""Generate local staging credentials. Never print or overwrite them."""
import os
from pathlib import Path
import secrets

def generate(folder):
    path = folder / ".env.staging"
    try:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        raise SystemExit(".env.staging already exists. Reusing it requires no setup.") from None
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        for key in ("API_SECRET_KEY", "JWT_SECRET_KEY", "ADMIN_PASSWORD", "PG_PASSWORD",
                    "VIEWER_PASSWORD", "REDIS_PASSWORD", "METRICS_TOKEN", "GRAFANA_PASSWORD"):
            f.write(f"{key}={secrets.token_hex(24)}\n")
    print("Created .env.staging with independent local credentials.")


if __name__ == "__main__":
    generate(Path(__file__).resolve().parents[1])
