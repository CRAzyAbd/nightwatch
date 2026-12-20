"""Prepare one shared metrics directory per Gunicorn master in the staging container."""
import os
from tempfile import mkdtemp


def main():
    workers = int(os.getenv("WEB_CONCURRENCY", "2"))
    if workers < 1 or workers > 32:
        raise SystemExit("Choose 1–32 workers")
    if workers > 1 and (not os.getenv("REDIS_URL") or
                        not os.getenv("DATABASE_URL", "").startswith("postgresql+psycopg://")):
        raise SystemExit("Multiple workers require PostgreSQL and Redis")
    os.environ["PROMETHEUS_MULTIPROC_DIR"] = mkdtemp(prefix="nightwatch-metrics-")
    # Serialize schema initialization before worker startup. No DB handles cross fork.
    from app import create_app
    from storage.db import db
    with create_app().app_context():
        db.engine.dispose()
    os.environ["AUTO_CREATE_TABLES"] = "false"
    os.execvp("gunicorn", ["gunicorn", "--no-control-socket", "--workers", str(workers), "--bind", "0.0.0.0:8000",
                           "--timeout", "30", "--graceful-timeout", "20", "app:create_app()"])


if __name__ == "__main__":
    main()
