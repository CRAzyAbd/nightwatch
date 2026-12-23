"""Measure the proxy database path with isolated SQLite data and no HTTP listener."""
import json
import os
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory
from time import perf_counter_ns
from unittest.mock import patch

from benchmark.wordpress_concurrent import summarize


def run():
    with TemporaryDirectory() as folder, patch.dict(os.environ, {
        "DATABASE_URL": f"sqlite:///{Path(folder) / 'fixture.db'}", "AUTO_CREATE_TABLES": "true",
        "POLICY_APP": "store", "POLICY_ALLOW_BLOCKS": "1", "ROUTE_PROFILE": "",
        "JWT_SECRET_KEY": secrets.token_hex(32), "API_SECRET_KEY": secrets.token_hex(32),
        "ADMIN_PASSWORD": secrets.token_hex(18), "VIEWER_PASSWORD": "", "REQUIRE_MFA": "0",
        "OPERATOR_FILE": "", "REDIS_URL": "", "ABUSEIPDB_ENABLED": "false",
        "ML_ENABLED": "false", "PYTHON_DOTENV_DISABLED": "1", "TARGET_URL": "http://127.0.0.1:5001",
    }):
        from app import create_app
        from api.policies import Revision, active
        from storage.db import db, db_check_ip, log_request, RequestLog, StatsDaily

        app = create_app()
        with app.app_context():
            db.session.add(Revision(application="store", version=1, author="fixture", mode="monitor",
                                    document='{"GET /books":{"limits":{},"numeric":[]}}'))
            db.session.commit()
        samples = []
        for i in range(2200):
            with app.app_context():
                start = perf_counter_ns()
                status = db_check_ip("192.0.2.1")
                routes, mode = active()
                log_request({"verdict": "ALLOW"}, {"url": "/books", "ip": "192.0.2.1"})
                elapsed = (perf_counter_ns() - start) / 1e6
                if mode != "monitor" or "GET /books" not in routes or status["is_blocked"]:
                    raise RuntimeError("Unexpected lookup result")
                if i >= 200:
                    samples.append(elapsed)
        with app.app_context():
            count = RequestLog.query.filter_by(verdict="ALLOW").count()
            if count != 2200 or sum(row.allowed for row in StatsDaily.query.all()) != count:
                raise RuntimeError("Incomplete durable log")
            db.session.remove()
            db.engine.dispose()
        return dict(samples=len(samples), verified=count, latency_ms=summarize(samples))


if __name__ == "__main__":
    print(json.dumps(run()))
