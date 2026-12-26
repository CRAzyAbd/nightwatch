"""Rehearse PostgreSQL recovery between runners with generated data only."""
import argparse
import base64
from contextlib import contextmanager
import hashlib
import os
import secrets
import subprocess as sp
from time import monotonic, sleep

from scripts.check_recovery import PSQL, TABLES, fingerprint

IMAGE = "postgres:16-alpine@sha256:e7642ac3e515e24afb33f63eb6a21f3326e4c0ae6110129f5ef206ee48502c93"
COPY = "COPY (SELECT * FROM request_logs ORDER BY id) TO STDOUT"
INSERT = """
INSERT INTO request_logs (timestamp, ip, method, url, verdict, risk_score)
SELECT '2026-01-01'::timestamp + n * interval '1 second', '192.0.2.1',
       'GET', '/sample/' || n, 'ALLOW', 0 FROM generate_series(1,128) n;
"""


@contextmanager
def temporary_database():
    # Always start a fresh instance. No existing DB, Compose project or data path is accepted.
    container = sp.check_output([
        "docker", "run", "-d", "--rm", "--network", "none",
        "--tmpfs", "/var/lib/postgresql/data:rw,size=256m", "-e", "POSTGRES_USER=nightwatch",
        "-e", "POSTGRES_DB=nightwatch", "-e", "POSTGRES_PASSWORD", IMAGE,
    ], text=True, env=dict(os.environ, POSTGRES_PASSWORD=secrets.token_hex(32))).strip()
    server = ["docker", "exec", "-i", container]
    try:
        for _ in range(120):
            if not sp.run([*server, "pg_isready", "-q", "-h", "127.0.0.1", "-U", "nightwatch"],
                          stdin=sp.DEVNULL).returncode:
                break
            sleep(.25)
        else:
            raise RuntimeError("Temporary PostgreSQL failed to start")
        yield server
    finally:
        sp.run(["docker", "stop", "--time", "5", container], check=True, stdout=sp.DEVNULL)


def produce():
    from sqlalchemy import create_mock_engine
    from api.policies import db  # also registers the audit and policy tables

    statements = []
    dialect = create_mock_engine("postgresql://", lambda sql, *_args, **_kw:
                                 statements.append(str(sql.compile(dialect=dialect.dialect))))
    if set(db.metadata.tables) != set(TABLES):
        raise RuntimeError("Reconcile recovery coverage with application schema")
    db.metadata.create_all(dialect, checkfirst=False)
    with temporary_database() as source:
        sp.run([*source, *PSQL, ";\n".join([*statements, INSERT])], check=True)
        rows, expected = fingerprint(source, COPY)
        if rows != 128:
            raise RuntimeError("Incomplete synthetic fixture")
        archive = sp.check_output([*source, "pg_dump", "-U", "nightwatch", "-Fc", "nightwatch"])
    return dict(archive=base64.b64encode(archive).decode(), checksum=hashlib.sha256(archive).hexdigest(),
                expected=expected.hex())


def consume(archive, checksum, expected):
    data = base64.b64decode(archive, validate=True)
    if hashlib.sha256(data).hexdigest() != checksum:
        raise ValueError("Damaged recovery archive")
    started = monotonic()
    with temporary_database() as target:
        sp.run([*target, "pg_restore", "-U", "nightwatch", "-d", "nightwatch", "--single-transaction",
                "--no-owner", "--exit-on-error"], input=data, check=True)
        for table in TABLES:
            sp.run([*target, *PSQL, f"SELECT * FROM {table} LIMIT 0"], check=True, stdout=sp.DEVNULL)
        rows, actual = fingerprint(target, COPY)
        if rows != 128 or actual.hex() != expected:
            raise RuntimeError("Restored records differ")
        next_id = sp.check_output([*target, PSQL[0], "-At", *PSQL[1:], """
            INSERT INTO request_logs (timestamp, ip, method, url, verdict, risk_score)
            VALUES (now(), '192.0.2.1', 'GET', '/next', 'ALLOW', 0) RETURNING id
        """], text=True).strip()
        if next_id != "129":
            raise RuntimeError("Sequence or write check failed")
        print(f"Verified {len(TABLES)} tables, 128 synthetic records and write 129 in {monotonic()-started:.1f}s")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["export", "restore", "local"])
    args = parser.parse_args()
    if args.mode == "local":
        consume(**produce())
    elif args.mode == "export":
        data = produce()
        with open(os.environ["GITHUB_OUTPUT"], "a") as out:
            for key, value in data.items():
                print(f"{key}={value}", file=out)
    else:
        consume(os.environ["FIXTURE_ARCHIVE"], os.environ["FIXTURE_CHECKSUM"], os.environ["FIXTURE_EXPECTED"])
