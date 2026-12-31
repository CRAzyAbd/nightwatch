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
INSERT = """
INSERT INTO request_logs (timestamp, ip, method, url, verdict, risk_score)
SELECT '2026-01-01'::timestamp + n * interval '1 second', '192.0.2.1',
       'GET', '/sample/' || n, 'ALLOW', 0 FROM generate_series(1,128) n;
UPDATE request_logs SET verdict='MONITOR', rules_fired='["PROFILE_FIELD","@shadow:BLOCK"]' WHERE id=1;
INSERT INTO stats_daily (date,total,blocked,monitored,allowed) VALUES ('2026-01-01',128,0,1,127);
INSERT INTO blocked_ips (ip,reason,blocked_at) VALUES ('192.0.2.2','fixture',now());
INSERT INTO otp_counters (id,step) VALUES ('fixture',100);
INSERT INTO operator_events (occurred,action,actor,role,status) VALUES (now(),'review','demo','admin',201);
INSERT INTO policy_versions (application,version,author,created,mode,document)
VALUES ('demo',1,'demo',now(),'monitor','{"GET /sample/1":{"limits":{},"numeric":[]}}');
INSERT INTO review_cases (id,application,revision) VALUES (1,'demo',1);
INSERT INTO review_feedback (case_id,version,label,actor,created) VALUES (1,1,'benign','demo',now());
INSERT INTO case_events (case_id,version,action,actor,created) VALUES (1,1,'claim','demo',now());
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
        return snapshot(source, 128)


def state(server, requests):
    digest = hashlib.sha256()
    for table in TABLES:
        count, data = fingerprint(server, f"COPY (SELECT * FROM {table} ORDER BY id) TO STDOUT")
        if count != (requests if table == "request_logs" else 1):
            raise RuntimeError(f"Unexpected record count for {table}")
        digest.update(data)
        if table not in ("otp_counters", "review_cases"):
            _, sequence = fingerprint(server, f"COPY (SELECT last_value,is_called FROM {table}_id_seq) TO STDOUT")
            digest.update(sequence)
    # Compare application-visible daily aggregates with the recovered journal.
    mismatch = sp.check_output([*server, PSQL[0], "-At", *PSQL[1:], """
      WITH journal AS (
        SELECT timestamp::date AS date, count(*) AS total,
               count(*) FILTER (WHERE verdict='ALLOW') AS allowed,
               count(*) FILTER (WHERE verdict='MONITOR') AS monitored,
               count(*) FILTER (WHERE verdict='BLOCK') AS blocked
        FROM request_logs GROUP BY timestamp::date)
      SELECT count(*) FROM journal j FULL JOIN stats_daily s USING (date)
      WHERE (j.total,j.allowed,j.monitored,j.blocked)
            IS DISTINCT FROM (s.total,s.allowed,s.monitored,s.blocked)
    """], text=True).strip()
    if mismatch != "0":
        raise RuntimeError("Recovered dashboard totals differ from the request journal")
    return digest.hexdigest()


def snapshot(server, requests):
    expected = state(server, requests)
    archive = sp.check_output([*server, "pg_dump", "-U", "nightwatch", "-Fc", "nightwatch"])
    return dict(archive=base64.b64encode(archive).decode(), checksum=hashlib.sha256(archive).hexdigest(),
                expected=expected)


def consume(archive, checksum, expected, *, failback=False):
    data = base64.b64decode(archive, validate=True)
    if hashlib.sha256(data).hexdigest() != checksum:
        raise ValueError("Damaged recovery archive")
    started = monotonic()
    with temporary_database() as target:
        sp.run([*target, "pg_restore", "-U", "nightwatch", "-d", "nightwatch", "--single-transaction",
                "--no-owner", "--exit-on-error"], input=data, check=True)
        requests = 129 if failback else 128
        if state(target, requests) != expected:
            raise RuntimeError("Restored records or sequences differ")
        next_id = sp.check_output([*target, PSQL[0], "-At", *PSQL[1:], """
            WITH decision AS (
              INSERT INTO request_logs (timestamp, ip, method, url, verdict, risk_score)
              VALUES ('2026-01-01'::timestamp, '192.0.2.1', 'GET', '/next', 'ALLOW', 0) RETURNING id),
            daily AS (
              UPDATE stats_daily SET total=total+1, allowed=allowed+1
              WHERE date='2026-01-01' RETURNING date)
            SELECT id FROM decision CROSS JOIN daily
        """], text=True).strip()
        if next_id != str(requests + 1):
            raise RuntimeError("Sequence or write check failed")
        state(target, requests + 1)
        print(f"Verified {len(TABLES)} tables, {requests} requests and write {next_id} in {monotonic()-started:.1f}s")
        if not failback:
            return snapshot(target, requests + 1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["export", "restore", "failback", "local"])
    args = parser.parse_args()
    if args.mode == "local":
        consume(**consume(**produce()), failback=True)
    else:
        data = produce() if args.mode == "export" else consume(
            os.environ["FIXTURE_ARCHIVE"], os.environ["FIXTURE_CHECKSUM"], os.environ["FIXTURE_EXPECTED"],
            failback=args.mode == "failback")
        if data:
            with open(os.environ["GITHUB_OUTPUT"], "a") as out:
                for key, value in data.items():
                    print(f"{key}={value}", file=out)
