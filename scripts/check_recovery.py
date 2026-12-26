"""Restore a stopped-traffic staging snapshot into an isolated PostgreSQL instance."""
import hashlib
import os
import secrets
import subprocess as sp
import time

COMPOSE = ["docker", "compose", "--env-file", ".env.staging", "-f", "compose.staging.yml"]
PSQL = ["psql", "-Xq", "-v", "ON_ERROR_STOP=1", "-U", "nightwatch", "-d", "nightwatch", "-c"]
TABLES = ("request_logs", "stats_daily", "blocked_ips", "otp_counters", "operator_events",
          "policy_versions", "review_cases", "review_feedback", "case_events")


def fingerprint(server, query):
    digest = hashlib.sha256()
    rows = 0
    with sp.Popen([*server, *PSQL, query], stdout=sp.PIPE) as proc:
        for line in proc.stdout:
            digest.update(line)
            rows += 1
        if proc.wait():
            raise SystemExit("Database comparison query failed")
    return rows, digest.digest()


def restore(source, container, command):
    target = ["docker", "exec", container]
    for _ in range(100):
        if sp.run([*target, "pg_isready", "-q", "-h", "127.0.0.1", "-U", "nightwatch"]).returncode == 0:
            break
        time.sleep(0.25)
    else:
        raise SystemExit("Recovery database did not start")

    with sp.Popen(command, stdout=sp.PIPE) as dump:
        try:
            sp.run(["docker", "exec", "-i", container, "pg_restore", "-U", "nightwatch",
                    "-d", "nightwatch", "--single-transaction", "--exit-on-error", "--no-owner"],
                   stdin=dump.stdout, check=True)
        finally:
            dump.stdout.close()
        if dump.wait():
            raise SystemExit("Archive read failed")

    for table in TABLES:
        query = f"COPY (SELECT * FROM public.{table} ORDER BY id) TO STDOUT"
        if source is None:
            count, _ = fingerprint(target, query)
            print(f"Readable {table} ({count} records)")
            continue
        expected = fingerprint(source, query)
        if not expected[0] and table != "blocked_ips":
            raise SystemExit(f"Missing {table} data. Run the staging policy smoke test first.")
        if expected != fingerprint(target, query):
            raise SystemExit(f"Record mismatch in {table}. Check for concurrent writes.")
        if table not in ("review_cases", "otp_counters"):
            seq = f"COPY (SELECT last_value, is_called FROM public.{table}_id_seq) TO STDOUT"
            if fingerprint(source, seq) != fingerprint(target, seq):
                raise SystemExit(f"Sequence mismatch for {table}")
        print(f"Verified {table} ({expected[0]} records)")

    sp.run([*target, *PSQL, """
        BEGIN;
        INSERT INTO operator_events (occurred, action, actor, role, status)
        VALUES (now(), 'recovery-check', 'fixture', 'admin', 200);
        ROLLBACK;
    """], check=True)


def staging_source():
    source_id = sp.check_output([*COMPOSE, "ps", "-q", "db"], text=True).strip()
    if not source_id or len(source_id.split()) != 1:
        raise SystemExit("Expected one running staging database")
    return source_id


def rehearse(image, source, command):
    start = time.monotonic()
    container = sp.check_output([
        "docker", "run", "-d", "--rm", "--network", "none",
        "--tmpfs", "/var/lib/postgresql/data:rw,size=512m", "-e", "POSTGRES_USER=nightwatch",
        "-e", "POSTGRES_DB=nightwatch", "-e", "POSTGRES_PASSWORD", image,
    ], text=True, env=dict(os.environ, POSTGRES_PASSWORD=secrets.token_hex(32))).strip()
    try:
        restore(source, container, command)
        print(f"Independent PostgreSQL restore and write check passed in {time.monotonic() - start:.1f}s")
    finally:
        sp.run(["docker", "stop", "--time", "5", container], check=True, stdout=sp.DEVNULL)


if __name__ == "__main__":
    source_id = staging_source()
    image = sp.check_output(["docker", "inspect", "-f", "{{.Image}}", source_id], text=True).strip()
    source = ["docker", "exec", source_id]
    rehearse(image, source, [*source, "pg_dump", "-U", "nightwatch", "-Fc", "nightwatch"])
