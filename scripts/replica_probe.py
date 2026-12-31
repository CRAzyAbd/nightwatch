"""Validate each local staging replica against the bundled synthetic backend."""
import secrets
import subprocess as sp

if __package__:
    from .pilot import COMPOSE, ROOT
else:
    from pilot import COMPOSE, ROOT

# Execute with the container's own Python and loopback interface. Bypass
# load balancing so a healthy peer cannot mask an unhealthy replacement.
PROBE = """
import http.client
import json
import os
import sys

if (os.getenv("POLICY_APP") != "staging-fixture" or os.getenv("WAF_MODE") != "shadow"
        or os.getenv("TARGET_URL") != "http://target:5001"):
    raise SystemExit("Expected the synthetic staging fixture")
client = http.client.HTTPConnection("127.0.0.1", 8000, timeout=5)
try:
    client.request("GET", "/search?q=books", headers={
        "X-Nightwatch-Surface": "traffic", "User-Agent": sys.argv[1]})
    response = client.getresponse()
    if (response.status != 200 or response.getheader("X-Nightwatch-Verdict") != "ALLOW"
            or json.loads(response.read(4096)).get("query") != "books"):
        raise SystemExit("Unexpected direct response or proxy verdict")
finally:
    client.close()
"""


def query(statement):
    return sp.check_output([*COMPOSE, "exec", "-T", "db", "psql", "-XAtq", "-U", "nightwatch",
                            "-d", "nightwatch", "-v", "ON_ERROR_STOP=1", "-c", statement],
                           cwd=ROOT, text=True, timeout=20).strip()


def revision():
    return int(query("SELECT COALESCE(MAX(version),0) FROM policy_versions WHERE application='staging-fixture'"))


def verify_pair(expected):
    if revision() != expected:
        raise RuntimeError("Policy changed before the replica check")
    nonce = secrets.token_hex(12)
    for name in ("peer", "waf"):
        marker = f"nw-check-{nonce}-{name}"
        sp.run([*COMPOSE, "exec", "-T", name, "python", "-c", PROBE, marker],
               check=True, timeout=20, cwd=ROOT)
        # Only the locally generated hex marker and the two fixed service names
        # enter this statement. Require exactly one committed shadow decision.
        result = query(f"""SELECT count(*), count(*) FILTER (
            WHERE method='GET' AND url='/search' AND verdict='ALLOW'
              AND rules_fired::jsonb ->> -1 = '@shadow:ALLOW')
            FROM request_logs WHERE user_agent='{marker}'""")
        if result != "1|1":
            raise RuntimeError(f"Missing, duplicate or unexpected decision for {name}")
    if revision() != expected:
        raise RuntimeError("Policy changed during the replica check")
    print(f"Direct traffic and committed decisions verified for both replicas at policy v{expected}", flush=True)
