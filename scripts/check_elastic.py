"""Rehearse decision event collection with disposable, network-isolated Elasticsearch."""
from contextlib import contextmanager
import json
import os
import secrets
import subprocess as sp
import sys
from time import monotonic, sleep
from unittest.mock import patch

IMAGE = ("docker.elastic.co/elasticsearch/elasticsearch:8.17.10@"
         "sha256:cff047b5ac7bc2c8a470b49c5733e64c1689024455e85630288ef5d9a810f6ca")
INDEX = "nightwatch-demo"


def generate():
    os.environ.update(PYTHON_DOTENV_DISABLED="1", ML_ENABLED="false", SECURITY_EVENTS="1",
               RATE_LIMIT_REQUESTS="30", WAF_MODE="shadow", POLICY_APP="", POLICY_ALLOW_BLOCKS="0", ABUSEIPDB_ENABLED="false",
               DATABASE_URL="sqlite:///:memory:", REDIS_URL="", OPERATOR_FILE="", OIDC_FILE="",
               REQUIRE_MFA="0", ROUTE_PROFILE="", PROFILE_MODE="monitor", SHADOW_REPEAT_LIMIT="0",
               TARGET_URL="http://127.0.0.1:5001", API_SECRET_KEY=secrets.token_hex(32),
               JWT_SECRET_KEY=secrets.token_hex(32), ADMIN_PASSWORD=secrets.token_hex(20),
               AUTO_CREATE_TABLES="true", SPLIT_INGRESS="0", TRACE_PERCENT="0", METRICS_TOKEN="")
    os.environ.pop("PROMETHEUS_MULTIPROC_DIR", None)
    from app import create_app
    from core import profile

    app = create_app()
    client = app.test_client()
    policy = profile.parse(json.dumps({"GET /catalog": dict(limits={}, numeric=[], shadow_burst_limit=3)}))
    with (patch("core.profile.configured", return_value=(policy, "known_routes")),
          patch("core.repeats.monotonic", return_value=1.0),
          patch("api.proxy._forward_request", return_value="ok")):
        for path in ["/catalog"] * 5 + ["/catalog?probe=private-value", "/other"]:
            response = client.get(path, headers={"X-Fixture": "private-value"})
            if response.status_code != 200:
                raise RuntimeError("Synthetic request failed")


def events():
    output = sp.check_output([sys.executable, "-m", "scripts.check_elastic", "--fixture"], text=True)
    records = {}
    for line in output.splitlines():
        if not line.startswith("{"):
            continue
        item = json.loads(line)
        if item.get("schema") != "nightwatch.decision.v1":
            continue
        if any(value in line for value in ("private-value", "/catalog", "/other", "127.0.0.1", "X-Fixture")):
            raise RuntimeError("Sensitive fixture data in decision export")
        records[item["event_id"]] = item
    if len(records) != 7:
        raise RuntimeError("Incomplete event export")
    return records


@contextmanager
def temporary_search():
    container = sp.check_output([
        "docker", "run", "-d", "--network", "none", "--hostname", "localhost", "--memory", "2g",
        "-e", "network.host=127.0.0.1", "-e", "discovery.type=single-node", "-e", "xpack.security.enabled=false",
        "-e", "ingest.geoip.downloader.enabled=false", "-e", "ES_JAVA_OPTS=-Xms512m -Xmx512m",
        IMAGE], text=True).strip()
    try:
        def call(path, body=None):
            args = ["docker", "exec", "-i", container, "curl", "-fsS", "--max-time", "15",
                    "http://127.0.0.1:9200/" + path]
            if body is not None:
                args.extend(["-H", "Content-Type: application/x-ndjson", "--data-binary", "@-"])
            return json.loads(sp.check_output(args, input=body, text=True, stderr=sp.PIPE))

        deadline = monotonic() + 100
        while True:
            try:
                if call("_cluster/health")["status"] in ("yellow", "green"):
                    break
            except sp.CalledProcessError:
                if sp.check_output(["docker", "inspect", "-f", "{{.State.Running}}", container],
                                   text=True).strip() != "true":
                    raise RuntimeError("Disposable search node exited early") from None
            if monotonic() >= deadline:
                raise RuntimeError("Elasticsearch startup timed out")
            sleep(2)
        yield call
    finally:
        sp.run(["docker", "rm", "-fv", container], check=True, stdout=sp.DEVNULL)


def check():
    records = events()
    bulk = "".join(json.dumps({"create": {"_id": key}}) + "\n" + json.dumps(row) + "\n"
                   for key, row in records.items())
    with temporary_search() as call:
        for expected in (201, 409):
            response = call(INDEX + "/_bulk?refresh=true", bulk)
            statuses = [row["create"]["status"] for row in response["items"]]
            if statuses != [expected] * len(records):
                raise RuntimeError("Unexpected index or duplicate status")
        hits = call(INDEX + "/_search")["hits"]
        if hits["total"]["value"] != len(records) or {h["_id"]: h["_source"] for h in hits["hits"]} != records:
            raise RuntimeError("Indexed records differ from exported events")
        counts = {}
        for expression, expected in (("route_burst:true", 2), ("shadow_verdict:BLOCK", 1), ("verdict:ALLOW", 5)):
            count = call(INDEX + "/_count?q=" + expression)["count"]
            if count != expected:
                raise RuntimeError("Decision search mismatch")
            counts[expression] = count
        print(json.dumps(dict(indexed=len(records), duplicate_conflicts=len(records), searches=counts)))


if __name__ == "__main__":
    if sys.argv[1:] == ["--fixture"]:
        generate()
    elif len(sys.argv) == 1:
        check()
    else:
        raise SystemExit("Run python -m scripts.check_elastic")
