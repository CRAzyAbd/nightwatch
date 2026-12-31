"""Smoke test only the disposable staging project on loopback with its default settings."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import argparse
import json
import subprocess
from threading import Event
from time import monotonic, sleep

import requests
import pyotp
from dotenv import dotenv_values

ROOT = Path(__file__).resolve().parents[1]
TRAFFIC = "https://127.0.0.1:18080"
OPERATOR = "https://127.0.0.1:18081"
GRAFANA = "https://127.0.0.1:13000"


def call(url, method="GET", **options):
    with requests.Session() as client:
        client.trust_env = False
        client.verify = str(ROOT / ".tls/server.crt")
        return client.request(method, url, allow_redirects=False, timeout=5, **options)


def panel_queries(dashboard):
    return sorted((panel["id"], panel["title"], tuple(target["expr"] for target in panel["targets"]))
                  for panel in dashboard["panels"])


def credentials(role="admin"):
    key = role.upper()
    password = dotenv_values(ROOT / ".env.staging")[key + "_PASSWORD"]
    secret = dotenv_values(ROOT / ".env.mfa")[key + "_TOTP_SECRET"]
    return {"username": role, "password": password, "otp": pyotp.TOTP(secret).now()}


def failover(auth, policies=False):
    """Stop one disposable replica at a time. Restore it even if a check fails."""
    compose = ["docker", "compose", "--env-file", ".env.staging", "-f", "compose.staging.yml"]

    def run(*args):
        subprocess.run([*compose, *args], cwd=ROOT, check=True)

    def count():
        response = call(OPERATOR + "/api/stats", headers=auth)
        response.raise_for_status()
        return response.json()["total_requests"]

    def sample(stop, started):
        samples, failures = [], 0
        while True:
            began = monotonic()
            try:
                response = call(TRAFFIC + "/readyz")
                if response.status_code != 200 or response.json().get("status") != "ready":
                    failures += 1
            except (requests.RequestException, ValueError):
                failures += 1
            samples.append((monotonic() - began) * 1000)
            started.set()
            if stop.wait(.25):
                return samples, failures

    def cycle(replica):
        before = count()
        try:
            run("stop", replica)
            times = []
            for index in range(4):
                start = monotonic()
                response = call(TRAFFIC + "/search?q=books")
                times.append(round((monotonic() - start) * 1000))
                if response.status_code != 200 or response.json().get("query") != "books":
                    raise AssertionError(f"{replica} offline, request {index + 1} returned "
                                         f"HTTP {response.status_code} after {times[-1]} ms")
                if response.headers.get("X-Nightwatch-Verdict") != "ALLOW":
                    raise RuntimeError("Surviving replica changed the restored decision")
            if count() != before + 4:
                raise RuntimeError("Traffic accounting changed during failover")
            if policies:
                policy = call(OPERATOR + "/api/policies", headers=auth).json()
                resolved = call(OPERATOR + "/api/reviews?state=resolved", headers=auth).json()["items"]
                if (policy["version"] != 2 or len(resolved) != 1 or resolved[0]["label"] != "benign"
                        or resolved[0]["revision"] != 1):
                    raise RuntimeError("Policy rollback or investigation history lost on survivor")
            print(f"Verified traffic, existing session and counters while {replica} was offline. "
                  f"Slowest request took {max(times)} ms.", flush=True)
        finally:
            run("up", "-d", "--no-deps", "--wait", "--wait-timeout", "90", replica)
        sleep(12)  # Allow internal DNS and the passive failure timer to recover.
        if policies:
            if __package__:
                from .replica_probe import verify_pair
            else:
                from replica_probe import verify_pair
            verify_pair(2)

    for replica in ("waf", "peer"):
        stop, started = Event(), Event()
        with ThreadPoolExecutor(max_workers=1) as pool:
            probe = pool.submit(sample, stop, started)
            try:
                if not started.wait(10):
                    raise RuntimeError("No initial HTTPS readiness sample")
                cycle(replica)
            finally:
                stop.set()
            samples, failures = probe.result()
        print(f"{replica} transition: {len(samples)} HTTPS readiness samples, "
              f"{failures} failures, maximum {max(samples):.1f} ms.", flush=True)
        if failures or len(samples) < 2:
            raise RuntimeError("Readiness interruption or incomplete failover measurement")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--failover", action="store_true", help="Stop each disposable WAF replica in turn")
    parser.add_argument("--policies", action="store_true", help="Exercise the fresh CI shadow fixture")
    args = parser.parse_args()
    env = dotenv_values(ROOT / ".env.staging")
    assert call(TRAFFIC + "/readyz").json()["status"] == "ready"
    assert call(TRAFFIC + "/ui").status_code == 404
    assert call(TRAFFIC + "/api/dashboard/data").status_code == 404
    assert call(OPERATOR + "/api/dashboard/data").status_code == 401
    assert call(OPERATOR + "/search").status_code == 404
    assert call(OPERATOR + "/metrics").status_code == 404
    admin = credentials()
    assert call(OPERATOR + "/auth/login", "POST", json=dict(admin, otp="")).status_code == 401
    session = call(OPERATOR + "/auth/login", "POST", json=admin)
    assert session.status_code == 200
    assert call(OPERATOR + "/auth/login", "POST", json=admin).status_code == 401
    auth = {"Authorization": "Bearer " + session.json()["token"]}

    def dashboard():
        return call(OPERATOR + "/api/dashboard/data", headers=auth).json()

    if env.get("VIEWER_PASSWORD"):
        viewer = call(OPERATOR + "/auth/login", "POST",
                      json=credentials("viewer"))
        token = {"Authorization": "Bearer " + viewer.json()["token"]}
        assert call(OPERATOR + "/api/dashboard/data", headers=token).status_code == 200
        assert call(OPERATOR + "/api/blocklist/add", "POST", headers=token).status_code == 403
        assert call(OPERATOR + "/auth/logout", "POST", headers=token).status_code == 200
        for _ in range(4):
            assert call(OPERATOR + "/api/stats", headers=token).status_code == 401
        print("Viewer permissions and server-side logout verified.")

    before = dashboard()["stats"]["total_requests"]
    # A fresh Redis window must admit exactly 30 of 40 concurrent demo requests.
    with ThreadPoolExecutor(max_workers=6) as pool:
        responses = list(pool.map(lambda _: call(TRAFFIC + "/search?q=books"), range(40)))
    statuses = [r.status_code for r in responses]
    assert statuses.count(200) == 30 and statuses.count(403) == 10, statuses
    data = dashboard()
    assert data["stats"]["total_requests"] == before + 40
    assert all("?" not in row["url"] for row in data["recent_logs"][:40])
    source = data["recent_logs"][0]["ip"]
    assert sum(row["verdict"] == "BLOCK" for row in data["recent_logs"][:40]) == 10
    assert any(row["ip"] == source for row in data["blocked_ips"])
    assert call(OPERATOR + "/api/blocklist/remove", "POST",
                json={"ip": source}, headers=auth).status_code == 200
    assert all(row["ip"] != source for row in dashboard()["blocked_ips"])
    assert call(TRAFFIC + "/search?q=books").status_code == 200
    if args.policies:
        url = OPERATOR + "/api/policies"
        current = call(url, headers=auth).json()
        assert current["application"] == "staging-fixture" and current["version"] == 0
        assert dashboard()["waf_mode"] == "shadow"
        data = dict(base=0, mode="known_routes", document='{"GET /search":{"limits":{},"numeric":[]}}')
        assert call(url, "POST", headers=auth, json=data).status_code == 201
        for _ in range(4):
            result = call(TRAFFIC + "/search?q=books")
            assert result.status_code == 200 and result.headers["X-Nightwatch-Verdict"] == "MONITOR"
        assert all(row["shadow_verdict"] == "BLOCK" for row in dashboard()["recent_logs"][:4])
        reviews = OPERATOR + "/api/reviews"
        queue = call(reviews, headers=auth).json()
        assert len(queue["items"]) == 4 and all(row["shadow"] for row in queue["items"])
        for item in queue["items"]:
            feedback = reviews + "/" + str(item["id"])
            assert call(feedback, "POST", headers=auth, json=dict(base=0, label="benign")).status_code == 201
        for base, action in enumerate(("claim", "resolve")):
            transition = call(feedback + "/workflow", "POST", headers=auth, json=dict(base=base, action=action))
            assert transition.status_code == 201 and transition.json()["version"] == base + 1
        resolved = call(reviews + "?state=resolved", headers=auth).json()["items"]
        assert len(resolved) == 1 and resolved[0]["workflow"]["state"] == "resolved"
        events = call(feedback + "/timeline", headers=auth).json()["items"]
        assert sorted(event["value"] for event in events) == ["benign", "claim", "resolve"]
        assert call(reviews, headers=auth).json()["rules"]["PROFILE_FIELD"]["benign"] == 4
        suggestions = call(reviews + "/recommendations", headers=auth).json()["suggestions"]
        assert suggestions[0]["cases"] == 4 and suggestions[0]["rule"] == "PROFILE_FIELD"
        history = call(reviews + "/history", headers=auth).json()["days"]
        assert len(history) == 7 and sum(day["benign"] for day in history) == 4
        report = call(reviews + "/report", headers=auth).json()
        assert report["groups"] == [dict(revision=1, decision="would_block", label="benign", count=4)]
        assert call(url, "POST", headers=auth, json=dict(base=1, restore=0)).status_code == 201
        assert call(TRAFFIC + "/search?q=books").headers["X-Nightwatch-Verdict"] == "ALLOW"
        print("Policy activation, shadow forwarding and rollback verified.")
    events = call(OPERATOR + "/api/audit", headers=auth).json()["events"]
    assert any(e["action"] == "api.remove_from_blocklist" and e["role"] == "admin"
               and e["target_ip"] == source for e in events)
    assert any(e["action"] == "auth.login" and e["status"] == 401 for e in events)
    print("Ingress isolation, shared limit, block removal and all 40 log entries verified.")

    deadline = monotonic() + 75
    expected = panel_queries(json.loads((ROOT / "monitoring/dashboards/nightwatch.json").read_text()))
    grafana_auth = ("admin", env["GRAFANA_PASSWORD"])
    while monotonic() < deadline:
        try:
            panels = call(GRAFANA + "/api/dashboards/uid/nightwatch", auth=grafana_auth)
            metric = call(GRAFANA + "/api/datasources/proxy/uid/nw-prom/api/v1/query",
                          auth=grafana_auth, params={"query": "sum(nightwatch_requests_total)"})
            if (panels.ok and panel_queries(panels.json()["dashboard"]) == expected and metric.ok
                    and any(float(row["value"][1]) >= 40 for row in metric.json()["data"]["result"])):
                for panel_id, _, queries in expected:
                    for expr in queries:
                        result = call(GRAFANA + "/api/datasources/proxy/uid/nw-prom/api/v1/query",
                                      auth=grafana_auth, params={"query": expr})
                        assert result.ok and result.json()["status"] == "success", panel_id
                print(f"Grafana loaded {len(expected)} panels. Prometheus collected at least 40 requests.")
                if args.failover:
                    break
                return
        except (requests.RequestException, ValueError):
            pass
        sleep(2)
    else:
        raise SystemExit("Dashboard or metrics data unavailable")
    failover(auth, args.policies)


if __name__ == "__main__":
    main()
