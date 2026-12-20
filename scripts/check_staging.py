"""Smoke test only the disposable staging project on loopback with its default settings."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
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


def credentials(role="admin"):
    key = role.upper()
    password = dotenv_values(ROOT / ".env.staging")[key + "_PASSWORD"]
    secret = dotenv_values(ROOT / ".env.mfa")[key + "_TOTP_SECRET"]
    return {"username": role, "password": password, "otp": pyotp.TOTP(secret).now()}


def main():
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
    events = call(OPERATOR + "/api/audit", headers=auth).json()["events"]
    assert any(e["action"] == "api.remove_from_blocklist" and e["role"] == "admin"
               and e["target_ip"] == source for e in events)
    assert any(e["action"] == "auth.login" and e["status"] == 401 for e in events)
    print("Ingress isolation, shared limit, block removal and all 40 log entries verified.")

    deadline = monotonic() + 75
    grafana_auth = ("admin", env["GRAFANA_PASSWORD"])
    while monotonic() < deadline:
        try:
            panels = call(GRAFANA + "/api/dashboards/uid/nightwatch", auth=grafana_auth)
            metric = call(GRAFANA + "/api/datasources/proxy/uid/nw-prom/api/v1/query",
                          auth=grafana_auth, params={"query": "sum(nightwatch_requests_total)"})
            if (panels.ok and len(panels.json()["dashboard"]["panels"]) == 6 and metric.ok
                    and any(float(row["value"][1]) >= 40 for row in metric.json()["data"]["result"])):
                print("Grafana loaded six panels. Prometheus collected at least 40 requests.")
                return
        except (requests.RequestException, ValueError):
            pass
        sleep(2)
    raise SystemExit("Dashboard or metrics data unavailable")


if __name__ == "__main__":
    main()
