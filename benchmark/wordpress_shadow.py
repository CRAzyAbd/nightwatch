"""Fixed harmless visitor actions on a new local WordPress. Run via scripts/check_wordpress.py."""
from collections import Counter
import json
import os
import secrets
from threading import Thread
from urllib.parse import urlencode

import requests


POLICY = {
    "GET /": {"limits": {"query." + key: 1 for key in
                         ("s", "p", "rest_route", "per_page", "page", "order", "search", "feed")},
              "numeric": ["query.p", "query.page", "query.per_page"]},
    "POST /wp-admin/admin-ajax.php": {"limits": {"form.action": 1, "form.interval": 1},
                                    "numeric": ["form.interval"], "required_form": ["form.action"]},
}


def visitors():
    yield "home", "/", None
    yield "post", "/?p=1", None
    yield "feed", "/?feed=rss2", None
    yield "login_page", "/wp-login.php", None
    for term in ("Books", "maps", "New arrivals", "Hello world", "books & maps", "café",
                 "children’s stories", "2026", "a+b", "東京", "science fiction", "non-fiction"):
        yield "search", "/?" + urlencode({"s": term}), None
        for order in ("asc", "desc"):
            query = dict(rest_route="/wp/v2/posts", search=term, order=order, per_page=5, page=1)
            yield "rest_search", "/?" + urlencode(query), None
    for size in (1, 2, 5, 10, 20, 50, 100):
        for order in ("asc", "desc"):
            query = dict(rest_route="/wp/v2/posts", order=order, per_page=size, page=1)
            yield "rest_list", "/?" + urlencode(query), None
    for interval in (15, 30, 60, 90, 120):
        yield "heartbeat", "/wp-admin/admin-ajax.php", {"action": "heartbeat", "interval": interval}


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def check_response(kind, response):
    require(response.status_code == 200, f"Unexpected {kind} status {response.status_code}")
    if kind.startswith("rest_"):
        items = response.json()
        require(isinstance(items, list) and (kind != "rest_list" or len(items) > 0)
                and all("id" in item and "title" in item for item in items), "Wrong REST content")
    elif kind == "heartbeat":
        require("server_time" in response.json(), "Missing WordPress heartbeat")
    elif kind == "feed":
        require(b"<rss" in response.content, "Missing feed")
    else:
        require(b"Bookshop" in response.content, f"Missing WordPress HTML for {kind}")


def exercise(base):
    client = requests.Session()
    client.trust_env = False

    def send(path, data=None, **kwargs):
        return client.request("POST" if data is not None or "json" in kwargs else "GET", base + path,
                              data=data, timeout=15, allow_redirects=False, **kwargs)

    session = send("/auth/login", json={"username": "admin", "password": os.environ["ADMIN_PASSWORD"]})
    auth = {"Authorization": "Bearer " + session.json()["token"]}
    require(send("/api/dashboard/data", headers=auth).json()["waf_mode"] == "shadow", "Expected shadow")
    body = dict(base=0, mode="known_routes", document=json.dumps(POLICY))
    require(send("/api/policies", headers=auth, json=body).status_code == 201, "Policy setup failed")
    cases = list(visitors())
    actions = []
    for kind, path, data in cases:
        response = send(path, data)
        check_response(kind, response)
        actions.append(response.headers["X-Nightwatch-Verdict"])
    # A benign protocol error exercises the required field check. WordPress returns HTTP 400.
    control = send("/wp-admin/admin-ajax.php", {"interval": 30})
    require(control.status_code == 400 and control.content.strip() == b"0" and
            control.headers.get("X-Nightwatch-Verdict") == "MONITOR", "Control did not reach WordPress")
    rows = send("/api/logs?limit=1000", headers=auth).json()["logs"]
    require(len(rows) == len(cases) + 1, "Missing or unexpected records")
    control_row = rows.pop(0)
    require(control_row["shadow_verdict"] == "BLOCK" and control_row["verdict"] == "MONITOR"
            and "PROFILE_FORM_REQUIRED" in control_row["rules_fired"], "Missing control decision")
    counts = Counter(ALLOW=0, MONITOR=0, BLOCK=0)
    flagged = Counter()
    for (kind, path, data), effective, row in zip(cases, actions, reversed(rows), strict=True):
        shadow = row["shadow_verdict"]
        require(row["method"] == ("POST" if data else "GET") and row["url"] == path.partition("?")[0]
                and shadow in counts and effective == row["verdict"] == ("MONITOR" if shadow == "BLOCK" else shadow),
                "Unexpected forwarding or log decision")
        counts[shadow] += 1
        if shadow != "ALLOW":
            flagged[kind + "_" + shadow] += 1
    require(send("/api/dashboard/data", headers=auth).json()["blocked_ips"] == [], "Unexpected ban")
    require(send("/api/policies", headers=auth, json=dict(base=1, restore=0)).status_code == 201,
            "Could not restore policy")
    require(send("/api/policies", headers=auth).json()["routes"] is None, "Rollback did not persist")
    client.close()
    return dict(benign=counts, flagged=flagged, categories=Counter(k for k, _, _ in cases), verified_logs=len(cases) + 1,
                control=dict(shadow="BLOCK", forwarded=True, wordpress_status=400), rollback=True)


def main():
    require(os.getenv("TARGET_URL") == "http://wordpress" and os.getenv("WAF_MODE") == "shadow"
            and os.getenv("POLICY_APP") == "wordpress-fixture"
            and os.getenv("DATABASE_URL") == "sqlite:////tmp/fixture.db", "Use disposable Compose fixture")
    for key in ("ADMIN_PASSWORD", "JWT_SECRET_KEY", "API_SECRET_KEY"):
        os.environ[key] = secrets.token_hex(24)
    from werkzeug.serving import make_server
    from app import create_app
    server = make_server("127.0.0.1", 0, create_app())
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        report = exercise(f"http://127.0.0.1:{server.server_port}")
    finally:
        server.shutdown()
        thread.join()
        server.server_close()
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
