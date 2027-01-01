"""Fixed harmless visitor actions on a new local WordPress. Run via scripts/check_wordpress.py."""
from collections import Counter
from contextlib import contextmanager
from types import SimpleNamespace
from unittest.mock import patch
import json
import os
import secrets
from threading import Thread
from time import monotonic, sleep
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


def shop_and_editor(send, cases, actions):
    def visit(kind, path, *, status=200, **kwargs):
        response = send(path, **kwargs)
        require(response.status_code == status, f"{kind} returned HTTP {response.status_code}")
        cases.append((kind, path, response.request.method == "POST"))
        actions.append(response.headers["X-Nightwatch-Verdict"])
        return response

    store = "/?rest_route=/wc/store/v1/"
    products = visit("catalog", store + "products").json()
    require(len(products) == 1 and products[0]["name"] == "Field notes", "Wrong product")
    cart = visit("cart", store + "cart")
    require(cart.json()["items_count"] == 0, "Expected empty cart")
    headers = {"Cart-Token": cart.headers["Cart-Token"]}
    item = visit("cart_add", store + "cart/add-item", status=201, json={"id": products[0]["id"], "quantity": 1},
                 headers=headers).json()
    require(item["items_count"] == 1, "Add failed")
    key = item["items"][0]["key"]
    updated = visit("cart_update", store + "cart/update-item", json={"key": key, "quantity": 2},
                    headers=headers).json()
    require(updated["items_count"] == 2, "Quantity change failed")
    empty = visit("cart_remove", store + "cart/remove-item", json={"key": key}, headers=headers).json()
    require(empty["items_count"] == 0, "Remove failed")

    visit("editor_login", "/wp-login.php", data={"log": "fixtureeditor",
          "pwd": os.environ["EDITOR_PASSWORD"], "testcookie": "1"}, status=302)
    nonce = visit("editor_session", "/wp-admin/admin-ajax.php?action=rest-nonce").text
    require(len(nonce) == 10, "Invalid editor session")
    headers = {"X-WP-Nonce": nonce}
    posts = "/?rest_route=/wp/v2/posts"
    post = visit("draft", posts, json={"title": "Reading list", "status": "draft"}, headers=headers,
                 status=201).json()
    require(post["status"] == "draft", "Expected a private draft")
    endpoint = posts + "/" + str(post["id"])
    content = "<!-- wp:paragraph -->\n<p>Reading recommendations</p>\n<!-- /wp:paragraph -->"
    update = visit("block_edit", endpoint, json={"content": content}, headers=headers).json()
    require(update["status"] == "draft", "Unexpected publication")
    saved = visit("read_draft", endpoint + "&context=edit", headers=headers).json()
    require(saved["content"]["raw"] == content, "Draft content changed")
    heading = '<!-- wp:heading -->\n<h2 class="wp-block-heading">Books</h2>\n<!-- /wp:heading -->'
    mixed = heading + "\n\n" + content
    draft = visit("heading_edit", endpoint, json={"content": mixed}, headers=headers).json()
    require(draft["status"] == "draft", "Unexpected publication")
    read = visit("heading_read", endpoint + "&context=edit", headers=headers).json()
    require(read["content"]["raw"] == mixed, "Heading or paragraph changed")
    separator = '<!-- wp:separator -->\n<hr class="wp-block-separator has-alpha-channel-opacity"/>\n<!-- /wp:separator -->'
    divided = "\n\n".join((mixed, separator, content))
    draft = visit("separator_edit", endpoint, json={"content": divided}, headers=headers).json()
    require(draft["status"] == "draft", "Unexpected publication")
    read = visit("separator_read", endpoint + "&context=edit", headers=headers).json()
    require(read["content"]["raw"] == divided, "Separator draft changed")
    for words in ("<strong>New</strong> books", "A <em>short</em> list", "<strong>New</strong> <em>today</em>"):
        styled = content.replace("Reading recommendations", words)
        draft = visit("inline_edit", endpoint, json={"content": styled}, headers=headers).json()
        require(draft["status"] == "draft", "Unexpected publication")
        read = visit("inline_read", endpoint + "&context=edit", headers=headers).json()
        require(read["content"]["raw"] == styled, "Inline formatting changed")
    for kind in ("preformatted", "verse"):
        text = (f'<!-- wp:{kind} -->\n<pre class="wp-block-{kind}">Reading list\n'
                f'New books</pre>\n<!-- /wp:{kind} -->')
        draft = visit("pre_edit", endpoint, json={"content": text}, headers=headers).json()
        require(draft["status"] == "draft", "Unexpected publication")
        read = visit("pre_read", endpoint + "&context=edit", headers=headers).json()
        require(read["content"]["raw"] == text, "Preformatted draft changed")
    for count in (1, 3, 16):
        items = "\n\n".join(f"<!-- wp:list-item -->\n<li>Book {i}</li>\n<!-- /wp:list-item -->" for i in range(count))
        for kind, opening, tag in (("list", "<!-- wp:list -->", "ul"),
                                   ("ordered", '<!-- wp:list {"ordered":true} -->', "ol")):
            listing = f'{opening}\n<{tag} class="wp-block-list">{items}</{tag}>\n<!-- /wp:list -->'
            draft = visit(kind + "_edit", endpoint, json={"content": listing}, headers=headers).json()
            require(draft["status"] == "draft", "Unexpected publication")
            read = visit(kind + "_read", endpoint + "&context=edit", headers=headers).json()
            require(read["content"]["raw"] == listing, "List draft changed")
    for count in (2, 4, 12, 32):
        paragraphs = "\n\n".join(content.replace("Reading recommendations", f"Reading list {i}")
                                  for i in range(count))
        draft = visit("multi_edit", endpoint, json={"content": paragraphs}, headers=headers).json()
        require(draft["status"] == "draft", "Unexpected publication")
        read = visit("multi_read", endpoint + "&context=edit", headers=headers).json()
        require(read["content"]["raw"] == paragraphs, "Multi-paragraph content changed")

    if os.getenv("WP_SQL_VALIDATION") == "1":
        from benchmark.wordpress_sql_fixture import exercise
        return exercise(visit, endpoint, headers)


def soak(base, read_logs, last_id):
    """Bounded closed-loop traffic on the private fixture. Never follow redirects."""
    plan = list(visitors())
    if os.getenv("EDITOR_PASSWORD"):
        plan.append(("catalog", "/?rest_route=/wc/store/v1/products", None))
    samples, checks = [], []
    counts = Counter(ALLOW=0, MONITOR=0, BLOCK=0)
    started = monotonic()
    with requests.Session() as visitor:
        visitor.trust_env = False
        for i in range(900):
            kind, path, data = plan[i % len(plan)]
            start = monotonic()
            response = visitor.request("POST" if data else "GET", base + path, data=data,
                                       timeout=15, allow_redirects=False)
            samples.append((monotonic() - start) * 1000)
            if kind == "catalog":
                require(response.status_code == 200 and response.json()[0]["name"] == "Field notes",
                        "Missing catalog item")
            else:
                check_response(kind, response)
            checks.append((kind, path.partition("?")[0], response.request.method,
                           response.headers["X-Nightwatch-Verdict"]))
            sleep(max(0, 1/3 - (monotonic() - start)))
    elapsed = monotonic() - started
    rows = [row for row in reversed(read_logs()) if row["id"] > last_id]
    require(len(rows) == len(checks), "Soak record count changed")
    for i, ((kind, path, method, decision), row) in enumerate(zip(checks, rows, strict=True), 1):
        expected = "MONITOR" if kind == "login_page" else "ALLOW"
        require(row["id"] == last_id + i and row["url"] == path and row["method"] == method
                and row["shadow_verdict"] == row["verdict"] == decision == expected,
                f"Unexpected soak decision or missing record at {i} ({kind})")
        counts[decision] += 1
    samples.sort()
    return dict(seconds=round(elapsed, 2), requests=len(samples), verified_logs=len(rows),
                categories=Counter(c[0] for c in checks), decisions=counts,
                latency_ms={k: round(samples[i], 2) for k, i in
                            (("p50", 449), ("p95", 854), ("p99", 890), ("max", -1))})


def exercise(base):
    client = requests.Session()
    client.trust_env = False

    def send(path, data=None, **kwargs):
        return client.request("POST" if data is not None or "json" in kwargs else "GET", base + path,
                              data=data, timeout=15, allow_redirects=False, **kwargs)

    session = send("/auth/login", json={"username": "admin", "password": os.environ["ADMIN_PASSWORD"]})
    auth = {"Authorization": "Bearer " + session.json()["token"]}
    require(send("/api/dashboard/data", headers=auth).json()["waf_mode"] == "shadow", "Expected shadow")
    policy = json.loads(json.dumps(POLICY))
    if os.getenv("EDITOR_PASSWORD"):
        policy["GET /"]["limits"]["query.context"] = 1
    body = dict(base=0, mode="known_routes", document=json.dumps(policy))
    require(send("/api/policies", headers=auth, json=body).status_code == 201, "Policy setup failed")
    cases = list(visitors())
    actions = []
    for kind, path, data in cases:
        response = send(path, data)
        check_response(kind, response)
        actions.append(response.headers["X-Nightwatch-Verdict"])
    observations = []
    if os.getenv("EDITOR_PASSWORD"):
        observations = shop_and_editor(send, cases, actions)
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
    blockers = Counter()
    sql_counts = Counter()
    for (kind, path, data), effective, row in zip(cases, actions, reversed(rows), strict=True):
        shadow = row["shadow_verdict"]
        require(row["method"] == ("POST" if data else "GET") and row["url"] == path.partition("?")[0]
                and shadow in counts and effective == row["verdict"] == ("MONITOR" if shadow == "BLOCK" else shadow),
                "Unexpected forwarding or log decision")
        if kind in ("sql_title", "sql_search", "sql_catalog"):
            require("NW-SQL-004" in row["rules_fired"] and shadow == "BLOCK",
                    "Missing SQL-rule evidence for " + kind)
            sql_counts[kind] += 1
            continue
        counts[shadow] += 1
        if shadow == "BLOCK":
            blockers.update(row["rules_fired"])
        if shadow != "ALLOW":
            flagged[kind + "_" + shadow] += 1
    extra = {}
    if sql_counts:
        extra["sql_validation"] = dict(counts=dict(sql_counts), observations=observations)
    revision = 1
    if os.getenv("WP_COMPARE") == "1":
        from benchmark.wordpress_compare import compare
        extra["comparison"] = compare(send, auth, policy, control_row["id"], client.cookies.clear)
        revision = 2
    if os.getenv("WP_SCALE") == "1":
        from benchmark.wordpress_concurrent import exercise_scale
        require(bool(os.getenv("EDITOR_PASSWORD")), "Scaling requires the store fixture")
        extra["scale"] = exercise_scale(
            base, lambda: send("/api/logs?limit=1000", headers=auth).json()["logs"], control_row["id"])
    elif os.getenv("WP_SUSTAINED") in ("1", "extended", "long"):
        from benchmark.wordpress_concurrent import exercise_sustained
        require(bool(os.getenv("EDITOR_PASSWORD")), "Sustained testing requires the store fixture")
        extra["sustained"] = exercise_sustained(
            base, lambda: send("/api/logs?limit=1000", headers=auth).json()["logs"], control_row["id"],
            extended=os.getenv("WP_SUSTAINED") == "extended", long_run=os.getenv("WP_SUSTAINED") == "long")
    elif os.getenv("WP_CONCURRENT") == "1":
        from benchmark.wordpress_concurrent import exercise_concurrent
        extra["concurrent"] = exercise_concurrent(
            base, lambda: send("/api/logs?limit=1000", headers=auth).json()["logs"],
            control_row["id"], bool(os.getenv("EDITOR_PASSWORD")))
    if os.getenv("WP_SOAK") == "1":
        extra["soak"] = soak(base, lambda: send("/api/logs?limit=1000", headers=auth).json()["logs"],
                             control_row["id"])
    require(send("/api/dashboard/data", headers=auth).json()["blocked_ips"] == [], "Unexpected ban")
    require(send("/api/policies", headers=auth, json=dict(base=revision, restore=0)).status_code == 201,
            "Could not restore policy")
    require(send("/api/policies", headers=auth).json()["routes"] is None, "Rollback did not persist")
    client.close()
    return dict(benign=counts, blocking_findings=blockers, flagged=flagged, categories=Counter(k for k, _, _ in cases), verified_logs=len(cases) + 1,
                control=dict(shadow="BLOCK", forwarded=True, wordpress_status=400), rollback=True, **extra)


@contextmanager
def transport(pool_size):
    """Limit connection reuse experiments to the private HTTP fixture."""
    if not pool_size:
        yield
        return
    from api import proxy
    adapter = requests.adapters.HTTPAdapter(pool_connections=1, pool_maxsize=pool_size, max_retries=0)

    def send(**kwargs):
        with requests.Session() as client:
            client.trust_env = False
            client.adapters["http://"].close()
            client.mount("http://", adapter)
            try:
                return client.request(**kwargs)
            finally:
                del client.adapters["http://"]

    try:
        with patch.object(proxy, "req_lib", SimpleNamespace(request=send, exceptions=requests.exceptions)):
            yield
    finally:
        adapter.close()


def main():
    require(os.getenv("TARGET_URL") == "http://wordpress" and os.getenv("WAF_MODE") == "shadow"
            and os.getenv("POLICY_APP") == "wordpress-fixture"
            and os.getenv("DATABASE_URL") == "sqlite:////tmp/fixture.db", "Use disposable Compose fixture")
    for key in ("ADMIN_PASSWORD", "JWT_SECRET_KEY", "API_SECRET_KEY"):
        os.environ[key] = secrets.token_hex(24)
    from werkzeug.serving import make_server
    from app import create_app
    server = make_server("127.0.0.1", 0, create_app(), threaded=os.getenv("WP_CONCURRENT") == "1")
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with transport(int(os.getenv("WP_POOL_SIZE", "0"))):
            report = exercise(f"http://127.0.0.1:{server.server_port}")
    finally:
        server.shutdown()
        thread.join()
        server.server_close()
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
