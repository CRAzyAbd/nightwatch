"""Compare synthetic benign workflows on two revisions of the isolated WordPress store."""
from collections import Counter
from copy import deepcopy
import json
from urllib.parse import urlencode

from benchmark.wordpress_shadow import visitors, check_response, require


def candidate(policy):
    proposed = deepcopy(policy)
    route = proposed["GET /"]
    route["limits"]["query.offset"] = 1
    route["numeric"].append("query.offset")
    route["query_requires"] = {"query.offset": {"query.rest_route": "/wp/v2/posts"}}
    return proposed


def actions():
    yield from visitors()
    for order in ("asc", "desc"):
        for size in (1, 2, 5):
            for offset in (0, 1):
                query = urlencode(dict(rest_route="/wp/v2/posts", order=order, per_page=size, offset=offset))
                yield "offset", "/?" + query, None
    yield "missing_selector", "/?offset=1", None
    yield "other_selector", "/?rest_route=/wp/v2/pages&offset=1", None
    yield "repeated_offset", "/?rest_route=/wp/v2/posts&offset=0&offset=1", None
    yield "invalid_number", "/?rest_route=/wp/v2/posts&offset=unknown", None
    yield "missing_field", "/wp-admin/admin-ajax.php", {"interval": 30}


def compare(send, auth, policy, last, reset_cookies):
    plan = list(actions())
    outcomes = {}
    reference = []
    for version, name in enumerate(("baseline", "candidate"), start=1):
        if version == 2:
            body = dict(base=1, mode="known_routes", document=json.dumps(candidate(policy)))
            update = send("/api/policies", headers=auth, json=body)
            require(update.status_code == 201 and update.json()["version"] == 2, "Candidate activation failed")
        current = send("/api/policies", headers=auth).json()
        require(current["version"] == version and current["application"] == "wordpress-fixture",
                "Unexpected fixture revision")
        # Editor cookies change the WordPress heartbeat contract. Start both passes signed out.
        reset_cookies()
        effective, returned = [], []
        for kind, path, data in plan:
            result = send(path, data)
            if kind == "invalid_number":
                require(result.status_code == 400 and result.json()["code"] == "rest_invalid_param",
                        "Expected WordPress to reject a nonnumeric offset")
            elif kind == "missing_field":
                require(result.status_code == 400 and result.content.strip() == b"0", "Missing form control")
            elif kind == "missing_selector":
                check_response("home", result)
            elif kind in ("other_selector", "repeated_offset"):
                require(result.status_code == 200 and isinstance(result.json(), list), "Unexpected REST response")
            elif kind == "offset":
                check_response("rest_list", result)
                returned.append([post["id"] for post in result.json()])
            else:
                check_response(kind, result)
            effective.append(result.headers["X-Nightwatch-Verdict"])
        if version == 1:
            reference = returned
        require(returned == reference, "Pagination responses changed across revisions")
        rows = send("/api/logs?limit=1000", headers=auth).json()["logs"]
        rows = [r for r in reversed(rows) if r["id"] > last]
        require(len(rows) == len(plan), "Incomplete paired window")
        valid, controls = Counter(ALLOW=0, MONITOR=0, BLOCK=0), Counter()
        for (kind, path, data), decision, row in zip(plan, effective, rows, strict=True):
            last += 1
            shadow = row["shadow_verdict"]
            require(row["id"] == last and row["url"] == path.partition("?")[0]
                    and row["method"] == ("POST" if data else "GET")
                    and row["verdict"] == decision == ("MONITOR" if shadow == "BLOCK" else shadow),
                    "Paired log mismatch")
            if kind in ("missing_selector", "other_selector", "repeated_offset"):
                rule = "PROFILE_FIELD" if version == 1 else (
                    "PROFILE_MULTIPLICITY" if kind == "repeated_offset" else "PROFILE_QUERY_CONTEXT")
                require(shadow == "BLOCK" and rule in row["rules_fired"], "Unexpected selector decision")
                controls[rule] += 1
                continue
            if kind in ("invalid_number", "missing_field"):
                rule = "PROFILE_FORM_REQUIRED" if kind == "missing_field" else (
                    "PROFILE_FIELD" if version == 1 else "PROFILE_TYPE")
                require(shadow == "BLOCK" and rule in row["rules_fired"], "Missing validation control")
                controls[rule] += 1
                continue
            expected = "MONITOR" if kind == "login_page" else "ALLOW"
            if kind == "offset" and version == 1:
                expected = "BLOCK"
                require("PROFILE_FIELD" in row["rules_fired"], "Missing offset attribution")
            require(shadow == expected, f"Unexpected {kind} decision on revision {version}")
            valid[shadow] += 1
        outcomes[name] = dict(revision=version, valid=valid, controls=controls, verified_logs=len(rows))
    return outcomes
