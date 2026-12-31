"""Optional exact-route profile for stable form and query APIs."""
from collections import Counter, defaultdict
from core import contracts, wordpress
from functools import lru_cache
import json
import os
import re
from pathlib import Path
from urllib.parse import parse_qsl


def fields(req):
    path, _, query = req.get("url", "/").partition("?")
    route = req.get("method", "GET").upper() + " " + path
    headers = req.get("headers") or {}
    mime = next((v for k, v in headers.items() if k.lower() == "content-type"), "")
    form = mime.partition(";")[0].strip().lower() == "application/x-www-form-urlencoded"
    pairs = []
    for prefix, data in (("query.", query), ("form.", req.get("body") if form else "")):
        for name, value in parse_qsl(data or "", keep_blank_values=True, max_num_fields=128):
            pairs.append((prefix + name, value))
    return route, pairs


def numeric(value):
    return value.isascii() and value.isdecimal()


def learn(trusted, *, structured=False, required_forms=False):
    """Build a draft offline. Do not retain observed parameter values."""
    routes = {}
    seen, digits = Counter(), Counter()
    grouped = defaultdict(list)
    if structured:
        trusted = list(trusted)
        patterns = contracts.draft_templates(fields(req)[0] for req in trusted)
    for req in trusted:
        key, pairs = fields(req)
        if structured:
            key = contracts.resolve(patterns, key)
            grouped[key].append(req)
        elif required_forms:
            grouped[key].append(req)
        spec = routes.setdefault(key, {"limits": {}, "numeric": []})
        for name, count in Counter(n for n, _ in pairs).items():
            spec["limits"][name] = max(count, spec["limits"].get(name, 0))
        for name, value in pairs:
            seen[key, name] += 1
            digits[key, name] += int(numeric(value))
    for (key, name), count in seen.items():
        if count >= 50 and count == digits[key, name]:
            routes[key]["numeric"].append(name)
    for key, rows in grouped.items():
        if required_forms and len(rows) >= 30:
            common = {k for k in routes[key]["limits"] if k.startswith("form.")}
            for req in rows:
                if not common:
                    break
                common.intersection_update(k for k, _ in fields(req)[1])
            if common:
                routes[key]["required_form"] = sorted(common)
        schema = contracts.draft_json(rows) if structured else None
        if schema is not None:
            routes[key]["json"] = schema
    if not routes:
        raise ValueError("No trusted routes")
    return routes


@lru_cache(maxsize=2)
def load(path):
    return parse(Path(path).read_text(encoding="utf-8"))


def valid_conditions(spec):
    """Only explicit public query selectors. Never infer values from observed traffic."""
    conditions = spec["query_requires"]
    if not isinstance(conditions, dict) or not 1 <= len(conditions) <= 32:
        return False
    for field, condition in conditions.items():
        if not isinstance(condition, dict) or len(condition) != 1:
            return False
        selector, value = next(iter(condition.items()))
        if (selector == field or any(not re.fullmatch(r"query\.[a-zA-Z0-9_-]{1,64}", key)
                                     or spec["limits"].get(key) != 1 for key in (field, selector))
                or not isinstance(value, str) or not re.fullmatch(r"[a-zA-Z0-9_./-]{1,128}", value)):
            return False
    return True


# Closed inventories apply only at literal segment boundaries. Look up at most
# eight ancestors, independent of the number of routes in the application.
CLOSED = re.compile(r"!(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS) (?:/[A-Za-z0-9_-]{1,64}){1,8}")


def closed(routes, key):
    parts = key.split("/", 9)
    return any("!" + "/".join(parts[:i+1]) in routes for i in range(1, min(9, len(parts))))


WRITE_METHODS = ("POST", "PUT", "PATCH", "DELETE")


def has_write_route(routes, path):
    for method in WRITE_METHODS:
        key = method + " " + path
        if key in routes or any(t in routes for t in contracts.templates(key)):
            return True
    return False


def valid_shadow_lengths(key, spec):
    bounds = spec["shadow_string_lengths"]
    if (key.startswith("@") or not isinstance(bounds, dict) or not 1 <= len(bounds) <= 32
            or not contracts.valid(spec.get("json"))):
        return False
    return contracts.valid_lengths(bounds, spec["json"]["fields"])


def shadow_length_review(spec, req):
    """Count decoded characters. Return only an advisory bit, never a field or value."""
    bounds = spec.get("shadow_string_lengths")
    if not bounds:
        return False
    data = contracts.payload(req)
    return data is not None and contracts.outside_lengths(data, bounds)


def valid_hourly(spec):
    hours = spec["shadow_hourly_limits"]
    return ("shadow_burst_limit" in spec and isinstance(hours, dict) and 1 <= len(hours) <= 24
            and all(re.fullmatch(r"(?:[01][0-9]|2[0-3])", hour) and type(limit) is int and 3 <= limit <= 300
                    for hour, limit in hours.items()))


def parse(raw):
    routes = json.loads(raw, object_pairs_hook=contracts.unique_object, parse_constant=contracts.invalid_constant)
    if not isinstance(routes, dict) or not routes:
        raise ValueError("Expected a non-empty route map")
    scopes = [k for k in routes if k.startswith("!")]
    if len(scopes) > 32:
        raise ValueError("Too many closed inventories")
    for key, spec in routes.items():
        if key.startswith("!"):
            if (not CLOSED.fullmatch(key) or not isinstance(spec, dict) or set(spec) != {"closed"}
                    or spec["closed"] is not True
                    or not any(r.removeprefix("@").startswith(key[1:] + "/") for r in routes)):
                raise ValueError("Closed inventory needs a literal prefix and a listed child route")
            continue
        if (" /" not in key or not isinstance(spec, dict) or not {"limits", "numeric"} <= set(spec) <= {"limits", "numeric", "json", "required_form", "review_bare_flag", "query_requires", "review_rsd", "review_empty_comment", "shadow_burst_limit", "read_only", "shadow_string_lengths", "shadow_source_limit", "shadow_hourly_limits"}
                or ("shadow_hourly_limits" in spec and not valid_hourly(spec))
                or ("shadow_string_lengths" in spec and not valid_shadow_lengths(key, spec))
                or ("read_only" in spec and (spec["read_only"] is not True
                    or not re.fullmatch(r"GET /[^\s?#{}]*", key)
                    or has_write_route(routes, key[4:])))
                or any(key.startswith("@") or type(spec[k]) is not int or not 3 <= spec[k] <= 300
                       for k in ("shadow_burst_limit", "shadow_source_limit") if k in spec)
                or ("review_rsd" in spec and (spec["review_rsd"] is not True
                    or set(spec) != {"limits", "numeric", "review_rsd"}
                    or not re.fullmatch(r"GET /(?:[A-Za-z0-9_-]+/)*xmlrpc\.php", key)))
                or ("review_empty_comment" in spec and (spec["review_empty_comment"] is not True
                    or not key.startswith("GET /") or not key.endswith("/wp-comments-post.php")
                    or set(spec) != {"limits", "numeric", "review_empty_comment"}))
                or ("review_bare_flag" in spec and (spec["review_bare_flag"] is not True
                    or not key.startswith("GET /") or key.endswith("/") or "json" in spec
                    or "required_form" in spec))
                or ("json" in spec and not contracts.valid(spec["json"]))
                or (key.startswith("@") and (key.count(contracts.SLOT) != 1
                    or contracts.SLOT not in key.split("/")))
                or not isinstance(spec["limits"], dict) or not isinstance(spec["numeric"], list)
                or ("query_requires" in spec and not valid_conditions(spec))
                or ("required_form" in spec and (
                    "json" in spec or not isinstance(spec["required_form"], list) or not 1 <= len(spec["required_form"]) <= 128
                    or any(not isinstance(n, str) or not n.startswith("form.") or n not in spec["limits"]
                           for n in spec["required_form"])
                    or len(set(spec["required_form"])) != len(spec["required_form"])))
                or any(type(v) is not int or not 1 <= v <= 128 for v in spec["limits"].values())
                or any(not isinstance(n, str) or n not in spec["limits"] for n in spec["numeric"])):
            raise ValueError("Invalid route profile")
    return routes


MODES = ("monitor", "known_routes", "block")


def enforces(mode, reason):
    """Incomplete inventories may still enforce constraints on listed routes."""
    return mode == "block" or (mode == "known_routes" and reason not in ("ROUTE", "BARE_FLAG", "EMPTY_COMMENT"))


def configured():
    path = os.getenv("ROUTE_PROFILE")
    mode = os.getenv("PROFILE_MODE", "monitor")
    if mode not in MODES or (mode != "monitor" and not path):
        raise ValueError("Choose monitor, known_routes or block and provide ROUTE_PROFILE for enforcement")
    return (load(path), mode) if path else (None, mode)


def deviation(routes, req):
    try:
        key, pairs = fields(req)
    except ValueError:
        return "FIELD_COUNT"
    if key.startswith(("@", "!")):
        return "ROUTE"
    method, _, path = key.partition(" ")
    if method in WRITE_METHODS and routes.get("GET " + path, {}).get("read_only"):
        return "READ_ONLY"
    spec = routes.get(contracts.resolve(routes, key))
    if spec is None:
        return "UNLISTED" if closed(routes, key) else "ROUTE"
    unknown = False
    for name, count in Counter(n for n, _ in pairs).items():
        if name not in spec["limits"]:
            if spec.get("review_rsd") and not req.get("body") and req["url"].partition("?")[2] == "rsd":
                return "BARE_FLAG"
            if spec.get("review_empty_comment"):
                unknown = True
                continue
            # Only an unencoded, single flag on an explicitly reviewed resource.
            if (spec.get("review_bare_flag") and not req.get("body")
                    and re.fullmatch(r"[A-Za-z0-9_-]{1,32}", req["url"].partition("?")[2])):
                return "BARE_FLAG"
            return "FIELD"
        if count > spec["limits"][name]:
            return "MULTIPLICITY"
    if any(n in spec["numeric"] and not numeric(v) for n, v in pairs):
        return "TYPE"
    if unknown:
        return "EMPTY_COMMENT" if wordpress.empty_comment(req) else "FIELD"
    if "query_requires" in spec:
        values = dict(pairs)  # Validator and multiplicity checks require single values here.
        for name, condition in spec["query_requires"].items():
            if name in values and not condition.items() <= values.items():
                return "QUERY_CONTEXT"
    if "required_form" in spec and not set(spec["required_form"]).issubset(n for n, _ in pairs):
        return "FORM_REQUIRED"
    if "json" in spec:
        return contracts.check(spec["json"], req)
    return None
