"""Optional exact-route profile for stable form and query APIs."""
from collections import Counter, defaultdict
from core import contracts
from functools import lru_cache
import json
import os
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


def learn(trusted, *, structured=False):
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
        schema = contracts.draft_json(rows)
        if schema is not None:
            routes[key]["json"] = schema
    if not routes:
        raise ValueError("No trusted routes")
    return routes


@lru_cache(maxsize=2)
def load(path):
    return parse(Path(path).read_text(encoding="utf-8"))


def parse(raw):
    routes = json.loads(raw, object_pairs_hook=contracts.unique_object, parse_constant=contracts.invalid_constant)
    if not isinstance(routes, dict) or not routes:
        raise ValueError("Expected a non-empty route map")
    for key, spec in routes.items():
        if (" /" not in key or not isinstance(spec, dict) or set(spec) not in ({"limits", "numeric"}, {"limits", "numeric", "json"})
                or ("json" in spec and not contracts.valid(spec["json"]))
                or (key.startswith("@") and (key.count(contracts.SLOT) != 1
                    or contracts.SLOT not in key.split("/")))
                or not isinstance(spec["limits"], dict) or not isinstance(spec["numeric"], list)
                or any(type(v) is not int or not 1 <= v <= 128 for v in spec["limits"].values())
                or any(not isinstance(n, str) or n not in spec["limits"] for n in spec["numeric"])):
            raise ValueError("Invalid route profile")
    return routes


MODES = ("monitor", "known_routes", "block")


def enforces(mode, reason):
    """Incomplete inventories may still enforce constraints on listed routes."""
    return mode == "block" or (mode == "known_routes" and reason != "ROUTE")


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
    if key.startswith("@"):
        return "ROUTE"
    spec = routes.get(contracts.resolve(routes, key))
    if spec is None:
        return "ROUTE"
    for name, count in Counter(n for n, _ in pairs).items():
        if name not in spec["limits"]:
            return "FIELD"
        if count > spec["limits"][name]:
            return "MULTIPLICITY"
    if any(n in spec["numeric"] and not numeric(v) for n, v in pairs):
        return "TYPE"
    if "json" in spec:
        return contracts.check(spec["json"], req)
    return None
