"""Optional, offline-drafted path and top-level JSON constraints."""
from collections import defaultdict
import json
import re

SLOT = "{id}"
IDENTIFIER = re.compile(r"(?=[A-Za-z0-9_-]*[0-9])[A-Za-z0-9_-]{1,64}")
TYPES = {str: "string", int: "number", float: "number", bool: "boolean",
         type(None): "null", list: "array", dict: "object"}


def templates(key):
    """One anchored segment only. No caller-supplied regular expressions."""
    if len(key) > 2048 or SLOT in key:
        return
    parts = key.split("/")
    if len(parts) > 17:
        return
    for i, segment in enumerate(parts[1:], 1):
        if IDENTIFIER.fullmatch(segment):
            yield "@" + "/".join(parts[:i] + [SLOT] + parts[i+1:])


def draft_templates(keys):
    counts = defaultdict(int)
    distinct = defaultdict(set)
    for key in keys:
        for template in templates(key):
            counts[template] += 1
            if len(distinct[template]) < 20:
                distinct[template].add(key)
    return {k for k, n in counts.items() if n >= 50 and len(distinct[k]) >= 20}


def resolve(routes, key):
    """Exact routes win. Multiple matching slots are ambiguous and fail closed."""
    if key in routes and not key.startswith("@"):
        return key
    matches = [t for t in templates(key) if t in routes]
    return matches[0] if len(matches) == 1 else key


def unique_object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("Duplicate JSON key")
    return obj


def invalid_constant(_):
    raise ValueError("Nonstandard JSON constant")


def shape(req):
    headers = req.get("headers") or {}
    mime = next((v for k, v in headers.items() if k.lower() == "content-type"), "")
    if mime.partition(";")[0].strip().lower() != "application/json":
        return None
    try:
        obj = json.loads(req.get("body") or "", object_pairs_hook=unique_object,
                         parse_constant=invalid_constant)
    except (ValueError, RecursionError):
        return None
    if not isinstance(obj, dict) or len(obj) > 128:
        return None
    return {name: TYPES[type(value)] for name, value in obj.items()}


def draft_json(rows):
    """Retain names and observed types only. Skip mixed or low-support routes."""
    if len(rows) < 30:
        return None
    types = defaultdict(set)
    required = None
    for row in rows:
        fields = shape(row)
        if fields is None:
            return None
        required = set(fields) if required is None else required.intersection(fields)
        for name, kind in fields.items():
            types[name].add(kind)
        if len(types) > 128:
            return None
    return {"fields": {k: sorted(v) for k, v in types.items()}, "required": sorted(required)}


def valid(spec):
    if not isinstance(spec, dict) or set(spec) != {"fields", "required"}:
        return False
    fields, required = spec["fields"], spec["required"]
    return (isinstance(fields, dict) and len(fields) <= 128
            and isinstance(required, list) and all(isinstance(k, str) and k in fields for k in required)
            and all(isinstance(v, list) and v and all(t in TYPES.values() for t in v)
                    for v in fields.values()))


def check(spec, req):
    fields = shape(req)
    if fields is None:
        return "JSON_OBJECT"
    if any(k not in fields for k in spec["required"]):
        return "JSON_REQUIRED"
    for k, t in fields.items():
        if k not in spec["fields"]:
            return "JSON_FIELD"
        if t not in spec["fields"][k]:
            return "JSON_TYPE"
    return None
