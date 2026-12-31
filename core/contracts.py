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


def payload(req):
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
    return obj


def shape(req):
    obj = payload(req)
    if obj is not None:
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


def valid_lengths(bounds, fields):
    return (isinstance(bounds, dict) and 1 <= len(bounds) <= 32
            and all(fields.get(name) == ["string"] and isinstance(pair, list) and len(pair) == 2
                    and all(type(n) is int for n in pair) and 0 <= pair[0] <= pair[1] <= 65536
                    for name, pair in bounds.items()))


def outside_lengths(data, bounds):
    return any(isinstance(data.get(name), str) and not lo <= len(data[name]) <= hi
               for name, (lo, hi) in bounds.items())


def valid_constraints(spec, fields):
    if "string_length" in spec and not valid_lengths(spec["string_length"], fields):
        return False
    # Only an application owner supplies these values. Traffic learning never
    # promotes observed field contents to trusted policy.
    for kind in ("enum", "integer_range"):
        if kind not in spec:
            continue
        constraints = spec[kind]
        if not isinstance(constraints, dict) or not 1 <= len(constraints) <= 32:
            return False
        for name, values in constraints.items():
            if not isinstance(values, list):
                return False
            if kind == "enum":
                if (fields.get(name) != ["string"] or not 1 <= len(values) <= 32 or
                        any(not isinstance(v, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", v)
                            for v in values) or len(set(values)) != len(values)):
                    return False
            elif (fields.get(name) != ["number"] or len(values) != 2 or
                  any(type(v) is not int or abs(v) >= 2**53 for v in values) or values[0] > values[1]):
                return False
    if "required_when" in spec:
        conditions = spec["required_when"]
        if not isinstance(conditions, dict) or not 1 <= len(conditions) <= 32:
            return False
        for target, condition in conditions.items():
            if target not in fields or not isinstance(condition, dict) or len(condition) != 1:
                return False
            selector, value = next(iter(condition.items()))
            if (selector == target or selector not in spec["required"]
                    or value not in spec.get("enum", {}).get(selector, [])):
                return False
    return True


def valid(spec):
    if not isinstance(spec, dict) or not {"fields", "required"} <= set(spec) <= {
            "fields", "required", "enum", "integer_range", "required_when", "string_length"}:
        return False
    fields, required = spec["fields"], spec["required"]
    return (isinstance(fields, dict) and len(fields) <= 128
            and isinstance(required, list) and all(isinstance(k, str) and k in fields for k in required)
            and valid_constraints(spec, fields)
            and all(isinstance(v, list) and v and all(t in TYPES.values() for t in v)
                    for v in fields.values()))


def check(spec, req):
    fields = payload(req)
    if fields is None:
        return "JSON_OBJECT"
    if any(k not in fields for k in spec["required"]):
        return "JSON_REQUIRED"
    for k, value in fields.items():
        if k not in spec["fields"]:
            return "JSON_FIELD"
        if TYPES[type(value)] not in spec["fields"][k]:
            return "JSON_TYPE"
    if outside_lengths(fields, spec.get("string_length", {})):
        return "JSON_LENGTH"
    for name, options in spec.get("enum", {}).items():
        if name in fields and fields[name] not in options:
            return "JSON_ENUM"
    for name, (lo, hi) in spec.get("integer_range", {}).items():
        if name in fields and (type(fields[name]) is not int or not lo <= fields[name] <= hi):
            return "JSON_RANGE"
    for target, condition in spec.get("required_when", {}).items():
        selector, value = next(iter(condition.items()))
        if fields.get(selector) == value and target not in fields:
            return "JSON_CONDITION"
    return None
