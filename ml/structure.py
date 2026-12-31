"""Offline candidate features. Keep the deployed portable schema unchanged."""
from collections import Counter
from urllib.parse import parse_qsl
from core.contracts import payload


def extract(req):
    raw = req.get("url", "")[:8192]
    path, _, query = raw.partition("?")
    parts = [p for p in path.split("/") if p]
    try:
        pairs = parse_qsl(query, keep_blank_values=True, max_num_fields=128)
        overflow = False
    except ValueError:
        pairs, overflow = [], True
    names = Counter(k for k, _ in pairs)
    body = req.get("body") or ""
    obj = payload(req) if len(body) <= 65536 else None
    values = list(obj.values()) if obj is not None else []
    lengths = [len(v) for v in values if isinstance(v, str)]
    return dict(
        truncated=int(len(req.get("url", "")) > 8192 or len(body) > 65536),
        path_depth=len(parts), longest_segment=max(map(len, parts), default=0),
        numeric_segments=sum(p.isascii() and p.isdecimal() for p in parts),
        path_escapes=path.count("%"), empty_segments=path.count("//"),
        query_overflow=int(overflow), repeated_names=len(pairs)-len(names),
        blank_values=sum(not v for _, v in pairs),
        longest_value=max((len(v) for _, v in pairs), default=0),
        json_object=int(obj is not None), json_fields=len(values),
        json_nested=sum(isinstance(v, (dict, list)) for v in values),
        json_strings=len(lengths), longest_string=max(lengths, default=0),
        writes=int(req.get("method", "GET") in ("POST", "PUT", "PATCH", "DELETE")))
