"""Strict WordPress post-body recognition for the SQL comment rule only."""
import json
import re

from core.contracts import invalid_constant, unique_object

POST_ROUTE = re.compile(r"(?:/wp-json|/\?rest_route=)/wp/v2/posts(?:/[1-9][0-9]*)?")
START = "<!-- wp:paragraph -->"
END = "<!-- /wp:paragraph -->"
PARAGRAPH = re.compile(re.escape(START) + r"\s*<p>[^<>]*</p>\s*" + re.escape(END))


def comment_body(req):
    body = req.get("body") or ""
    if (START not in body or req.get("method") != "POST"
            or not POST_ROUTE.fullmatch(req.get("url", ""))):
        return None
    headers = req.get("headers") or {}
    types = [str(v).partition(";")[0].lower().strip() for k, v in headers.items()
             if k.lower() == "content-type"]
    if types != ["application/json"]:
        return None
    try:
        data = json.loads(body, object_pairs_hook=unique_object, parse_constant=invalid_constant)
    except (ValueError, RecursionError):
        return None
    if not isinstance(data, dict) or not isinstance(data.get("content"), str):
        return None
    # Only remove one literal, balanced pair belonging to a complete plain paragraph.
    if (body.count(START) != 1 or body.count(END) != 1
            or not PARAGRAPH.fullmatch(data["content"])):
        return None
    # Require the literal pair to be in this field, even with escaped JSON elsewhere.
    field = re.search(r'"content"\s*:\s*', body)
    if not field or not any(body.startswith(json.dumps(data["content"], ensure_ascii=ascii_only), field.end())
                            for ascii_only in (True, False)):
        return None
    return body.replace(START, " ").replace(END, " ")
