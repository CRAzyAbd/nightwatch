"""Rule-local views. Retain the original request for every independent detector."""
import os
import re
from urllib.parse import unquote_plus

from core import wordpress


def normalize(text: str) -> str:
    """Multi-layer URL decode — handles double/triple encoding."""
    result = text
    for _ in range(3):
        decoded = unquote_plus(result)
        if decoded == result:
            break
        result = decoded
    return result


def targets(request):
    """Build all strings to run regex rules against."""
    url     = request.get("url", "")
    body    = request.get("body", "") or ""
    headers = request.get("headers", {}) or {}

    targets = [
        normalize(url),
        normalize(body),
        normalize(url + " " + body),
    ]
    for name, value in headers.items():
        header = str(value)
        if name.lower() == "accept":
            # Exclude standard wildcard media ranges, preserving parameters.
            header = re.sub(r"(^|,)\s*(?:\*|[A-Za-z0-9.+-]+)/\*(?=\s*[,;]|\s*$)", r"\1 ", header)
        targets.append(normalize(header))

    return targets


def comment_targets(req, original):
    # Only this detector recognizes reviewed structural delimiters.
    changes = {}
    if os.getenv("WORDPRESS_BLOCKS") == "1":
        body = wordpress.comment_body(
            req, inline=os.getenv("WORDPRESS_INLINE") == "1",
            preformatted=os.getenv("WORDPRESS_PREFORMATTED") == "1",
            lists=os.getenv("WORDPRESS_LISTS") == "1")
        if body is not None:
            changes["body"] = body
    if os.getenv("WOOCOMMERCE_CART_TOKENS") == "1":
        headers = wordpress.cart_comment_headers(req)
        if headers is not None:
            changes["headers"] = headers
    return targets(dict(req, **changes)) if changes else original


def location(index, target, match, url):
    if index:
        return "body" if index == 1 else "combined" if index == 2 else "header"
    # Split on the original delimiter before decoding escaped path punctuation.
    path, delimiter, _ = url.partition("?")
    if not delimiter:
        return "path"
    boundary = len(normalize(path))
    if match.end() <= boundary:
        return "path"
    return "query" if match.start() > boundary else "combined"


def match_rules(req, rules):
    original = targets(req)
    matches, seen = [], set()
    for rule in rules:
        if rule.id in seen:
            continue
        inspected = comment_targets(req, original) if rule.id == "NW-SQL-003" else original
        for index, target in enumerate(inspected):
            found = rule.pattern.search(target)
            if found:
                part = location(index, target, found, req.get("url", ""))
                row = dict(id=rule.id, name=rule.name, attack_type=rule.attack_type,
                           severity=rule.severity, description=rule.description, location=part)
                if rule.id in ("NW-SSTI-001", "NW-PATH-002"):
                    row["context"] = wordpress.match_context(rule.id, part, target, found)
                matches.append(row)
                seen.add(rule.id)
                break
    return matches
