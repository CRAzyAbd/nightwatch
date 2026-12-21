"""Deployment identifiers and origins are operator inputs only."""
from ipaddress import IPv6Address
import re
from urllib.parse import urlsplit


def valid_name(value):
    return bool(re.fullmatch(r"[a-z][a-z0-9-]{0,47}", value))


def origin(value):
    if (not value.isascii() or not value.isprintable() or len(value) > 300
            or any(c in value for c in " ?#@%\\$")):
        raise ValueError("Expected a plain upstream origin")
    url = urlsplit(value)
    host = url.hostname
    if not host or url.scheme not in ("https", "http") or url.path not in ("", "/"):
        raise ValueError("Expected an HTTP(S) origin without a path")
    if ":" in host:
        host = f"[{IPv6Address(host)}]"
    elif len(host) > 253 or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part)
                                for part in host.split(".")):
        raise ValueError("Invalid origin hostname")
    if url.port == 0:
        raise ValueError("Invalid upstream port")
    authority = host + (f":{url.port}" if url.port else "")
    if url.netloc.lower() != authority:
        raise ValueError("Use a canonical host and port")
    return url.scheme + "://" + authority
