"""Strict WordPress post-body recognition for the SQL comment rule only."""
from base64 import urlsafe_b64decode, urlsafe_b64encode
import json
import re

from core.contracts import invalid_constant, unique_object

POST_ROUTE = re.compile(r"(?:/wp-json|/\?rest_route=)/wp/v2/posts(?:/[1-9][0-9]*)?")
START = "<!-- wp:paragraph -->"
END = "<!-- /wp:paragraph -->"
PARAGRAPH = re.compile(re.escape(START) + r"\s*<p>[^<>]*</p>\s*" + re.escape(END))
HEADING_START = "<!-- wp:heading -->"
HEADING_END = "<!-- /wp:heading -->"
HEADING = re.compile(re.escape(HEADING_START) + r'\s*<h2 class="wp-block-heading">[^<>]*</h2>\s*'
                     + re.escape(HEADING_END))
SEPARATOR_START = "<!-- wp:separator -->"
SEPARATOR_END = "<!-- /wp:separator -->"
SEPARATOR = SEPARATOR_START + '\n<hr class="wp-block-separator has-alpha-channel-opacity"/>\n' + SEPARATOR_END
PRE = re.compile(r'<!-- wp:(preformatted|verse) -->\n<pre class="wp-block-\1">[^<>]{1,4096}</pre>\n<!-- /wp:\1 -->')
PRE_MARKERS = tuple(f"<!-- {prefix}wp:{kind} -->" for kind in ("preformatted", "verse") for prefix in ("", "/"))
MARKERS = (*PRE_MARKERS, START, END, HEADING_START, HEADING_END, SEPARATOR_START, SEPARATOR_END)


INLINE = re.compile(r"<(strong|em)>[^<>]+</\1>")


def inline_paragraph(block):
    # A bounded number of literal sibling tags, without nesting or attributes.
    start, end = START + "\n<p>", "</p>\n" + END
    if not block.startswith(start) or not block.endswith(end):
        return False
    text = block[len(start):-len(end)]
    remaining, count = INLINE.subn("", text, count=17)
    return 1 <= count <= 16 and "<" not in remaining and ">" not in remaining


ORDERED_LIST = '<!-- wp:list {"ordered":true} -->'
# Marker counts and replacements operate on the original JSON encoding.
ORDERED_LIST_JSON = json.dumps(ORDERED_LIST)[1:-1]
LIST_MARKERS = (ORDERED_LIST_JSON,) + tuple(f"<!-- {prefix}wp:{kind} -->" for kind in ("list", "list-item") for prefix in ("", "/"))
LIST_ITEM = re.compile(r"<!-- wp:list-item -->\n<li>[^<>]{1,1024}</li>\n<!-- /wp:list-item -->")


def list_size(block):
    start, end = '<!-- wp:list -->\n<ul class="wp-block-list">', '</ul>\n<!-- /wp:list -->'
    if block.startswith(ORDERED_LIST):
        start, end = ORDERED_LIST + '\n<ol class="wp-block-list">', '</ol>\n<!-- /wp:list -->'
    if not block.startswith(start) or not block.endswith(end):
        return 0
    items = block[len(start):-len(end)].split("\n\n", 16)
    return len(items) if len(items) <= 16 and all(LIST_ITEM.fullmatch(i) for i in items) else 0


def comment_body(req, *, inline=False, preformatted=False, lists=False):
    body = req.get("body") or ""
    markers = MARKERS + LIST_MARKERS if lists else MARKERS
    if (not any(marker in body for marker in markers) or req.get("method") != "POST"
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
    # The editor separates plain blocks with a blank line. Bound work and require
    # an exact match for each block before excluding any structural marker.
    blocks = (re.split(r"\n\n(?!<!-- wp:list-item -->)", data["content"], maxsplit=32)
              if lists else data["content"].split("\n\n", 32))
    if len(blocks) > 32:
        return None
    pairs = len(blocks)
    for block in blocks:
        if (block == SEPARATOR or PARAGRAPH.fullmatch(block) or HEADING.fullmatch(block)
                or (preformatted and PRE.fullmatch(block)) or (inline and inline_paragraph(block))):
            continue
        items = list_size(block) if lists else 0
        if not items:
            return None
        pairs += items
    if pairs > 64 or sum(body.count(marker) for marker in markers) != 2 * pairs:
        return None
    # Require all literal pairs to be in this field, even with escaped JSON elsewhere.
    field = re.search(r'"content"\s*:\s*', body)
    if not field or not any(body.startswith(json.dumps(data["content"], ensure_ascii=ascii_only), field.end())
                            for ascii_only in (True, False)):
        return None
    for marker in markers:
        body = body.replace(marker, " ")
    return body


CART_ROUTE = re.compile(r"(?:/wp-json|/\?rest_route=)/wc/store/v1/cart(/(?:add|update|remove)-item)?")
CART_TOKEN = re.compile(r"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9\.([A-Za-z0-9_-]{1,256})\.([A-Za-z0-9_-]{43})")
CART_CLAIMS = re.compile(rb'{"user_id":"[A-Za-z0-9_-]{1,64}","exp":[0-9]{10},"iss":"store-api","iat":[0-9]{10}}')


def cart_comment_headers(req):
    """Recognize punctuation in an opaque WooCommerce signature. Never authenticate here."""
    route = CART_ROUTE.fullmatch(req.get("url", ""))
    if not route or req.get("method") != ("POST" if route[1] else "GET"):
        return None
    headers = req.get("headers") or {}
    keys = [key for key in headers if key.lower() == "cart-token"]
    if len(keys) != 1:
        return None
    key = keys[0]
    value = headers[key]
    token = CART_TOKEN.fullmatch(value) if isinstance(value, str) else None
    if not token or "--" not in token[2]:
        return None
    try:
        claims = urlsafe_b64decode(token[1] + "===")
        signature = urlsafe_b64decode(token[2] + "=")
    except ValueError:
        return None
    if (not CART_CLAIMS.fullmatch(claims)
            or urlsafe_b64encode(claims).rstrip(b"=") != token[1].encode()
            or urlsafe_b64encode(signature).rstrip(b"=") != token[2].encode()):
        return None
    return {**headers, key: value[:token.start(2)]}


def empty_comment(req):
    """Recognize a blank comment form on a reviewed GET endpoint."""
    if req.get("body") or req.get("method", "GET") != "GET":
        return False
    query = req["url"].partition("?")[2]
    return len(query) <= 128 and bool(re.fullmatch(
        r"comment=&comment_parent=[0-9]{1,10}&comment_post_ID=[1-9][0-9]{0,9}"
        r"&submit=[a-zA-Z]+(?:(?:\+|%20)[a-zA-Z]+){0,3}", query
    ))


PLACEHOLDER = re.compile(r"\{\{\s*[A-Za-z_][A-Za-z0-9_]{0,63}\s*\}\}")


DOTTED = re.compile(r"\{\{[ ]*[A-Za-z][A-Za-z0-9_]{0,31}(?:\.[A-Za-z][A-Za-z0-9_]{0,31}){1,7}[ ]*\}\}")


def match_context(rule, location, target, match):
    """Describe the first normalized match without storing submitted text."""
    if rule == "NW-SSTI-001":
        shape = "placeholder" if PLACEHOLDER.fullmatch(match[0]) else "expression"
        if location == "path" and DOTTED.fullmatch(match[0]):
            terminal = (match.start() > 0 and target[match.start()-1] == "/"
                        and match.end() == len(target) and target.count("{{") == 1)
            shape = "terminal_dotted" if terminal else "embedded_dotted"
    elif location == "path":
        left = match.start() == 0 or target[match.start()-1] == "/"
        right = match.end() == len(target) or target[match.end()] in "/?"
        shape = "path_component" if left and right else "embedded_name"
    else:
        shape = "sensitive_reference"
    return location + "." + shape
