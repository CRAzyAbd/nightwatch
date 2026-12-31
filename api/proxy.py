"""
api/proxy.py
NIGHTWATCH Reverse Proxy Engine

How it works:
  Browser/Client
      ↓  HTTP request
  NIGHTWATCH proxy (port 5000)
      ↓  analyze(request)
      ├─ BLOCK   → return 403 JSON, never forward
      ├─ MONITOR → log + forward (allow but record)
      └─ ALLOW   → forward to backend
      ↓  forward to target app
  Target App (port 5001)
      ↓  response
  NIGHTWATCH proxy
      ↓  add security headers
  Browser/Client

This is a transparent WAF — the client doesn't need to change anything.
"""

import time
import json
import logging
import requests as req_lib
from flask import Blueprint, current_app, g, request, Response, jsonify

from core.engine import analyze
from core.profile import shadow_length_review
from core.threat_intel import check_ip, block_ip
from api.policies import active
from api.operations import LENGTH_REVIEWS, REPEATS, observe_authorization, observe_burst, observe_decision, stage
from storage.db import log_request


# ── Config ────────────────────────────────────────────────────────────
PROXY_TIMEOUT = 10   # seconds to wait for backend response

# ── Logger ────────────────────────────────────────────────────────────
logger = logging.getLogger("nightwatch.proxy")

# ── Blueprint ─────────────────────────────────────────────────────────
proxy_bp = Blueprint("proxy", __name__)

# ── Security headers added to every proxied response ─────────────────
SECURITY_HEADERS = {
    "X-Content-Type-Options":    "nosniff",
    "X-Frame-Options":           "DENY",
    "X-XSS-Protection":          "1; mode=block",
    "Referrer-Policy":           "strict-origin-when-cross-origin",
    "X-Nightwatch-Protected":    "true",
}

# ── Headers to strip when forwarding (hop-by-hop headers) ────────────
HOP_BY_HOP = {
    "x-nightwatch-session", "x-nightwatch-subject", "x-nightwatch-identity", "x-nightwatch-authorization",
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailers", "transfer-encoding", "upgrade",
    "host", "x-nightwatch-surface", "forwarded", "x-real-ip", "x-forwarded-host",
}


TRACE_HEADERS = frozenset({"traceparent", "tracestate", "baggage", "x-nightwatch-trace-id"})


def _get_client_ip() -> str:
    """ProxyFix handles the optional trusted Nginx hop."""
    return request.remote_addr or "unknown"


def _block_response(result: dict, ip: str) -> Response:
    """Return a 403 response with details about why the request was blocked."""
    rules = result.get("matched_rules", [])
    attack_types = list(set(r["attack_type"] for r in rules))

    body = {
        "blocked":     True,
        "message":     "Request blocked by NIGHTWATCH WAF",
        "risk_score":  result.get("risk_score"),
        "attack_types": attack_types,
        "rules_fired": [r["id"] for r in rules],
        "ip":          ip,
    }

    logger.warning(
        f"BLOCKED | IP={ip} | score={result.get('risk_score')} | "
        f"types={attack_types} | url={request.path}"
    )

    resp = Response(
        response=json.dumps(body, indent=2),
        status=403,
        mimetype="application/json",
    )
    for k, v in SECURITY_HEADERS.items():
        resp.headers[k] = v
    resp.headers["X-Nightwatch-Verdict"] = "BLOCK"
    return resp


def _forward_request(ip: str, verdict: str) -> Response:
    """
    Forward the request to the backend target app and return its response.
    Strips hop-by-hop headers, adds X-Forwarded-For.
    """
    # Build forwarded URL
    upstream = current_app.config["TARGET_URL"]
    target_url = upstream + request.full_path.rstrip("?")

    # Build headers to forward
    excluded = HOP_BY_HOP
    if current_app.config["TRACE_PERCENT"]:
        excluded = excluded | TRACE_HEADERS
    forward_headers = {
        k: v for k, v in request.headers.items()
        if k.lower().replace("_", "-") not in excluded
    }
    if "trace" in g:
        forward_headers["traceparent"] = f"00-{g.trace['trace_id']}-{g.trace['span_id']}-01"
    forward_headers["X-Forwarded-For"]   = ip
    forward_headers["X-Nightwatch-Verdict"] = verdict
    forward_headers["Host"] = upstream.split("//", 1)[1]

    try:
        transport = current_app.extensions.get("upstream_read_connections", req_lib)
        backend_resp = transport.request(
            method=request.method,
            url=target_url,
            headers=forward_headers,
            data=request.get_data(),
            allow_redirects=False,
            timeout=PROXY_TIMEOUT,
        )

        # Build Flask response from backend response
        excluded = excluded | {"content-encoding", "content-length"}
        # Preserve repeated fields such as multiple Set-Cookie lines.
        raw_headers = list(backend_resp.raw.headers.items())
        if current_app.config.get("UPSTREAM_AUTH_CONTEXT"):
            observe_authorization(raw_headers, backend_resp.status_code)
        response_headers = [
            (k, v) for k, v in raw_headers
            if k.lower().replace("_", "-") not in excluded
        ]

        flask_resp = Response(
            response=backend_resp.content,
            status=backend_resp.status_code,
            headers=response_headers,
        )

    except req_lib.exceptions.Timeout:
        flask_resp = jsonify(error="Backend timeout")
        flask_resp.status_code = 504
    except req_lib.exceptions.RequestException:
        flask_resp = Response(
            response=json.dumps({
                "error": "Backend unavailable",
            }),
            status=502,
            mimetype="application/json",
        )

    # Add security headers to every response
    for k, v in SECURITY_HEADERS.items():
        flask_resp.headers[k] = v
    flask_resp.headers["X-Nightwatch-Verdict"] = verdict

    return flask_resp


# ── Main proxy route — catches EVERYTHING ────────────────────────────

@proxy_bp.route("/", defaults={"path": ""}, methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"])
@proxy_bp.route("/<path:path>",             methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"])
def proxy(path):
    """
    The main WAF proxy handler.
    Every request to NIGHTWATCH hits this function.
    """
    start_time = time.time()
    ip = _get_client_ip()

    # ── Step 1: IP blocklist check ( ──
    with stage("ip"):
        ip_status = check_ip(ip)
    if ip_status["is_blocked"]:
        result = {"verdict": "BLOCK", "risk_score": 1.0, "matched_rules": []}
        with stage("storage"):
            log_request(result, {"ip": ip, "method": request.method, "url": request.path})
        observe_decision(result, ip_status["source"])
        logger.warning("Request denied by IP policy")
        resp = Response(
            response=json.dumps({"blocked": True, "message": "Your IP is blocked"}),
            status=403,
            mimetype="application/json",
        )
        for k, v in SECURITY_HEADERS.items():
            resp.headers[k] = v
        resp.headers["X-Nightwatch-Verdict"] = "BLOCK"
        return resp

    # ── Step 2: Build request dict for the engine ──────────────────
    body = request.get_data(as_text=True) or ""

    waf_request = {
        "method":  request.method,
        "url":     request.full_path.rstrip("?") or "/",
        "headers": dict(request.headers),
        "body":    body,
        "ip":      ip,
    }

    # ── Step 3: Analyze ────────────────────────────────────────────
    with stage("policy"):
        policy = active()
    with stage("engine"):
        result = analyze(waf_request, route_policy=policy)
    if result["verdict"] == "BLOCK":
        result = dict(result, review_scope=(current_app.config["POLICY_APP"], g.policy_revision))
    if current_app.config["WAF_MODE"] == "shadow":
        routes, _ = policy
        route = request.method + " " + request.path
        spec = (routes or {}).get(route, {})
        if result["verdict"] != "BLOCK" and shadow_length_review(spec, waf_request):
            LENGTH_REVIEWS.inc()
            result["string_length_review"] = True
        limit = spec.get("shadow_burst_limit")
        window_revision = g.policy_revision
        if "shadow_hourly_limits" in spec:
            hour = time.strftime("%H", time.gmtime())
            limit = spec["shadow_hourly_limits"].get(hour, limit)
            # Local deques have a fixed capacity. Split history at a limit change.
            window_revision = f"hourly:{g.policy_revision}:{limit}"
        if limit and result["verdict"] != "BLOCK" and observe_burst(
                window_revision, waf_request, request.content_type or "", limit):
            result["route_burst"] = True
        source_limit = spec.get("shadow_source_limit")
        if source_limit and result["verdict"] != "BLOCK" and observe_burst(
                g.policy_revision, waf_request, "", source_limit, source_path=request.path):
            result["source_burst"] = True
        window = current_app.extensions.get("repeat_window")
        if window and result["verdict"] != "BLOCK" and window.observe(
                g.policy_revision, request.method, waf_request["url"], body, request.content_type or ""):
            REPEATS.inc()
            result["repeat"] = True
        result = dict(result, shadow_verdict=result["verdict"])
        if result["verdict"] == "BLOCK":
            result.update(verdict="MONITOR", blocked=False)
    verdict = result["verdict"]
    observe_decision(result, "engine")
    with stage("storage"):
        log_request(result, waf_request)

    elapsed = round((time.time() - start_time) * 1000, 2)

    if verdict == "MONITOR":
        logger.info("MONITOR score=%s shadow=%s elapsed_ms=%s",
                    result["risk_score"], result.get("shadow_verdict"), elapsed)

    # ── Step 4: Block or forward ───────────────────────────────────
    if verdict == "BLOCK":
        # Auto-block IPs that trigger CRITICAL rules
        critical_rules = [r for r in result.get("matched_rules", []) if r["severity"] == "CRITICAL"]
        if critical_rules:
            block_ip(ip, reason=f"auto: {critical_rules[0]['attack_type']}", ttl_minutes=60)

        return _block_response(result, ip)

    with stage("upstream"):
        return _forward_request(ip, verdict)
