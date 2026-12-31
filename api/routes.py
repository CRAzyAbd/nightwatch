"""
api/routes.py
NIGHTWATCH Analysis API Routes

Endpoints:
  POST /api/analyze        — analyze a request dict, return verdict
  GET  /api/health         — health check
  GET  /api/stats          — runtime statistics
  GET  /api/rules          — list all loaded regex rules
  GET  /api/drift          — model drift status
  POST /api/blocklist/add  — manually block an IP
  POST /api/blocklist/remove — unblock an IP
  GET  /api/blocklist      — list blocked IPs
"""
import os
import time
from ipaddress import ip_address

from api import policies, reviews, workflow, operations
from core.alerts import advisories
from api.guidance import GUIDANCE, decision_details, explanation
from api.auth import require_operator
from api.audit import AuditEvent, record
from storage.db import (
    get_recent_logs, get_stats_last_n_days,
    get_top_attacking_ips, log_request
)
from flask import Blueprint, current_app, request, jsonify, g
from core.engine import analyze, ML_AVAILABLE
from core.regex_rules import RULES, list_attack_types
from core.threat_intel import block_ip, unblock_ip, get_blocked_ips

# ── Blueprint ─────────────────────────────────────────────────────────
api_bp = Blueprint("api", __name__, url_prefix="/api")

api_bp.add_url_rule("/policies", "policies", policies.manage, methods=["GET", "POST"])

api_bp.add_url_rule("/reviews/recommendations", "recommendations", reviews.recommendations)
api_bp.add_url_rule("/reviews/history", "review_history", reviews.history)
api_bp.add_url_rule("/reviews/report", "incident", reviews.incident)
api_bp.add_url_rule("/reviews", "reviews", reviews.list_cases)
api_bp.add_url_rule("/reviews/<int:case_id>", "feedback", reviews.label_case, methods=["POST"])

api_bp.add_url_rule("/reviews/<int:case_id>/workflow", "workflow", workflow.change, methods=["POST"])

api_bp.add_url_rule("/reviews/<int:case_id>/timeline", "timeline", workflow.timeline)

REVIEW_ENDPOINTS = frozenset({"api.timeline", "api.reviews", "api.review_history", "api.recommendations"})
VIEWER_ENDPOINTS = frozenset({
    "api.dashboard_data", "api.stats", "api.daily_stats", "api.get_logs",
    "api.list_rules", "api.list_blocklist", "api.top_attackers", "api.model_report",
    "api.drift_status", "api.rate_limit_status",
})


@api_bp.before_request
def protect_management_api():
    if request.endpoint != "api.health" and request.method != "OPTIONS":
        error = require_operator()
        if error is not None:
            return error
        role = g.token_payload["role"]
        if role == "admin":
            return
        if request.method in ("GET", "HEAD"):
            if role in ("viewer", "reviewer") and request.endpoint in VIEWER_ENDPOINTS:
                return
            if role == "reviewer" and request.endpoint in REVIEW_ENDPOINTS:
                return
        if role == "reviewer" and request.method == "POST" and request.endpoint in ("api.feedback", "api.workflow"):
            return
        return jsonify(error="Insufficient permissions"), 403


@api_bp.after_request
def prevent_caching(response):
    response.headers["Cache-Control"] = "no-store"
    return response


def valid_ip(value):
    if not isinstance(value, str) or "%" in value:
        return False
    try:
        ip_address(value)
        return True
    except ValueError:
        return False


def bounded_arg(name, default, maximum):
    value = request.args.get(name, default, type=int)
    return max(1, min(value, maximum))


_start = time.monotonic()


def summary():
    """One UTC day across every worker using the same database."""
    rows = get_stats_last_n_days(1)
    row = rows[0] if rows else {}
    total = row.get("total", 0)
    return {"total_requests": total, "blocked": row.get("blocked", 0),
            "monitored": row.get("monitored", 0), "allowed": row.get("allowed", 0),
            "block_rate": round(row.get("blocked", 0) / max(total, 1) * 100, 2),
            "uptime_sec": round(time.monotonic() - _start, 1),
            "attack_types": row.get("attack_breakdown", {}),
            "period": "today_utc", "ml_available": ML_AVAILABLE}


@api_bp.route("/health", methods=["GET"])
def health():
    """Health check — used by Docker and monitoring tools."""
    return jsonify({
        "status":       "ok",
        "ml_available": ML_AVAILABLE,
        "rules_loaded": len(RULES),
        "uptime_sec":   round(time.monotonic() - _start, 1),
    })


@api_bp.post("/playground", endpoint="playground")
@api_bp.route("/analyze", methods=["POST"])
def analyze_request():
    """
    Analyze an HTTP request dict and return a WAF verdict.

    Body (JSON):
        {
            "method":  "GET",
            "url":     "/search?q=...",
            "headers": {"User-Agent": "..."},
            "body":    "...",
            "ip":      "1.2.3.4"
        }

    Returns:
        {
            "blocked":       bool,
            "verdict":       "BLOCK" | "MONITOR" | "ALLOW",
            "risk_score":    float,
            "matched_rules": [...],
            "ml_result":     {...} | null
        }
    """
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not data:
        return jsonify({"error": "Provide a non-empty JSON object"}), 400
    if any(not isinstance(data.get(k, ""), str) for k in ("method", "url", "body", "ip")):
        return jsonify({"error": "method, url, body and ip must be strings"}), 400
    headers = data.get("headers", {})
    if not isinstance(headers, dict) or not all(isinstance(v, str) for v in headers.values()):
        return jsonify({"error": "headers must map names to strings"}), 400
    if "ip" in data and not valid_ip(data["ip"]):
        return jsonify({"error": "Invalid IP address"}), 400

    # Basic validation
    req = {
        "method":  data.get("method", "GET"),
        "url":     data.get("url", "/"),
        "headers": data.get("headers", {}),
        "body":    data.get("body", ""),
        "ip":      data.get("ip", request.remote_addr or "unknown"),
    }

    preview = request.endpoint == "api.playground"
    policy = policies.active()
    start = time.perf_counter()
    result = analyze(req, route_policy=policy, record_drift=not preview)
    if preview:
        result.update(elapsed_ms=round((time.perf_counter() - start) * 1000, 3),
                      policy_revision=g.policy_revision, policy_mode=policy[1],
                      shadow=current_app.config["WAF_MODE"] == "shadow")
    else:
        log_request(result, req)

    result["explanation"] = explanation(result)
    result["decision_details"] = decision_details(result)
    for rule in result["matched_rules"]:
        rule["guidance"] = GUIDANCE[rule["attack_type"]]
    result.pop("features", None)
    return jsonify(result), 200


@api_bp.route("/stats", methods=["GET"])
def stats():
    return jsonify(summary())


@api_bp.route("/rules", methods=["GET"])
def list_rules():
    """List all loaded regex rules."""
    return jsonify({
        "total": len(RULES),
        "attack_types": list_attack_types(),
        "rules": [
            {
                "id":          r.id,
                "name":        r.name,
                "attack_type": r.attack_type,
                "severity":    r.severity,
                "description": r.description,
                "guidance": GUIDANCE[r.attack_type],
            }
            for r in RULES
        ],
    })


@api_bp.route("/drift", methods=["GET"])
def drift_status():
    """Return ML model drift detection status."""
    try:
        from ml.drift_detector import get_detector
        detector = get_detector()
        return jsonify(detector.check())
    except Exception as e:
        return jsonify({"error": str(e), "status": "unavailable"}), 503


@api_bp.route("/blocklist", methods=["GET"])
def list_blocklist():
    """List all currently blocked IPs."""
    entries = get_blocked_ips()
    return jsonify({"blocked_ips": entries, "total": len(entries)})


@api_bp.route("/blocklist/add", methods=["POST"])
def add_to_blocklist():
    """Manually block an IP."""
    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict) or not valid_ip(data.get("ip")):
        return jsonify({"error": "Provide an IPv4 or IPv6 address"}), 400
    ip = str(ip_address(data["ip"]))
    reason = data.get("reason", "manual")

    if not isinstance(reason, str) or not 1 <= len(reason) <= 200:
        return jsonify({"error": "Use a reason of 1–200 characters"}), 400
    record(200, ip, commit=False)
    block_ip(ip, reason)
    return jsonify({"message": f"IP {ip} blocked", "reason": reason})


@api_bp.route("/blocklist/remove", methods=["POST"])
def remove_from_blocklist():
    """Unblock an IP."""
    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict) or not valid_ip(data.get("ip")):
        return jsonify({"error": "Provide an IPv4 or IPv6 address"}), 400
    ip = str(ip_address(data["ip"]))

    record(200, ip, commit=False)
    unblock_ip(ip)
    return jsonify({"message": f"IP {ip} unblocked"})

@api_bp.get("/audit")
def audit_history():
    query = AuditEvent.query
    before = request.args.get("before", type=int)
    if before is not None:
        if not 1 <= before <= 2147483647:
            return jsonify(error="Invalid cursor"), 400
        query = query.filter(AuditEvent.id < before)
    rows = query.order_by(AuditEvent.id.desc()).limit(bounded_arg("limit", 50, 200)).all()
    return jsonify(events=[row.public() for row in rows])


@api_bp.route("/logs", methods=["GET"])
def get_logs():
    """
    Return recent request logs from the database.
    Query params:
      ?limit=100       — max rows (default 100)
      ?verdict=BLOCK   — filter by verdict
    """
    limit   = bounded_arg("limit", 100, 1000)
    verdict = request.args.get("verdict")
    logs    = get_recent_logs(limit=limit, verdict=verdict)
    return jsonify({"logs": logs, "count": len(logs)})


@api_bp.route("/logs/attackers", methods=["GET"])
def top_attackers():
    """Return the IPs with the most blocked requests."""
    limit = bounded_arg("limit", 10, 100)
    return jsonify({"top_attackers": get_top_attacking_ips(limit=limit)})


@api_bp.route("/stats/daily", methods=["GET"])
def daily_stats():
    """Return daily stats for the last N days."""
    days = bounded_arg("days", 7, 365)
    return jsonify({"daily_stats": get_stats_last_n_days(n=days)})

@api_bp.route("/threat/check/<ip>", methods=["GET"])
def threat_check(ip):
    """
    On-demand threat check for a specific IP.
    Queries local blocklist + AbuseIPDB.
    Useful for investigating suspicious IPs from the logs.
    """
    if not valid_ip(ip):
        return jsonify({"error": "Invalid IP address"}), 400
    from core.threat_intel import check_ip as ti_check
    result = ti_check(str(ip_address(ip)), inspect_only=True)
    return jsonify(result)


@api_bp.route("/threat/ratelimit", methods=["GET"])
def rate_limit_status():
    """Show current rate limit config."""
    return jsonify({
        "max_requests":   int(os.getenv("RATE_LIMIT_REQUESTS", "30")),
        "window_seconds": int(os.getenv("RATE_LIMIT_WINDOW_SECONDS", "60")),
        "block_ttl_min":  int(os.getenv("RATE_LIMIT_BLOCK_TTL_MINUTES", "60")),
        "abuseipdb_enabled": os.getenv("ABUSEIPDB_ENABLED", "false").lower() == "true",
    })

@api_bp.route("/dashboard/data", methods=["GET"])
def dashboard_data():
    """
    Single endpoint that returns everything the dashboard needs in one call.
    Reduces the number of requests the frontend has to make.
    """
    totals = summary()
    recent = get_recent_logs(limit=50)
    return jsonify({
        "stats": totals,
        "attack_types": totals["attack_types"],
        "waf_mode": current_app.config["WAF_MODE"],
        "recent_logs":    recent,
        "advisory_groups": advisories(recent),
        "behavior": operations.behavior_snapshot(),
        "top_attackers":  get_top_attacking_ips(limit=10),
        "blocked_ips":    get_blocked_ips(),
        "daily_stats":    get_stats_last_n_days(n=7),
        "rules_count":    len(RULES),
    })

@api_bp.route("/model-report", methods=["GET"])
def model_report():
    """Return the training report (metrics + feature names)."""
    import json
    if os.getenv("ML_BACKEND") == "portable":
        from core.engine import PORTABLE_REPORT
        if not PORTABLE_REPORT:
            return jsonify(error="No active training report"), 404
        return jsonify(PORTABLE_REPORT)
    report_path = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "ml", "saved_models", "training_report.json"
    )
    try:
        with open(report_path) as f:
            return jsonify(json.load(f))
    except FileNotFoundError:
        return jsonify({"error": "Training report not found — run ml/trainer.py first"}), 404
