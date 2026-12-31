"""Process-aware instrumentation. Metric labels never include request data."""
from contextlib import contextmanager
from datetime import datetime, timezone
import re
import hmac
import json
import secrets
import socket
import os
import time

from flask import has_app_context, Response, current_app, g, jsonify, request
from prometheus_client import (
    CollectorRegistry, Counter, Histogram, CONTENT_TYPE_LATEST, generate_latest, multiprocess,
)
from redis.exceptions import RedisError
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError

from core.limits import backend
from core.behavior import priority
from core.engine import ML_AVAILABLE
from core.regex_rules import list_attack_types
from storage.db import db, BlockedIP

REGISTRY = CollectorRegistry()
AUTH_CONTEXT = Counter("nightwatch_upstream_authorization", "Backend authorization context on forwarded responses",
                       ("identity", "decision", "outcome"), registry=REGISTRY)


TRIAGE = Counter("nightwatch_behavior", "Forwardable decisions by advisory priority",
                 ("band",), registry=REGISTRY)


DENIALS = Counter("nightwatch_denial_correlation", "Upstream denials by rolling correlation outcome",
                  ("outcome",), registry=REGISTRY)


SEQUENCES = Counter("nightwatch_access_sequence", "Authorization sequence outcomes",
                    ("outcome",), registry=REGISTRY)
CROSS_SESSION = Counter("nightwatch_cross_session", "Trusted cross-session authorization observations",
                        ("outcome",), registry=REGISTRY)
for outcome in ("confirmed", "capacity", "redis"):
    CROSS_SESSION.labels(outcome)

for outcome in ("allowed_after_denials", "capacity", "redis", "unattributed"):
    SEQUENCES.labels(outcome)


# Seed bounded counter series so Prometheus can see the first increment.
for band in ("quiet", "low", "review", "urgent"):
    TRIAGE.labels(band)
for outcome in ("within_limit", "repeated", "capacity", "redis", "unattributed"):
    DENIALS.labels(outcome)


def _subject(headers, identity):
    subjects = [v for k, v in headers if k.lower().replace("_", "-") == "x-nightwatch-subject"]
    if identity != "anonymous" and len(subjects) == 1 and re.fullmatch("[0-9a-f]{32}", subjects[0]):
        return subjects[0]


def _access_sequence(headers, identity, allowed):
    if not has_app_context() or "sequence_window" not in current_app.extensions:
        return
    subject = _subject(headers, identity)
    if not subject:
        SEQUENCES.labels("unattributed").inc()
        return
    if "session_window" in current_app.extensions:
        values = [v for k, v in headers if k.lower().replace("_", "-") == "x-nightwatch-session"]
        session = values[0] if len(values) == 1 and re.fullmatch("[0-9a-f]{32}", values[0]) else ""
        try:
            transition = current_app.extensions["session_window"].observe(
                getattr(g, "policy_revision", 0), identity, subject, "", "",
                limit=3, consume=allowed, session=session)
            if transition is None:
                CROSS_SESSION.labels("capacity").inc()
            elif allowed and transition:
                CROSS_SESSION.labels("confirmed").inc()
        except RedisError:
            CROSS_SESSION.labels("redis").inc()
    limit = current_app.config["UPSTREAM_DENIAL_LIMIT"]
    try:
        hit = current_app.extensions["sequence_window"].observe(
            f"{getattr(g, 'policy_revision', 0)}:{limit}", identity, subject, "", "",
            limit=limit, consume=allowed)
    except RedisError:
        SEQUENCES.labels("redis").inc()
        return
    if hit is None:
        SEQUENCES.labels("capacity").inc()
    elif hit and allowed:
        SEQUENCES.labels("allowed_after_denials").inc()
        if "behavior_signals" in g:
            g.behavior_signals["allowed_after_denials"] = True


def _observe_denial(headers, identity):
    if not has_app_context() or "denial_window" not in current_app.extensions:
        return
    subject = _subject(headers, identity)
    if not subject:
        DENIALS.labels("unattributed").inc()
        return
    limit = current_app.config["UPSTREAM_DENIAL_LIMIT"]
    try:
        repeated = current_app.extensions["denial_window"].observe(
            f"{getattr(g, 'policy_revision', 0)}:{limit}", identity, subject, "", "", limit=limit)
    except RedisError:
        DENIALS.labels("redis").inc()
        return
    outcome = "capacity" if repeated is None else "repeated" if repeated else "within_limit"
    DENIALS.labels(outcome).inc()
    return repeated is True


def observe_authorization(headers, status):
    """Only accept one bounded category from each upstream response header."""
    identity = [v for k, v in headers if k.lower() == "x-nightwatch-identity"]
    decision = [v for k, v in headers if k.lower() == "x-nightwatch-authorization"]
    if not identity and not decision:
        AUTH_CONTEXT.labels("unknown", "unknown", "missing").inc()
    elif (len(identity) != 1 or identity[0] not in ("anonymous", "authenticated", "service")
          or len(decision) != 1 or decision[0] not in ("allow", "deny")):
        AUTH_CONTEXT.labels("unknown", "unknown", "invalid").inc()
    else:
        outcome = "denied_success" if decision[0] == "deny" and 200 <= status < 300 else "reported"
        AUTH_CONTEXT.labels(identity[0], decision[0], outcome).inc()
        if decision[0] == "deny" or 200 <= status < 300:
            _access_sequence(headers, identity[0], decision[0] == "allow")
        if decision[0] == "deny":
            repeated = _observe_denial(headers, identity[0])
            if has_app_context() and "behavior_signals" in g:
                g.behavior_signals.update(denial=True, repeated_denial=repeated is True,
                                          denied_success=outcome == "denied_success")



FEEDBACK = Counter("nightwatch_feedback", "Review submissions including corrections", ("label",), registry=REGISTRY)
for label in ("benign", "malicious", "uncertain"):
    FEEDBACK.labels(label)
REPEATS = Counter("nightwatch_shadow_repeats", "Forwardable requests over the local repeat threshold",
                  registry=REGISTRY)
LENGTH_REVIEWS = Counter("nightwatch_shadow_string_lengths", "Forwardable requests outside reviewed JSON lengths",
                         registry=REGISTRY)
BURST_SKIPS = Counter("nightwatch_shadow_burst_skips", "Missing shared burst observations",
                      ("reason",), registry=REGISTRY)
for reason in ("capacity", "redis"):
    BURST_SKIPS.labels(reason)
SOURCE_BURSTS = Counter("nightwatch_shadow_source_bursts", "Forwardable route bursts from one source",
                        registry=REGISTRY)
BURSTS = Counter("nightwatch_shadow_route_bursts", "Forwarded requests above reviewed one-second route limit",
                 registry=REGISTRY)
SHADOW = Counter("nightwatch_shadow", "Original engine decisions in shadow mode", ("verdict",), registry=REGISTRY)
DECISIONS = Counter("nightwatch_decisions", "Proxy decisions", ("verdict", "source"), registry=REGISTRY)
REQUESTS = Counter("nightwatch_requests", "Completed proxy requests", ("status_class",), registry=REGISTRY)
DURATION = Histogram("nightwatch_proxy_seconds", "Time through upstream response",
                     buckets=(.001, .0025, .005, .01, .025, .05, .1, .25, .5, 1, 2, 5, 10),
                     registry=REGISTRY)
STAGE = Histogram("nightwatch_stage_seconds", "Time spent in each proxy stage", ("stage",),
                  buckets=(.00025, .0005, .001, .0025, .005, .01, .025, .05, .1, .25, .5, 1, 2, 5, 10),
                  registry=REGISTRY)
STAGES = {name: STAGE.labels(name) for name in ("ip", "policy", "engine", "storage", "upstream")}
CLASSES = Counter("nightwatch_matches", "Requests per matched category", ("category",), registry=REGISTRY)
REVIEWS = Counter("nightwatch_ml_reviews", "Uncorroborated model alerts", registry=REGISTRY)
ERRORS = Counter("nightwatch_failures", "Unavailable dependencies", ("dependency",), registry=REGISTRY)
KNOWN_CLASSES = frozenset(list_attack_types()) | {"RouteProfile"}

# Expose zero-valued time series so increases include the first incident.
for dependency in ("redis", "database", "prediction"):
    ERRORS.labels(dependency)
for category in KNOWN_CLASSES:
    CLASSES.labels(category)
for status in ("2xx", "3xx", "4xx", "5xx"):
    REQUESTS.labels(status)
for verdict in ("ALLOW", "MONITOR", "BLOCK"):
    SHADOW.labels(verdict)
    DECISIONS.labels(verdict, "engine")
for source in ("rate_limit", "local_blocklist", "abuseipdb"):
    DECISIONS.labels("BLOCK", source)


def observe_stage(name, seconds):
    STAGES[name].observe(seconds)


@contextmanager
def stage(name):
    start = time.perf_counter()
    try:
        yield
    finally:
        elapsed = time.perf_counter() - start
        observe_stage(name, elapsed)
        if "trace" in g:
            g.trace["stage_us"][name] = round(elapsed * 1e6)


REASONS = Counter("nightwatch_decision_reasons", "Primary decision source", ("reason",), registry=REGISTRY)
MODEL = Counter("nightwatch_model_outcomes", "Engine calls by prediction outcome", ("outcome",), registry=REGISTRY)
PREDICTION = Histogram("nightwatch_prediction_seconds", "Time in model prediction including failures",
                       buckets=(.00005, .0001, .00025, .0005, .001, .0025, .005, .01, .025, .1, 1),
                       registry=REGISTRY)
for reason in ("default", "rule", "policy", "heuristic", "hybrid", "local_blocklist", "rate_limit", "abuseipdb"):
    REASONS.labels(reason)
for outcome in ("off", "failed", "changed", "unchanged"):
    MODEL.labels(outcome)


EVENTS = Counter("nightwatch_event_exports", "Local security event writes", ("status",), registry=REGISTRY)
for status in ("written", "failed"):
    EVENTS.labels(status)


def export_decision(result, source):
    # Explicit allowlist. Request data and matched text must stay out of this stream.
    event = {
        "schema": "nightwatch.decision.v1",
        "event_id": secrets.token_hex(16),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "application": current_app.config["POLICY_APP"] or None,
        "revision": getattr(g, "policy_revision", None),
        "source": result.get("decision_source", source),
        "verdict": result["verdict"],
        "shadow_verdict": result.get("shadow_verdict"),
        "rules": [rule["id"] for rule in result["matched_rules"]],
        "match_context": {rule["id"]: rule["context"] for rule in result["matched_rules"] if "context" in rule},
        "risk": result["risk_score"],
        "string_length_review": result.get("string_length_review", False),
        "source_burst": result.get("source_burst", False),
        "route_burst": result.get("route_burst", False),
        "ml_review": result.get("ml_review", False),
    }
    if "behavior" in result:
        event["behavior"] = result["behavior"]
    line = (json.dumps(event, separators=(",", ":")) + "\n").encode()
    try:
        # A single bounded write keeps concurrent container workers on separate lines.
        written = os.write(1, line)
    except OSError:
        written = 0
    EVENTS.labels("written" if written == len(line) else "failed").inc()


def observe_decision(result, source):
    REASONS.labels(result.get("decision_source", source)).inc()
    if source == "engine":
        elapsed = result.get("prediction_seconds")
        if elapsed is None:
            MODEL.labels("off").inc()
        else:
            PREDICTION.observe(elapsed)
            if (result.get("ml_result") or {}).get("error"):
                MODEL.labels("failed").inc()
            else:
                MODEL.labels("changed" if result["ml_changed_verdict"] else "unchanged").inc()
    # Only hold the event until upstream context arrives for forwarded requests.
    if source == "engine" and result["verdict"] != "BLOCK":
        g.behavior_signals = {key: result.get(key, False) for key in
                              ("source_burst", "route_burst", "repeat", "string_length_review", "ml_review")}
        if current_app.config["SECURITY_EVENTS"]:
            g.pending_decision = (result, source)
    elif current_app.config["SECURITY_EVENTS"]:
        export_decision(result, source)
    if result.get("shadow_verdict"):
        SHADOW.labels(result["shadow_verdict"]).inc()
    DECISIONS.labels(result["verdict"], source).inc()
    for category in {rule["attack_type"] for rule in result["matched_rules"]} & KNOWN_CLASSES:
        CLASSES.labels(category).inc()
    if result.get("ml_review"):
        REVIEWS.inc()
    if (result.get("ml_result") or {}).get("error"):
        ERRORS.labels("prediction").inc()


def observe_burst(revision, req, content_type, limit, *, source_path=None):
    # Keep the two histories disjoint even for identical requests and policy versions.
    source = source_path is not None
    args = (("source:" + str(revision), req["method"], source_path, req["ip"], "") if source else
            (revision, req["method"], req["url"], req["body"], content_type))
    try:
        above = current_app.extensions["burst_window"].observe(*args, limit=limit)
    except RedisError:
        BURST_SKIPS.labels("redis").inc()
        return False
    if above is None:
        BURST_SKIPS.labels("capacity").inc()
        return False
    if above:
        (SOURCE_BURSTS if source else BURSTS).inc()
    return above


def _registry():
    if not os.getenv("PROMETHEUS_MULTIPROC_DIR"):
        return REGISTRY
    registry = CollectorRegistry()
    multiprocess.MultiProcessCollector(registry)
    return registry


def behavior_snapshot():
    """Expose only reviewed aggregate counts on the authenticated dashboard."""
    names = {"nightwatch_shadow_source_bursts_total": "sources",
             "nightwatch_shadow_route_bursts_total": "routes",
             "nightwatch_shadow_repeats_total": "repeats",
             "nightwatch_shadow_string_lengths_total": "lengths"}
    counts = dict.fromkeys([*names.values(), "denied", "mismatch", "repeated_denials", "sequences", "gaps", "urgent", "review"], 0)
    shared = bool(os.getenv("PROMETHEUS_MULTIPROC_DIR"))
    scope = socket.gethostname() + ("" if shared else ":" + str(os.getpid()))
    key = current_app.config["SECRET_KEY"].encode()
    tag = hmac.digest(key, b"dashboard/" + scope.encode(), "sha256").hex()[:12]
    for metric in _registry().collect():
        for sample in metric.samples:
            name, labels, value = sample.name, sample.labels, sample.value
            if name in names:
                counts[names[name]] += int(value)
            elif name == "nightwatch_upstream_authorization_total" and labels["decision"] == "deny":
                counts["denied"] += int(value)
                if labels["outcome"] == "denied_success":
                    counts["mismatch"] += int(value)
            elif name == "nightwatch_behavior_total" and labels["band"] in ("urgent", "review"):
                counts[labels["band"]] += int(value)
            elif name == "nightwatch_access_sequence_total":
                counts["sequences" if labels["outcome"] == "allowed_after_denials" else "gaps"] += int(value)
            elif name == "nightwatch_denial_correlation_total":
                if labels["outcome"] == "repeated":
                    counts["repeated_denials"] += int(value)
                elif labels["outcome"] in ("capacity", "redis", "unattributed"):
                    counts["gaps"] += int(value)
            elif name == "nightwatch_shadow_burst_skips_total":
                counts["gaps"] += int(value)
    return dict(scope="replica" if shared else "worker", instance=tag, counts=counts,
                authorization=current_app.config["UPSTREAM_AUTH_CONTEXT"],
                sequences="sequence_window" in current_app.extensions,
                correlation="denial_window" in current_app.extensions,
                repeats="repeat_window" in current_app.extensions)


def configure_operations(app):
    app.config["UPSTREAM_AUTH_CONTEXT"] = os.getenv("UPSTREAM_AUTH_CONTEXT") == "1"
    app.config["SECURITY_EVENTS"] = os.getenv("SECURITY_EVENTS") == "1"
    threshold = int(os.getenv("SHADOW_REPEAT_LIMIT", "0"))
    if not 0 <= threshold <= 300:
        raise ValueError("SHADOW_REPEAT_LIMIT must be between 0 and 300")
    shared = os.getenv("SHADOW_BURST_SHARED", "0")
    if shared not in ("0", "1"):
        raise ValueError("SHADOW_BURST_SHARED must be 0 or 1")
    from core.repeats import RepeatWindow, SharedBurstWindow
    limit = int(os.getenv("UPSTREAM_DENIAL_LIMIT", "0"))
    sequences = os.getenv("UPSTREAM_ACCESS_SEQUENCE", "0")
    if sequences not in ("0", "1") or (sequences == "1" and not limit):
        raise ValueError("UPSTREAM_ACCESS_SEQUENCE needs UPSTREAM_DENIAL_LIMIT")
    cross_session = os.getenv("UPSTREAM_SESSION_SEQUENCE", "0")
    if cross_session not in ("0", "1") or (cross_session == "1" and (sequences != "1" or shared != "1")):
        raise ValueError("UPSTREAM_SESSION_SEQUENCE requires shared upstream access sequences")
    if limit:
        if not 3 <= limit <= 300 or not app.config["UPSTREAM_AUTH_CONTEXT"]:
            raise ValueError("UPSTREAM_DENIAL_LIMIT requires UPSTREAM_AUTH_CONTEXT and a limit of 3 to 300")
        app.config["UPSTREAM_DENIAL_LIMIT"] = limit
        if shared == "1":
            client = backend()
            if client is None or not app.config["POLICY_APP"]:
                raise ValueError("Shared denial telemetry requires REDIS_URL and POLICY_APP")
            app.extensions["denial_window"] = SharedBurstWindow(
                client, app.config["SECRET_KEY"], app.config["POLICY_APP"], seconds=60)
        else:
            app.extensions["denial_window"] = RepeatWindow(limit)
        if sequences == "1":
            app.extensions["sequence_window"] = (SharedBurstWindow(
                client, app.config["SECRET_KEY"], "sequence/" + app.config["POLICY_APP"], seconds=60)
                if shared == "1" else RepeatWindow(limit))
        if cross_session == "1":
            app.extensions["session_window"] = SharedBurstWindow(
                client, app.config["SECRET_KEY"], "cross-session/" + app.config["POLICY_APP"], seconds=60)
    if app.config["WAF_MODE"] == "shadow":
        if shared == "1":
            client = backend()
            if client is None or not app.config["POLICY_APP"]:
                raise ValueError("Shared burst telemetry requires REDIS_URL and POLICY_APP")
            app.extensions["burst_window"] = SharedBurstWindow(
                client, app.config["SECRET_KEY"], app.config["POLICY_APP"])
        else:
            app.extensions["burst_window"] = RepeatWindow(300, seconds=1)
        if threshold:
            app.extensions["repeat_window"] = RepeatWindow(threshold)
    app.config["MAX_CONTENT_LENGTH"] = int(os.getenv("MAX_BODY_BYTES", 1048576))
    sample = int(os.getenv("TRACE_PERCENT", "0"))
    if not 0 <= sample <= 100:
        raise ValueError("TRACE_PERCENT must be between 0 and 100")
    app.config["TRACE_PERCENT"] = sample
    secret = os.getenv("METRICS_TOKEN", "")
    if secret and len(secret.strip()) < 32:
        raise RuntimeError("METRICS_TOKEN requires at least 32 characters")

    @app.before_request
    def begin():
        if os.getenv("SPLIT_INGRESS") == "1" and request.endpoint not in ("metrics", "ready", "api.health"):
            surface = request.headers.get("X-Nightwatch-Surface")
            expected = "traffic" if request.blueprint == "proxy" else "operator"
            if surface != expected:
                return "", 404
        if request.blueprint == "proxy":
            g.proxy_start = time.perf_counter()
            rate = current_app.config["TRACE_PERCENT"]
            if rate and secrets.randbelow(100) < rate:
                g.trace = dict(trace_id=secrets.token_hex(16), span_id=secrets.token_hex(8), stage_us={})

    @app.after_request
    def finish(response):
        if "proxy_start" in g:
            elapsed = time.perf_counter() - g.proxy_start
            DURATION.observe(elapsed)
            signals = g.pop("behavior_signals", None)
            if signals is not None:
                behavior = priority(signals)
                TRIAGE.labels(behavior["band"]).inc()
                if "pending_decision" in g:
                    result, source = g.pop("pending_decision")
                    export_decision(dict(result, behavior=behavior), source)
            if "trace" in g:
                response.headers["X-Nightwatch-Trace-Id"] = g.trace["trace_id"]
                current_app.logger.info("proxy_trace %s", json.dumps(
                    dict(g.trace, status=response.status_code, total_us=round(elapsed * 1e6))))
            REQUESTS.labels(f"{response.status_code // 100}xx").inc()
        if request.blueprint == "auth":
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.errorhandler(RedisError)
    @app.errorhandler(SQLAlchemyError)
    def unavailable(exc):
        dependency = "redis" if isinstance(exc, RedisError) else "database"
        ERRORS.labels(dependency).inc()
        app.logger.error("Unavailable dependency: %s", dependency)
        return jsonify(status="unavailable"), 503

    @app.get("/readyz")
    def ready():
        db.session.execute(select(BlockedIP.id).limit(1))
        if app.config["POLICY_APP"]:
            from api.policies import active
            active()
        cache = backend()
        if cache is not None:
            cache.ping()
        if os.getenv("REQUIRE_ML") == "1" and not ML_AVAILABLE:
            return jsonify(status="unavailable"), 503
        return jsonify(status="ready")

    @app.get("/metrics")
    def metrics():
        if not secret:
            return "", 404
        supplied = request.headers.get("Authorization", "")
        if not hmac.compare_digest(supplied.encode(), ("Bearer " + secret).encode()):
            return "", 401
        registry = _registry()
        # Shared durable state is sampled once per scrape, never summed across workers.
        from api import workflow
        try:
            pending = workflow.awaiting_acceptance()
        except SQLAlchemyError:
            db.session.rollback()
            ERRORS.labels("database").inc()
            extra = b""
        else:
            extra = (b"# HELP nightwatch_escalation_pending At least one escalation awaits acceptance.\n"
                     b"# TYPE nightwatch_escalation_pending gauge\n"
                     b"nightwatch_escalation_pending " + (b"1" if pending else b"0") + b"\n")
        return Response(generate_latest(registry) + extra, content_type=CONTENT_TYPE_LATEST,
                        headers={"Cache-Control": "no-store"})
