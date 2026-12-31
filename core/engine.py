"""
core/engine.py
NIGHTWATCH Detection Pipeline Orchestrator — 

Detection flow:
  Request
    → Normalize (multi-layer URL decode)
    → Regex Rules  (fast, precise — catches known patterns)
    → Feature Extraction
    → ML Ensemble  (RF + XGBoost + LightGBM weighted soft vote)
    → Combined Risk Score
    → Verdict: BLOCK / MONITOR / ALLOW



"""

import logging
import math
import time
import re
import os
from urllib.parse import unquote_plus
from typing import Dict, Any, List

from .regex_rules import RULES
from . import feature_extractor, profile, wordpress

# A configured portable bundle must validate. A fresh lab can still start on rules.
_ensemble = None
if os.getenv("ML_ENABLED", "true").lower() == "true":
    if os.getenv("ML_BACKEND") == "portable":
        from ml.portable import get_ensemble
        _ensemble = get_ensemble()
    else:
        try:
            from ml.models import get_ensemble
            _ensemble = get_ensemble()
        except ImportError:
            pass
ML_AVAILABLE = bool(_ensemble and _ensemble.loaded)
PORTABLE_REPORT = getattr(_ensemble, "report", None)

# ── Try to load drift detector ────────────────────────────────────────
try:
    from ml.drift_detector import get_detector
    _drift_detector = get_detector()
    DRIFT_AVAILABLE = True
except Exception:
    _drift_detector = None
    DRIFT_AVAILABLE = False

# ── Scoring constants ─────────────────────────────────────────────────
SEVERITY_SCORE = {
    "CRITICAL": 1.0,
    "HIGH":     0.7,
    "MEDIUM":   0.4,
    "LOW":      0.2,
}

# Combined score weights:
#   Regex is more precise (fewer false positives on known patterns).
#   ML handles obfuscated/novel payloads regex misses.
REGEX_WEIGHT = 0.55
ML_WEIGHT    = 0.45

BLOCK_THRESHOLD   = 0.65
MONITOR_THRESHOLD = 0.30
ML_REVIEW_THRESHOLD = 0.85
logger = logging.getLogger(__name__)


def needs_ml_review(matched_rules, ml_score):
    """Surface disagreements separately from the enforcement decision."""
    return not matched_rules and ml_score is not None and ml_score >= ML_REVIEW_THRESHOLD


def _normalize(text: str) -> str:
    """Multi-layer URL decode — handles double/triple encoding."""
    result = text
    for _ in range(3):
        decoded = unquote_plus(result)
        if decoded == result:
            break
        result = decoded
    return result


def _collect_targets(request: Dict[str, Any]) -> List[str]:
    """Build all strings to run regex rules against."""
    url     = request.get("url", "")
    body    = request.get("body", "") or ""
    headers = request.get("headers", {}) or {}

    targets = [
        _normalize(url),
        _normalize(body),
        _normalize(url + " " + body),
    ]
    for name, value in headers.items():
        header = str(value)
        if name.lower() == "accept":
            # Exclude standard wildcard media ranges, preserving parameters.
            header = re.sub(r"(^|,)\s*(?:\*|[A-Za-z0-9.+-]+)/\*(?=\s*[,;]|\s*$)", r"\1 ", header)
        targets.append(_normalize(header))

    return targets


def verdict_for(score):
    if score >= BLOCK_THRESHOLD:
        return "BLOCK"
    if score >= MONITOR_THRESHOLD:
        return "MONITOR"
    return "ALLOW"


def analyze(request: Dict[str, Any], *, route_policy=None, record_drift=True, skip_strong_predictions=False) -> Dict[str, Any]:
    """
    Main WAF analysis function.

    Args:
        request: {"method", "url", "headers", "body", "ip"}

    Returns:
        {
            "blocked":       bool,
            "verdict":       "BLOCK" | "MONITOR" | "ALLOW",
            "risk_score":    float,
            "matched_rules": list,
            "ml_result":     dict | None,
            "features":      dict,
            "request_summary": dict,
        }
    """

    # ── Step 1: Regex rule matching ───────────────────────────────
    targets     = _collect_targets(request)
    matched_rules: List[Dict] = []
    seen_ids    = set()

    for rule in RULES:
        if rule.id in seen_ids:
            continue
        inspected = targets
        if rule.id == "NW-SQL-003":
            if os.getenv("WORDPRESS_BLOCKS") == "1":
                body = wordpress.comment_body(
                    request, inline=os.getenv("WORDPRESS_INLINE") == "1",
                    preformatted=os.getenv("WORDPRESS_PREFORMATTED") == "1")
                if body is not None:
                    inspected = _collect_targets(dict(request, body=body))
            if os.getenv("WOOCOMMERCE_CART_TOKENS") == "1":
                headers = wordpress.cart_comment_headers(request)
                if headers is not None:
                    inspected = _collect_targets(dict(request, headers=headers))
        for index, target in enumerate(inspected):
            match = rule.pattern.search(target)
            if match:
                matched_rules.append({
                    "id":          rule.id,
                    "name":        rule.name,
                    "attack_type": rule.attack_type,
                    "severity":    rule.severity,
                    "description": rule.description,
                })
                if rule.id in ("NW-SSTI-001", "NW-PATH-002"):
                    matched_rules[-1]["context"] = wordpress.match_context(rule.id, index, target, match)
                seen_ids.add(rule.id)
                break

    # ── Step 2: Feature extraction ────────────────────────────────
    features = feature_extractor.extract(request)

    # ── Step 3: ML ensemble prediction ───────────────────────────
    ml_result   = None
    ml_score    = 0.0

    predict_seconds = None
    # Offline comparison only. Strong rule matches already meet the block floor.
    skip = skip_strong_predictions and any(
        SEVERITY_SCORE[r["severity"]] >= BLOCK_THRESHOLD for r in matched_rules
    )
    if ML_AVAILABLE and _ensemble is not None and not skip:
        started = time.perf_counter()
        try:
            prediction = _ensemble.predict(features)
            predict_seconds = time.perf_counter() - started
            probability = float(prediction["attack_probability"])
            if not math.isfinite(probability) or not 0 <= probability <= 1:
                raise ValueError("Invalid model probability")
            ml_score = probability
            ml_result = prediction
        except Exception:
            predict_seconds = time.perf_counter() - started
            logger.exception("Prediction unavailable. Applying rule scores.")
            ml_result = {"error": "Prediction unavailable"}
        else:
            if record_drift and DRIFT_AVAILABLE and _drift_detector is not None:
                try:
                    _drift_detector.record(ml_score)
                except Exception:
                    logger.exception("Could not record drift sample")

    # ── Step 4: Combined risk scoring ────────────────────────────
    if matched_rules:
        regex_score = max(SEVERITY_SCORE.get(r["severity"], 0.0) for r in matched_rules)
    else:
        regex_score = 0.0
        # Anomaly fallback (no rule matched, but suspicious features)
        if (features.get("combined_entropy", 0) > 4.5 and
                features.get("special_char_ratio", 0) > 0.15):
            regex_score = 0.25
        if features.get("user_agent_is_scanner", 0) == 1.0:
            regex_score = max(regex_score, 0.35)

    used_ml = ml_result is not None and "error" not in ml_result
    ml_review = used_ml and needs_ml_review(matched_rules, ml_score)
    if used_ml and matched_rules:
        risk_score = REGEX_WEIGHT * regex_score + ML_WEIGHT * ml_score
        if regex_score >= BLOCK_THRESHOLD:
            risk_score = max(risk_score, regex_score)
        if regex_score >= 1.0:
            risk_score = max(risk_score, 0.85)
        if regex_score >= 0.7 and ml_score >= 0.7:
            risk_score = max(risk_score, 0.90)
    else:
        # Keep the verdict independent of uncorroborated model predictions.
        risk_score = regex_score

    source = "rule" if matched_rules else ("heuristic" if regex_score else "default")
    baseline = regex_score
    routes, mode = profile.configured() if route_policy is None else route_policy
    deviation = profile.deviation(routes, request) if routes else None
    if deviation:
        enforce = profile.enforces(mode, deviation)
        matched_rules.append({"id": "PROFILE_" + deviation, "attack_type": "RouteProfile",
                              "severity": "HIGH" if enforce else "MEDIUM",
                              "name": "Route profile mismatch", "description": deviation})
        policy_score = 0.7 if enforce else MONITOR_THRESHOLD
        if policy_score > risk_score:
            source = "policy"
        baseline = max(baseline, policy_score)
        risk_score = max(risk_score, policy_score)
        ml_review = False

    verdict = verdict_for(risk_score)
    changed = verdict != verdict_for(baseline)
    if changed:
        source = "hybrid"
    return {
        "prediction_seconds": predict_seconds,
        "decision_source": source,
        "without_model_verdict": verdict_for(baseline),
        "ml_changed_verdict": changed,
        "blocked": verdict == "BLOCK",
        "ml_review":   ml_review,
        "scoring_mode": "hybrid" if used_ml else "rules_only",
        "verdict":     verdict,
        "risk_score":  round(risk_score, 4),
        "regex_score": round(regex_score, 4),
        "ml_score":    round(ml_score, 4),
        "ml_available": ML_AVAILABLE,
        "matched_rules": matched_rules,
        "ml_result":   ml_result,
        "features":    features,
        "request_summary": {
            "method": request.get("method", "?"),
            "url":    request.get("url", "?")[:120],
            "ip":     request.get("ip", "unknown"),
        },
    }
