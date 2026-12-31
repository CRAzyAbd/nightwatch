"""
storage/db.py
NIGHTWATCH Persistent Storage Layer

Tables:
  request_logs  — every request analyzed by the WAF
  blocked_ips   — IP blocklist with TTL (auto-expiry)
  stats_daily   — daily aggregated counters

Uses SQLite by default (zero setup).
Switch to PostgreSQL in production by changing DATABASE_URL in .env:
  DATABASE_URL=postgresql+psycopg://user:pass@localhost/nightwatch
"""

import os
from contextlib import nullcontext
from threading import Lock
from flask import current_app
import json
from datetime import datetime, timedelta, timezone
from typing import Optional, List, Dict, Any

from flask_sqlalchemy import SQLAlchemy
from core.engine import needs_ml_review
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert

db = SQLAlchemy()

# ─────────────────────────────────────────────────────────────────────
#  MODELS (database tables)
# ─────────────────────────────────────────────────────────────────────

class OtpCounter(db.Model):
    __tablename__ = "otp_counters"
    id = db.Column(db.String(16), primary_key=True)
    step = db.Column(db.BigInteger, nullable=False)


def accept_step(role, step):
    statement = _insert(OtpCounter).values(id=role, step=step).on_conflict_do_update(
        index_elements=["id"], set_={"step": step}, where=OtpCounter.step < step,
    ).returning(OtpCounter.id)
    accepted = db.session.execute(statement).scalar_one_or_none() is not None
    db.session.commit()
    return accepted


class RequestLog(db.Model):
    """
    One row per HTTP request analyzed by NIGHTWATCH.
    Stores everything needed for forensics and dashboard charts.
    """
    __tablename__ = "request_logs"

    id            = db.Column(db.Integer, primary_key=True, autoincrement=True)
    timestamp     = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc), nullable=False, index=True)

    # Request info
    ip            = db.Column(db.String(45),  nullable=False, index=True)   # IPv6 max = 45 chars
    method        = db.Column(db.String(10),  nullable=False)
    url           = db.Column(db.String(500), nullable=False)
    user_agent    = db.Column(db.String(300), nullable=True)

    # WAF decision
    verdict       = db.Column(db.String(10),  nullable=False, index=True)   # BLOCK/MONITOR/ALLOW
    risk_score    = db.Column(db.Float,       nullable=False)
    regex_score   = db.Column(db.Float,       nullable=True)
    ml_score      = db.Column(db.Float,       nullable=True)

    # Attack details (JSON strings)
    attack_types  = db.Column(db.Text, nullable=True)   # JSON list e.g. '["SQLi","XSS"]'
    rules_fired   = db.Column(db.Text, nullable=True)   # JSON list of rule IDs

    # ML ensemble details
    ml_agreement  = db.Column(db.String(30), nullable=True)   # "unanimous_attack" etc.

    def to_dict(self) -> Dict[str, Any]:
        rules = json.loads(self.rules_fired) if self.rules_fired else []
        # Reserved final marker keeps historical rows readable without a table rewrite.
        shadow = None
        if rules and rules[-1] in ("@shadow:BLOCK", "@shadow:ALLOW", "@shadow:MONITOR"):
            shadow = rules.pop().split(":")[1]
        return {
            "id":           self.id,
            "timestamp":    self.timestamp.replace(tzinfo=timezone.utc).isoformat(),
            "ip":           self.ip,
            "method":       self.method,
            "url":          self.url,
            "user_agent":   self.user_agent,
            "shadow_verdict": shadow,
            "verdict":      self.verdict,
            "risk_score":   self.risk_score,
            "regex_score":  self.regex_score,
            "ml_score":     self.ml_score,
            "attack_types": json.loads(self.attack_types) if self.attack_types else [],
            "rules_fired":  rules,
            "ml_review":    needs_ml_review(rules, self.ml_score),
            "ml_agreement": self.ml_agreement,
        }


class ReviewCase(db.Model):
    __tablename__ = "review_cases"
    id = db.Column(db.Integer, db.ForeignKey("request_logs.id", ondelete="CASCADE"), primary_key=True)
    application = db.Column(db.String(48), nullable=False)
    revision = db.Column(db.Integer, nullable=False)
    __table_args__ = (db.Index("ix_case_app_id", "application", "id"),)


class CaseEvent(db.Model):
    """Immutable ownership transitions, versioned independently of labels."""
    __tablename__ = "case_events"
    id = db.Column(db.Integer, primary_key=True)
    case_id = db.Column(db.Integer, db.ForeignKey("review_cases.id", ondelete="CASCADE"), nullable=False)
    version = db.Column(db.Integer, nullable=False)
    action = db.Column(db.String(16), nullable=False)
    actor = db.Column(db.String(128), nullable=False)
    created = db.Column(db.DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))
    __table_args__ = (db.UniqueConstraint("case_id", "version"),)


class Feedback(db.Model):
    __tablename__ = "review_feedback"
    id = db.Column(db.Integer, primary_key=True)
    case_id = db.Column(db.Integer, db.ForeignKey("review_cases.id", ondelete="CASCADE"), nullable=False)
    version = db.Column(db.Integer, nullable=False)
    label = db.Column(db.String(24), nullable=False)
    actor = db.Column(db.String(128), nullable=False)
    created = db.Column(db.DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))
    __table_args__ = (db.UniqueConstraint("case_id", "version"),)


class BlockedIP(db.Model):
    """
    Persistent IP blocklist.
    Replaces the in-memory dict in core/threat_intel.py.
    Supports TTL — IPs auto-expire after a set duration.
    """
    __tablename__ = "blocked_ips"

    id         = db.Column(db.Integer, primary_key=True, autoincrement=True)
    ip         = db.Column(db.String(45),  nullable=False, unique=True, index=True)
    reason     = db.Column(db.String(200), nullable=False, default="manual")
    blocked_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)
    expires_at = db.Column(db.DateTime, nullable=True)    # None = permanent block
    auto_block = db.Column(db.Boolean, default=False)     # True = blocked by WAF automatically

    def is_expired(self) -> bool:
        if self.expires_at is None:
            return False
        return datetime.now(timezone.utc) > self.expires_at.replace(tzinfo=timezone.utc)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id":         self.id,
            "ip":         self.ip,
            "reason":     self.reason,
            "blocked_at": self.blocked_at.isoformat(),
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
            "auto_block": self.auto_block,
            "permanent":  self.expires_at is None,
        }


class StatsDaily(db.Model):
    """
    Daily aggregated statistics.
    One row per day — updated at request time.
    Powers the dashboard charts.
    """
    __tablename__ = "stats_daily"

    id           = db.Column(db.Integer, primary_key=True, autoincrement=True)
    date         = db.Column(db.Date, nullable=False, unique=True, index=True)
    total        = db.Column(db.Integer, default=0)
    blocked      = db.Column(db.Integer, default=0)
    monitored    = db.Column(db.Integer, default=0)
    allowed      = db.Column(db.Integer, default=0)

    # Attack type breakdown (JSON dict e.g. {"SQLi": 5, "XSS": 2})
    attack_breakdown = db.Column(db.Text, default="{}")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "date":             self.date.isoformat(),
            "total":            self.total,
            "blocked":          self.blocked,
            "monitored":        self.monitored,
            "allowed":          self.allowed,
            "attack_breakdown": json.loads(self.attack_breakdown or "{}"),
        }


# ─────────────────────────────────────────────────────────────────────
#  DATABASE OPERATIONS
# ─────────────────────────────────────────────────────────────────────

def init_db(app):
    """
    Initialize the database with the Flask app.
    Creates all tables if they don't exist.
    Call this once in app.py create_app().
    """
    db_path = os.getenv("DATABASE_URL", "sqlite:///nightwatch.db")
    app.config["SQLALCHEMY_DATABASE_URI"]        = db_path
    app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
    app.config["SQLALCHEMY_ENGINE_OPTIONS"]      = {
        "hide_parameters": True,
        "pool_pre_ping": True,   # auto-reconnect on stale connections
    }
    if db_path.startswith("postgresql+psycopg://"):
        app.config["SQLALCHEMY_ENGINE_OPTIONS"].update(
            pool_timeout=3, connect_args={"connect_timeout": 3, "options": "-c statement_timeout=5000"}
        )

    db.init_app(app)
    if db_path.startswith("sqlite"):
        app.extensions["nightwatch_writer"] = Lock()

    if os.getenv("AUTO_CREATE_TABLES", "true").lower() != "true":
        return
    with app.app_context():
        db.create_all()
        print("[Storage] Database ready")


# Reuse compiled SQL on the proxy path. Read current values on every request.
_LOG = RequestLog.__table__.insert().inline()
_CASE_LOG = RequestLog.__table__.insert().returning(RequestLog.id)
_IP_STATUS = (db.select(BlockedIP.id, BlockedIP.reason)
              .where(BlockedIP.ip == db.bindparam("address"),
                     db.or_(BlockedIP.expires_at.is_(None), BlockedIP.expires_at > db.bindparam("now")))
              .limit(1))


def log_request(result: Dict[str, Any], request_data: Dict[str, Any]) -> None:
    """
    Save one analyzed request to the database.
    Called by the proxy after every analysis.
    """
    matched_rules = result.get("matched_rules", [])
    attack_types  = list(set(r["attack_type"] for r in matched_rules))
    rules_fired   = [r["id"] for r in matched_rules]

    if result.get("shadow_verdict"):
        rules_fired.append("@shadow:" + result["shadow_verdict"])

    ml_result   = result.get("ml_result") or {}
    ml_agreement = ml_result.get("agreement")

    headers    = request_data.get("headers", {})
    user_agent = headers.get("User-Agent") or headers.get("user-agent", "")

    log = dict(
        ip           = request_data.get("ip", "unknown"),
        method       = request_data.get("method", "GET")[:10],
        url          = request_data.get("url", "/").partition("?")[0][:500],
        user_agent   = str(user_agent)[:300],
        verdict      = result.get("verdict", "ALLOW"),
        risk_score   = result.get("risk_score", 0.0),
        regex_score  = result.get("regex_score", 0.0),
        ml_score     = result.get("ml_score", 0.0),
        attack_types = json.dumps(attack_types),
        rules_fired  = json.dumps(rules_fired),
        ml_agreement = ml_agreement,
    )
    # SQLite has one writer. Avoid lock retries while other request threads
    # hold connections. Always check out before waiting to avoid pool inversion.
    writer = current_app.extensions.get("nightwatch_writer")
    if writer is not None:
        db.session.connection()
    with writer if writer is not None else nullcontext():
        try:
            if "review_scope" in result:
                application, revision = result["review_scope"]
                log_id = db.session.execute(_CASE_LOG, log).scalar_one()
                db.session.add(ReviewCase(id=log_id, application=application, revision=revision))
                if current_app.config.get("AUTO_ESCALATE_RULES", set()).intersection(rules_fired):
                    db.session.flush()
                    db.session.add(CaseEvent(case_id=log_id, version=1, action="escalate",
                                             actor="system:auto-escalation"))
            else:
                db.session.execute(_LOG, log)
            _update_daily_stats(result, attack_types)
            db.session.commit()
        except Exception:
            db.session.rollback()
            raise


def _insert(model):
    return (pg_insert if db.engine.dialect.name == "postgresql" else sqlite_insert)(model)


# Both supported databases implement this upsert. Bind values so SQLAlchemy
# can reuse the compiled statement even when the verdict or UTC date changes.
_INCREMENT = """
    INSERT INTO stats_daily (date, total, allowed, monitored, blocked, attack_breakdown)
    VALUES (:day, 1, :allowed, :monitored, :blocked, '{}')
    ON CONFLICT (date) DO UPDATE SET
        total = stats_daily.total + 1,
        allowed = stats_daily.allowed + excluded.allowed,
        monitored = stats_daily.monitored + excluded.monitored,
        blocked = stats_daily.blocked + excluded.blocked
"""
_DAY = db.bindparam("day", type_=db.Date)
_COUNTS = db.text(_INCREMENT).bindparams(_DAY)
_COUNTS_AND_CATEGORIES = db.text(_INCREMENT + " RETURNING attack_breakdown").bindparams(_DAY)


def _update_daily_stats(result: Dict[str, Any], attack_types: List[str]) -> None:
    """Read the locked JSON breakdown only for requests with categories."""
    today = datetime.now(timezone.utc).date()
    field = {"BLOCK": "blocked", "MONITOR": "monitored", "ALLOW": "allowed"}[result["verdict"]]
    params = dict(day=today, allowed=0, monitored=0, blocked=0)
    params[field] = 1
    if not attack_types:
        db.session.execute(_COUNTS, params)
    else:
        previous = db.session.execute(_COUNTS_AND_CATEGORIES, params).scalar_one()
        breakdown = json.loads(previous or "{}")
        for category in attack_types:
            breakdown[category] = breakdown.get(category, 0) + 1
        db.session.execute(db.update(StatsDaily).where(StatsDaily.date == today)
                           .values(attack_breakdown=json.dumps(breakdown)))


def db_block_ip(ip, reason="manual", ttl_minutes=None, auto=False):
    now = datetime.now(timezone.utc)
    expires = None if ttl_minutes is None else now + timedelta(minutes=ttl_minutes)
    values = dict(reason=reason, blocked_at=now, expires_at=expires, auto_block=auto)
    # An automated decision must never shorten or replace a manual block.
    statement = _insert(BlockedIP).values(ip=ip, **values).on_conflict_do_update(
        index_elements=["ip"], set_=values,
        where=BlockedIP.auto_block.is_(True) if auto else None,
    )
    db.session.execute(statement)
    db.session.commit()


def db_unblock_ip(ip):
    result = db.session.execute(db.delete(BlockedIP).where(BlockedIP.ip == ip))
    db.session.commit()
    return result.rowcount > 0


def _active():
    return BlockedIP.query.filter(db.or_(BlockedIP.expires_at.is_(None),
                                         BlockedIP.expires_at > datetime.now(timezone.utc)))


def db_check_ip(ip):
    row = db.session.execute(_IP_STATUS, {"address": ip, "now": datetime.now(timezone.utc)}).first()
    return {"ip": ip, "is_blocked": row is not None, "reason": row.reason if row else None}


def db_get_blocked_ips():
    return [row.to_dict() for row in _active().all()]


def get_recent_logs(limit: int = 100, verdict: Optional[str] = None) -> List[Dict]:
    """Return the most recent request logs, optionally filtered by verdict."""
    query = RequestLog.query.order_by(RequestLog.timestamp.desc(), RequestLog.id.desc())
    if verdict:
        query = query.filter_by(verdict=verdict.upper())
    return [row.to_dict() for row in query.limit(limit)]


def get_stats_last_n_days(n: int = 7) -> List[Dict]:
    since = datetime.now(timezone.utc).date() - timedelta(days=n - 1)
    query = StatsDaily.query.filter(StatsDaily.date >= since).order_by(StatsDaily.date.asc())
    return [r.to_dict() for r in query]


def get_top_attacking_ips(limit: int = 10) -> List[Dict]:
    rows = (db.session.query(RequestLog.ip, db.func.count(RequestLog.id).label("count"))
            .filter(RequestLog.verdict == "BLOCK")
            .group_by(RequestLog.ip).order_by(db.func.count(RequestLog.id).desc()).limit(limit))
    return [{"ip": r.ip, "blocked_requests": r.count} for r in rows]
