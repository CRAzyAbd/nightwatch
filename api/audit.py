"""Record selected operator events using server-controlled fields only."""
from datetime import datetime, timezone

from flask import g, request
from storage.db import db


class AuditEvent(db.Model):
    __tablename__ = "operator_events"
    id = db.Column(db.Integer, primary_key=True)
    occurred = db.Column(db.DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))
    action = db.Column(db.String(64), nullable=False)
    actor = db.Column(db.String(128), nullable=False)
    role = db.Column(db.String(16), nullable=False)
    status = db.Column(db.Integer, nullable=False)
    target = db.Column(db.String(45))

    def public(self):
        return {"id": self.id, "timestamp": self.occurred.replace(tzinfo=timezone.utc).isoformat(),
                "actor": self.actor, "role": self.role, "action": self.action,
                "status": self.status, "target_ip": self.target}


def record(status, target=None, *, commit=True):
    actor = getattr(g, "current_user", "anonymous")
    role = getattr(g, "token_payload", {}).get("role", "anonymous")
    db.session.add(AuditEvent(actor=actor[:128], role=role, action=request.endpoint,
                              status=status, target=target))
    if commit:
        db.session.commit()


def install(app):
    @app.after_request
    def audit(response):
        status = response.status_code
        if request.method == "OPTIONS" or status >= 500:
            return response
        if request.endpoint in {"auth.sso_complete", "auth.login", "auth.logout", "auth.refresh"} or (
                request.blueprint == "api" and status in (401, 403)):
            record(status)
        return response
