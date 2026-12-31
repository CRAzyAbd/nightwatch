"""Opt-in app policy journal. Route selection is fixed by the deployment."""
import json
import os
import re
from datetime import datetime, timezone
from functools import lru_cache

from flask import current_app, g, jsonify, request
from sqlalchemy.exc import IntegrityError

from api.audit import record
from core import profile
from core.deployment import valid_name
from storage.db import db


class Revision(db.Model):
    __tablename__ = "policy_versions"
    id = db.Column(db.Integer, primary_key=True)
    application = db.Column(db.String(48), nullable=False)
    version = db.Column(db.Integer, nullable=False)
    author = db.Column(db.String(128), nullable=False)
    created = db.Column(db.DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))
    mode = db.Column(db.String(16), nullable=False)
    document = db.Column(db.Text, nullable=False)
    __table_args__ = (db.UniqueConstraint("application", "version"),)


def configure(app):
    name = os.getenv("POLICY_APP", "")
    if name and (not valid_name(name) or os.getenv("ROUTE_PROFILE")):
        raise RuntimeError("Use one lowercase application slug without a file profile")
    from core.regex_rules import RULES
    configured = os.getenv("AUTO_ESCALATE_RULES", "")
    selected = set(configured.split(",")) if configured else set()
    if selected and (not name or not selected <= {rule.id for rule in RULES}):
        raise ValueError("AUTO_ESCALATE_RULES requires POLICY_APP and known comma-separated rule IDs")
    app.config["AUTO_ESCALATE_RULES"] = selected
    app.config["POLICY_APP"] = name
    app.config["POLICY_ALLOW_BLOCKS"] = os.getenv("POLICY_ALLOW_BLOCKS") == "1"


def revisions():
    return Revision.query.filter_by(application=current_app.config["POLICY_APP"]).order_by(Revision.version.desc())


@lru_cache(maxsize=8)
def decode(raw):
    return profile.parse(raw) if raw else None


_LATEST = (db.select(Revision.version, Revision.mode, Revision.document)
           .where(Revision.application == db.bindparam("app_name"))
           .order_by(Revision.version.desc()).limit(1))


def active():
    g.policy_revision = 0
    if not current_app.config["POLICY_APP"]:
        return profile.configured()
    row = db.session.execute(_LATEST, {"app_name": current_app.config["POLICY_APP"]}).first()
    if not row:
        return None, "monitor"
    if row.mode not in allowed():
        # Never silently switch an existing blocking policy to monitor.
        from werkzeug.exceptions import ServiceUnavailable
        raise ServiceUnavailable("Policy mode is disabled on this replica")
    g.policy_revision = row.version
    return decode(row.document), row.mode


def allowed():
    return profile.MODES if current_app.config["POLICY_ALLOW_BLOCKS"] else ("monitor",)


def candidate(raw):
    if not isinstance(raw, str) or len(raw.encode()) > 65536:
        raise ValueError
    routes = profile.parse(raw)
    for key, spec in routes.items():
        if profile.CLOSED.fullmatch(key):
            continue  # Validated with its child routes by profile.parse.
        if (len(key) > 2048 or not re.fullmatch(r"@?(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS) /[^\s?#]*", key)
                or ("{id}" in key and not key.startswith("@"))
                or any(not re.fullmatch(r"(form|query)\..+", field) for field in spec["limits"])):
            raise ValueError
    return json.dumps(routes, sort_keys=True, separators=(",", ":"))


def manage():
    app = current_app.config["POLICY_APP"]
    if not app:
        return jsonify(enabled=False) if request.method in ("GET", "HEAD") else (jsonify(error="Disabled"), 403)
    latest = revisions().first()
    version = latest.version if latest else 0
    if request.method in ("GET", "HEAD"):
        try:
            selected = int(request.args.get("version", version))
        except ValueError:
            return jsonify(error="Invalid version"), 400
        row = revisions().filter_by(version=selected).first() if 0 < selected <= version else None
        if selected and not row:
            return jsonify(error="Unknown version"), 404
        history = revisions().with_entities(Revision.version, Revision.author, Revision.created, Revision.mode)
        return jsonify(enabled=True, application=app, version=version, selected=selected,
                       modes=allowed(), mode=row.mode if row else "monitor",
                       routes=decode(row.document) if row else None,
                       history=[dict(version=r.version, author=r.author, mode=r.mode,
                                     created=r.created.replace(tzinfo=timezone.utc).isoformat())
                                for r in history.filter(Revision.version <= version).limit(50)])
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or type(data.get("base")) is not int:
        return jsonify(error="Missing base revision"), 400
    if data["base"] != version:
        return jsonify(error="Policy changed. Reload before reviewing again."), 409
    try:
        if set(data) == {"base", "restore"} and type(data["restore"]) is int:
            source = data["restore"]
            if not 0 <= source < version:
                raise ValueError
            old = revisions().filter_by(version=source).first() if source else None
            if source and not old:
                raise ValueError
            raw, mode = (old.document, old.mode) if old else ("", "monitor")
        elif set(data) == {"base", "document", "mode"}:
            raw, mode = candidate(data["document"]), data["mode"]
        else:
            raise ValueError
        if mode not in allowed():
            raise ValueError
    except (ValueError, RecursionError):
        return jsonify(error="Check route JSON, mode and version. Maximum profile size is 64 KiB."), 400
    if request.args.get("preview") == "1":
        before = (decode(latest.document) if latest else None) or {}
        after = decode(raw) or {}
        changes = [dict(route=key, before=before.get(key), after=after.get(key))
                   for key in sorted(before.keys() | after.keys()) if before.get(key) != after.get(key)]
        return jsonify(changes=changes, mode=mode, count=len(after))
    db.session.add(Revision(application=app, version=version + 1, author=g.current_user,
                            mode=mode, document=raw))
    record(201, commit=False)
    try:
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        return jsonify(error="Concurrent update. Reload before reviewing again."), 409
    return jsonify(version=version + 1), 201
