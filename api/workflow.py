"""Application-scoped incident ownership. This module never changes policy or labels."""
from flask import current_app, g, jsonify, request
from sqlalchemy.exc import IntegrityError

from api.audit import record
from storage.db import CaseEvent, ReviewCase, db

STATES = {"claim": "assigned", "release": "open", "resolve": "resolved", "reopen": "open"}


def latest(ids):
    if not ids:
        return {}
    newest = (db.session.query(CaseEvent.case_id, db.func.max(CaseEvent.version).label("last"))
              .filter(CaseEvent.case_id.in_(ids)).group_by(CaseEvent.case_id).subquery())
    entries = CaseEvent.query.join(newest, (CaseEvent.case_id == newest.c.case_id) &
                                   (CaseEvent.version == newest.c.last))
    return {entry.case_id: entry for entry in entries}


def describe(entry):
    state = STATES[entry.action] if entry else "open"
    owner = entry.actor if state == "assigned" else None
    if state == "open":
        allowed = ["claim"]
    elif state == "resolved":
        allowed = ["reopen"]
    elif owner == g.current_user:
        allowed = ["release", "resolve"]
    elif g.token_payload["role"] == "admin":
        allowed = ["release"]
    else:
        allowed = []
    return dict(state=state, owner=owner, version=entry.version if entry else 0, actions=allowed)


def visible(case_id):
    return (0 < case_id < 2**31 and ReviewCase.query.filter_by(
        id=case_id, application=current_app.config["POLICY_APP"]).first() is not None)


def change(case_id):
    data = request.get_json(silent=True)
    if (not isinstance(data, dict) or set(data) != {"base", "action"} or
            type(data["base"]) is not int or not 0 <= data["base"] < 2**31 - 1 or
            not isinstance(data["action"], str) or data["action"] not in STATES):
        return jsonify(error="Supply a valid action and workflow version"), 400
    if not visible(case_id):
        return jsonify(error="Unknown case"), 404
    current = describe(latest([case_id]).get(case_id))
    if current["version"] != data["base"]:
        return jsonify(error="Case changed. Refresh the queue."), 409
    if data["action"] not in current["actions"]:
        return jsonify(error="Unavailable case transition"), 403
    entry = CaseEvent(case_id=case_id, version=data["base"] + 1,
                      action=data["action"], actor=g.current_user)
    db.session.add(entry)
    record(201, commit=False)
    try:
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        return jsonify(error="Case changed. Refresh the queue."), 409
    return jsonify(describe(entry)), 201
