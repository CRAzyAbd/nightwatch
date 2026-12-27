"""Application-scoped incident ownership. This module never changes policy or labels."""
from datetime import datetime

from sqlalchemy import literal, tuple_
from sqlalchemy.orm import aliased
from flask import current_app, g, jsonify, request
from sqlalchemy.exc import IntegrityError

from api.audit import record
from storage.db import CaseEvent, Feedback, ReviewCase, db

STATES = {"claim": "assigned", "release": "open", "resolve": "resolved", "reopen": "open",
          "escalate": "escalated", "accept": "assigned"}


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
    elif state == "escalated":
        allowed = ["accept"] if g.token_payload["role"] == "admin" else []
    elif owner == g.current_user:
        allowed = ["release", "resolve", "escalate"]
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


def _pending_escalations():
    """Return only the latest handoff for each retained case in this application."""
    newer = aliased(CaseEvent)
    superseded = (db.select(newer.id).where(newer.case_id == CaseEvent.case_id,
                                            newer.version > CaseEvent.version).exists())
    return (db.select(CaseEvent.id).join(ReviewCase, CaseEvent.case_id == ReviewCase.id)
            .where(ReviewCase.application == current_app.config["POLICY_APP"],
                   CaseEvent.action == "escalate", ~superseded))


def awaiting_acceptance():
    return db.session.execute(_pending_escalations().limit(1)).first() is not None


def pending_count():
    return db.session.scalar(db.select(db.func.count()).select_from(_pending_escalations().subquery()))


def filter_state(query, state):
    # Resolve the latest action per case before limiting the application queue.
    version = (db.select(db.func.max(CaseEvent.version)).where(CaseEvent.case_id == ReviewCase.id)
               .correlate(ReviewCase).scalar_subquery())
    query = query.outerjoin(CaseEvent, (CaseEvent.case_id == ReviewCase.id) & (CaseEvent.version == version))
    if state == "mine":
        return query.filter(CaseEvent.action.in_(("claim", "accept")), CaseEvent.actor == g.current_user)
    matches = CaseEvent.action.in_([action for action, result in STATES.items() if result == state])
    return query.filter((matches | CaseEvent.id.is_(None)) if state == "open" else matches)


PAGE = 25


def timeline(case_id):
    if not visible(case_id):
        return jsonify(error="Unknown case"), 404

    def stream(model, kind, value):
        return db.select(model.created.label("moment"), literal(kind).label("kind"),
                         model.version, model.actor, value.label("value")).where(model.case_id == case_id)

    events = stream(CaseEvent, "workflow", CaseEvent.action).union_all(
        stream(Feedback, "label", Feedback.label)).subquery()
    fields = events.c
    query = db.select(events)
    # A timestamp alone is ambiguous when a correction and claim share a tick.
    if "before" in request.args:
        try:
            raw = request.args["before"]
            if len(raw) > 50 or len(request.args.getlist("before")) != 1:
                raise ValueError
            moment, kind, version = raw.split("|")
            moment = datetime.strptime(moment, "%Y-%m-%dT%H:%M:%S.%f")
            if kind not in ("label", "workflow") or not version.isdecimal() or not 0 < int(version) < 2**31:
                raise ValueError
        except ValueError:
            return jsonify(error="Invalid timeline cursor"), 400
        query = query.where(tuple_(fields.moment, fields.kind, fields.version) < (moment, kind, int(version)))
    rows = db.session.execute(query.order_by(fields.moment.desc(), fields.kind.desc(),
                                              fields.version.desc()).limit(PAGE + 1)).all()
    cursor = None
    if len(rows) > PAGE:
        last = rows[PAGE - 1]
        cursor = f"{last.moment.isoformat(timespec='microseconds')}|{last.kind}|{last.version}"
    return jsonify(items=[dict(timestamp=row.moment.isoformat() + "Z", kind=row.kind, actor=row.actor,
                               version=row.version, value=row.value) for row in rows[:PAGE]], before=cursor)
