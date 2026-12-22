"""App-scoped engine block investigations. Labels never change a live decision."""
from collections import Counter, defaultdict
from datetime import timezone

from flask import current_app, g, jsonify, request
from sqlalchemy.exc import IntegrityError

from api.audit import record
from storage.db import db, RequestLog, ReviewCase, Feedback

LABELS = ("benign", "malicious", "uncertain")
WINDOW = 200


def cases():
    return ReviewCase.query.filter_by(application=current_app.config["POLICY_APP"])


def recent(before=None):
    query = cases().join(RequestLog, ReviewCase.id == RequestLog.id).add_entity(RequestLog)
    if before:
        query = query.filter(ReviewCase.id < before)
    batch = query.order_by(ReviewCase.id.desc()).limit(WINDOW + 1).all()
    rows = batch[:WINDOW]
    ids = [case.id for case, _ in rows]
    newest = (db.session.query(Feedback.case_id, db.func.max(Feedback.version).label("last"))
              .filter(Feedback.case_id.in_(ids)).group_by(Feedback.case_id).subquery())
    notes = {f.case_id: f for f in Feedback.query.join(
        newest, (Feedback.case_id == newest.c.case_id) & (Feedback.version == newest.c.last))}
    items = []
    for case, log in rows:
        note = notes.get(case.id)
        data = log.to_dict()
        items.append(dict(id=case.id, timestamp=data["timestamp"], method=log.method, path=log.url,
                          revision=case.revision, rules=data["rules_fired"],
                          shadow=data["shadow_verdict"] == "BLOCK",
                          label=note.label if note else "pending", version=note.version if note else 0,
                          reviewer=note.actor if note else None))
    return items, ids[-1] if len(batch) > WINDOW else None


def list_cases():
    before = request.args.get("before", type=int)
    if "before" in request.args and (not before or not 0 < before < 2**31):
        return jsonify(error="Invalid cursor"), 400
    rows, cursor = recent(before)
    groups = defaultdict(Counter)
    for row in rows:
        for rule in set(row["rules"]):
            groups[rule][row["label"]] += 1
    return jsonify(application=current_app.config["POLICY_APP"], items=rows, before=cursor,
                   rules=groups, labels=Counter(r["label"] for r in rows))


def label_case(case_id):
    data = request.get_json(silent=True)
    if (not isinstance(data, dict) or set(data) != {"base", "label"} or data["label"] not in LABELS
            or type(data["base"]) is not int or data["base"] < 0):
        return jsonify(error="Supply a valid label and base version"), 400
    if case_id >= 2**31 or cases().filter_by(id=case_id).first() is None:
        return jsonify(error="Unknown case"), 404
    latest = Feedback.query.filter_by(case_id=case_id).order_by(Feedback.version.desc()).first()
    if (latest.version if latest else 0) != data["base"]:
        return jsonify(error="This review changed. Reload before labelling."), 409
    note = Feedback(case_id=case_id, version=data["base"] + 1, label=data["label"], actor=g.current_user)
    db.session.add(note)
    record(201, commit=False)
    try:
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        return jsonify(error="Concurrent review. Reload before labelling."), 409
    return jsonify(version=note.version, label=note.label,
                   reviewed=note.created.replace(tzinfo=timezone.utc).isoformat()), 201
