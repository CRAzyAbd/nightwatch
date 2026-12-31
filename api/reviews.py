"""App-scoped engine block investigations. Labels never change a live decision."""
import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

from flask import current_app, g, jsonify, request
from sqlalchemy.exc import IntegrityError

from api import policies, workflow
from core.alerts import group_page, incidents
from core.regex_rules import RULES
from api.audit import record
from api.operations import FEEDBACK
from storage.db import db, RequestLog, ReviewCase, Feedback

RULE_DESCRIPTIONS = {r.id: r.description for r in RULES}
LABELS = ("benign", "malicious", "uncertain")
WINDOW = 200


def cases():
    return ReviewCase.query.filter_by(application=current_app.config["POLICY_APP"])


def recent(before=None, day=None, rule=None, revision=None, state=None, *, sources=None):
    query = cases().join(RequestLog, ReviewCase.id == RequestLog.id).add_entity(RequestLog)
    if state:
        query = workflow.filter_state(query, state)
    if rule:
        # JSON text stores a list of uppercase IDs. Quote the token and escape
        # SQL wildcard characters (notably underscores in profile rules).
        query = query.filter(RequestLog.rules_fired.contains(f'"{rule}"', autoescape=True))
    if revision is not None:
        query = query.filter(ReviewCase.revision == revision)
    if day:
        query = query.filter(RequestLog.timestamp >= day, RequestLog.timestamp < day + timedelta(days=1))
    if before:
        query = query.filter(ReviewCase.id < before)
    batch = query.order_by(ReviewCase.id.desc()).limit(WINDOW + 1).all()
    rows = batch[:WINDOW]
    ids = [case.id for case, _ in rows]
    newest = (db.session.query(Feedback.case_id, db.func.max(Feedback.version).label("last"))
              .filter(Feedback.case_id.in_(ids)).group_by(Feedback.case_id).subquery())
    notes = {f.case_id: f for f in Feedback.query.join(
        newest, (Feedback.case_id == newest.c.case_id) & (Feedback.version == newest.c.last))}
    ownership = workflow.latest(ids)
    items = []
    for case, log in rows:
        if sources is not None:
            sources[case.id] = log.ip
        note = notes.get(case.id)
        data = log.to_dict()
        items.append(dict(id=case.id, workflow=workflow.describe(ownership.get(case.id)),
                          timestamp=data["timestamp"], method=log.method, path=log.url,
                          revision=case.revision, rules=data["rules_fired"],
                          risk=log.risk_score, regex_score=log.regex_score, model_score=log.ml_score,
                          guidance=[dict(rule=rule, note=GUIDANCE.get(rule) or RULE_DESCRIPTIONS[rule])
                                    for rule in data["rules_fired"] if rule in GUIDANCE or rule in RULE_DESCRIPTIONS],
                          shadow=data["shadow_verdict"] == "BLOCK",
                          label=note.label if note else "pending", version=note.version if note else 0,
                          reviewer=note.actor if note else None))
    return items, ids[-1] if len(batch) > WINDOW else None


def list_cases():
    before = request.args.get("before", type=int)
    if "before" in request.args and (not before or not 0 < before < 2**31):
        return jsonify(error="Invalid cursor"), 400
    day = None
    if "day" in request.args:
        try:
            day = datetime.strptime(request.args["day"], "%Y-%m-%d")
        except ValueError:
            return jsonify(error="Invalid UTC day"), 400
        age = (datetime.now(timezone.utc).date() - day.date()).days
        if not 0 <= age < 30:
            return jsonify(error="Choose one of the last 30 UTC days"), 400
    rule = request.args.get("rule")
    if rule is not None and (len(request.args.getlist("rule")) != 1 or
                             not re.fullmatch(r"[A-Z][A-Z0-9_-]{0,63}", rule)):
        return jsonify(error="Invalid rule ID"), 400
    revision = request.args.get("revision")
    if revision is not None:
        if (len(request.args.getlist("revision")) != 1 or
                not re.fullmatch(r"0|[1-9][0-9]{0,9}", revision) or int(revision) >= 2**31):
            return jsonify(error="Invalid policy revision"), 400
        revision = int(revision)
    state = request.args.get("state")
    if state is not None and (len(request.args.getlist("state")) != 1 or
                              state not in ("open", "assigned", "mine", "escalated", "resolved")):
        return jsonify(error="Invalid workflow state"), 400
    grouping = request.args.getlist("group")
    if grouping not in ([], ["5m"], ["incidents"]):
        return jsonify(error="Choose group=5m, group=incidents or omit group"), 400
    sources = {} if grouping == ["incidents"] else None
    rows, cursor = recent(before, day, rule, revision, state, sources=sources)
    extra = {}
    if grouping:
        extra["grouping"] = incidents(rows, sources) if sources is not None else group_page(rows)
    groups = defaultdict(Counter)
    for row in rows:
        for rule in set(row["rules"]):
            groups[rule][row["label"]] += 1
    return jsonify(application=current_app.config["POLICY_APP"], items=rows, before=cursor,
                   rules=groups, labels=Counter(r["label"] for r in rows), **extra)


GUIDANCE = {
    "PROFILE_READ_ONLY": "Confirm this exact resource accepts writes before changing its read-only policy.",
    "PROFILE_UNLISTED": "Verify the route against the closed API inventory and supported client versions.",
    "PROFILE_FIELD": "Compare the approved query and form fields with the application schema. Test any new field in shadow.",
    "PROFILE_ROUTE": "Check the route inventory and method with the application owner before drafting a new contract.",
    "PROFILE_QUERY_CONTEXT": "Verify which public route selector must accompany this query field.",
    "PROFILE_TYPE": "Check whether this field really requires decimal input on every supported client.",
    "PROFILE_MULTIPLICITY": "Compare repeated keys with documented array fields and retest the allowed count.",
    "PROFILE_FORM_REQUIRED": "Verify that every supported form sends the required key, including alternate clients.",
    "PROFILE_JSON_REQUIRED": "Review required fields for partial updates before testing a schema change.",
    "PROFILE_JSON_TYPE": "Compare JSON types across supported versions of the client.",
    "PROFILE_JSON_CONDITION": "Verify the selected option requires the dependent field across supported clients.",
    "PROFILE_JSON_ENUM": "Check supported public options for the deployed application version.",
    "PROFILE_JSON_LENGTH": "Confirm both decoded character limits against the published API and supported clients.",
    "PROFILE_JSON_RANGE": "Verify the field requires an integer and confirm both bounds with the application owner.",
    "PROFILE_JSON_FIELD": "Check the payload schema for a newly supported property.",
    "NW-SQL-003": "Review the matched punctuation against a minimized editor fixture. Keep independent SQL checks enabled.",
}


def recommendations():
    application = current_app.config["POLICY_APP"]
    if not application:
        return jsonify(application="", revision=0, considered=0, suggestions=[])
    current = policies.revisions().first()
    revision = current.version if current else 0
    # Evaluate the latest label across the retained revision before pagination.
    # A single statement keeps the contrary-label check and examples consistent.
    latest = (db.select(Feedback.label).where(Feedback.case_id == ReviewCase.id)
              .order_by(Feedback.version.desc()).limit(1).correlate(ReviewCase).scalar_subquery())
    clear = db.func.min(db.case((latest == "benign", 1), else_=0)).over(
        partition_by=(RequestLog.method, RequestLog.url))
    rows = (cases().join(RequestLog, ReviewCase.id == RequestLog.id)
            .filter(ReviewCase.revision == revision, RequestLog.verdict == "MONITOR",
                    RequestLog.rules_fired.contains('"@shadow:BLOCK"'))
            .with_entities(RequestLog, clear.label("clear"))
            .order_by(ReviewCase.id.desc()).limit(WINDOW).all())
    groups = defaultdict(Counter)
    held = set()
    for log, eligible in rows:
        route = log.method, log.url
        if not eligible:
            held.add(route)
            continue
        groups[route].update(set(log.to_dict()["rules_fired"]))
    suggestions = []
    for (method, path), supported in groups.items():
        for rule, count in supported.items():
            if count >= 3:
                suggestions.append(dict(method=method, path=path, rule=rule, cases=count,
                    advice=GUIDANCE.get(rule, "Reproduce the match with reviewed benign fixtures and verify recall before changing this rule.")))
    suggestions.sort(key=lambda x: (-x["cases"], x["rule"], x["method"], x["path"]))
    return jsonify(application=application, revision=revision, considered=len(rows), held_routes=len(held),
                   suggestions=suggestions[:20])


def grouped(start, end, dimension):
    selected = (cases().join(RequestLog, ReviewCase.id == RequestLog.id)
                .filter(RequestLog.timestamp >= start, RequestLog.timestamp < end)
                .with_entities(ReviewCase.id, dimension.label("bucket"), RequestLog.verdict).subquery())
    latest = (db.session.query(Feedback.case_id, db.func.max(Feedback.version).label("last"))
              .join(selected, selected.c.id == Feedback.case_id)
              .group_by(Feedback.case_id).subquery())
    counts = (db.session.query(selected.c.bucket, selected.c.verdict, Feedback.label, db.func.count())
              .select_from(selected).outerjoin(latest, selected.c.id == latest.c.case_id)
              .outerjoin(Feedback, (Feedback.case_id == latest.c.case_id) & (Feedback.version == latest.c.last))
              .group_by(selected.c.bucket, selected.c.verdict, Feedback.label)
              .order_by(selected.c.bucket, selected.c.verdict, Feedback.label))
    return counts


def history():
    days = request.args.get("days", "7")
    if days not in ("7", "30"):
        return jsonify(error="Choose 7 or 30 days"), 400
    end = datetime.now(timezone.utc)
    start = end.replace(hour=0, minute=0, second=0, microsecond=0) - timedelta(days=int(days) - 1)
    buckets = {}
    for i in range(int(days)):
        day = (start + timedelta(days=i)).date().isoformat()
        buckets[day] = dict(day=day, blocked=0, would_block=0, pending=0, benign=0, malicious=0, uncertain=0)
    for day, verdict, label, count in grouped(start, end, db.func.date(RequestLog.timestamp)):
        item = buckets[str(day)]
        item["blocked" if verdict == "BLOCK" else "would_block"] += count
        item[label or "pending"] += count
    return jsonify(application=current_app.config["POLICY_APP"], days=list(buckets.values()))


def incident():
    """Aggregate current dispositions by revision without exporting request identifiers."""
    end = datetime.now(timezone.utc)
    start = end - timedelta(hours=24)
    counts = grouped(start, end, ReviewCase.revision)
    rows = [dict(revision=rev, decision="blocked" if verdict == "BLOCK" else "would_block",
                 label=label or "pending", count=count) for rev, verdict, label, count in counts]
    pending = workflow.pending_count()
    record(200)
    response = jsonify(active_escalations=pending, application=current_app.config["POLICY_APP"], start=start.isoformat(),
                       end=end.isoformat(), engine_cases=sum(r["count"] for r in rows), groups=rows)
    response.headers["Content-Disposition"] = "attachment; filename=nightwatch-incident.json"
    return response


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
    FEEDBACK.labels(note.label).inc()
    return jsonify(version=note.version, label=note.label,
                   reviewed=note.created.replace(tzinfo=timezone.utc).isoformat()), 201
