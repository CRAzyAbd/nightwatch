"""Bounded presentation groups over a single authorized page of events."""
from datetime import datetime, timedelta

SPAN = timedelta(minutes=5)


def case_key(row):
    # Reviewed and assigned work stays visible independently. A truncated path
    # cannot reliably distinguish two different routes.
    if (row["label"] != "pending" or row["workflow"]["state"] != "open"
            or row["workflow"]["version"] or not row["rules"] or len(row["path"]) >= 500):
        return None
    return (row["revision"], row["method"], row["path"], row["shadow"],
            tuple(sorted(set(row["rules"]))))


def group_page(rows, key=case_key):
    """Partition newest first, without extending the window as new members join."""
    groups, active = [], {}
    for row in sorted(rows, key=lambda r: (datetime.fromisoformat(r["timestamp"]), r["id"]), reverse=True):
        signature = key(row)
        timestamp = datetime.fromisoformat(row["timestamp"])
        previous = active.get(signature) if signature is not None else None
        if not previous or previous[0] - timestamp >= SPAN:
            group = dict(ids=[], newest=row["timestamp"])
            groups.append(group)
            if signature is not None:
                active[signature] = timestamp, group
        else:
            group = previous[1]
        group["ids"].append(row["id"])
        group["oldest"] = row["timestamp"]
    return dict(seconds=int(SPAN.total_seconds()), rows=len(groups),
                collapsed=len(rows)-len(groups), groups=groups)


def advisory_key(row):
    """Keep different sources, score levels and shadow decisions visible."""
    if not row["ml_review"] or not row["url"] or len(row["url"]) >= 500:
        return None
    return (row["ip"], row["method"], row["url"], row["verdict"], row["shadow_verdict"],
            row["ml_score"], row["ml_agreement"], row["risk_score"])


def advisories(logs):
    return group_page([row for row in logs if row["ml_review"]], advisory_key)


def incidents(rows, sources):
    """Correlate untouched cases across routes within this authorized page only."""
    from ipaddress import ip_address

    def signature(row):
        if case_key(row) is None or not row["path"]:
            return None
        try:
            source = ip_address(sources.get(row["id"]))
        except ValueError:
            return None
        if source.is_unspecified:
            return None
        return source, row["revision"], row["shadow"], tuple(sorted(set(row["rules"])))

    initial = group_page(rows, signature)
    by_id = {row["id"]: row for row in rows}
    groups = []
    for group in initial["groups"]:
        members = [by_id[i] for i in group["ids"]]
        routes = {(r["method"], r["path"]) for r in members}
        if len(members) >= 3 and len(routes) >= 2:
            groups.append(dict(group, routes=len(routes)))
        else:
            groups.extend(dict(ids=[r["id"]], newest=r["timestamp"], oldest=r["timestamp"])
                          for r in members)
    groups.sort(key=lambda g: (datetime.fromisoformat(g["newest"]), g["ids"][0]), reverse=True)
    return dict(seconds=initial["seconds"], rows=len(groups), collapsed=len(rows)-len(groups),
                incidents=sum("routes" in group for group in groups), groups=groups)
