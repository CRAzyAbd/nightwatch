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
