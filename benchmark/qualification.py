"""Reconcile independently labelled shadow outcomes and paired timing evidence offline."""
import argparse
from collections import Counter
from datetime import datetime, timezone
import json
import math
from pathlib import Path
import re

from benchmark.readiness import CHECKS, MEASURES, assess, number
from core.contracts import invalid_constant, unique_object
from core.deployment import valid_name

SCOPE = ("application", "policy_revision", "image", "revision")
FIELDS = {*SCOPE, "event_id", "timestamp", "label", "shadow_verdict", "journey", "direct_ms", "proxy_ms"}


def parse(line):
    return json.loads(line, object_pairs_hook=unique_object, parse_constant=invalid_constant)


def utc(value):
    stamp = datetime.fromisoformat(value)
    if stamp.tzinfo is None:
        raise ValueError("Timezone required")
    return stamp.astimezone(timezone.utc)


def qualify(plan, lines, now):
    allowed = {*SCOPE, *CHECKS, *MEASURES, "frozen_at", "verified_at", "critical_journeys"}
    if (not isinstance(plan, dict) or set(plan) != allowed or any(type(plan[k]) is not bool for k in CHECKS)
            or any(not isinstance(plan[k], dict) or set(plan[k]) != (
                {"limit"} if k == "p95_added_ms" else {"observed", "limit"})
                or not all(number(n) for n in plan[k].values()) for k in MEASURES)):
        raise ValueError("Expected scoped metadata, attestations and numeric budgets only")
    scope = {k: plan[k] for k in SCOPE}
    frozen = utc(plan["frozen_at"])
    verified = utc(plan["verified_at"])
    required = plan["critical_journeys"]
    if (not frozen < verified <= now or not valid_name(scope["application"])
            or type(scope["policy_revision"]) is not int or scope["policy_revision"] < 0
            or not re.fullmatch("sha256:[a-f0-9]{64}", scope["image"])
            or not re.fullmatch("[a-f0-9]{40}", scope["revision"])
            or not isinstance(required, list) or not required or not all(valid_name(k) for k in required)
            or len(set(required)) != len(required) or not number(plan["p95_added_ms"]["limit"])):
        raise ValueError("Invalid scope, observation window or budget")
    ids, covered, deltas = set(), set(), []
    counts = Counter(tp=0, fp=0, tn=0, fn=0)
    critical = 0
    first, last = verified, frozen
    for index, line in enumerate(lines, 1):
        try:
            row = parse(line)
            if (not isinstance(row, dict) or set(row) != FIELDS or type(row["policy_revision"]) is not int
                    or any(row[k] != v for k, v in scope.items())
                    or not re.fullmatch("[a-f0-9]{32}", row["event_id"]) or row["event_id"] in ids
                    or row["label"] not in ("benign", "malicious")
                    or row["shadow_verdict"] not in ("BLOCK", "ALLOW", "MONITOR")
                    or not valid_name(row["journey"]) or not number(row["direct_ms"])
                    or not number(row["proxy_ms"])):
                raise ValueError()
            stamp = utc(row["timestamp"])
            if not frozen < stamp <= verified:
                raise ValueError()
        except (TypeError, ValueError, KeyError, RecursionError, OverflowError):
            raise ValueError(f"Invalid or duplicate observation at line {index}") from None
        ids.add(row["event_id"])
        first, last = min(first, stamp), max(last, stamp)
        blocked = row["shadow_verdict"] == "BLOCK"
        if row["label"] == "benign":
            counts["fp" if blocked else "tn"] += 1
            if row["journey"] in required:
                covered.add(row["journey"])
                critical += int(blocked)
        else:
            counts["tp" if blocked else "fn"] += 1
        deltas.append(row["proxy_ms"] - row["direct_ms"])
    if not deltas:
        raise ValueError("No paired observations")
    p95 = sorted(deltas)[math.ceil(.95 * len(deltas)) - 1]
    result = dict(plan, confusion=dict(counts), critical_false_blocks=critical,
                  p95_added_ms=dict(observed=max(0, p95), limit=plan["p95_added_ms"]["limit"]),
                  qualification=dict(samples=len(ids), first=first.isoformat(), last=last.isoformat(),
                                     covered=sorted(covered)))
    if covered != set(required):
        result["critical_journeys_verified"] = False
    return result


def reconciled(evidence, now, hours):
    try:
        record = evidence["qualification"]
        first, last = utc(record["first"]), utc(record["last"])
        required = evidence["critical_journeys"]
        return (utc(evidence["frozen_at"]) < first <= last <= utc(evidence["verified_at"]) <= now
                and (now - first).total_seconds() <= hours * 3600
                and type(record["samples"]) is int and record["samples"] == sum(evidence["confusion"].values())
                and isinstance(required, list) and bool(required) and all(valid_name(k) for k in required)
                and sorted(set(required)) == record["covered"] and len(required) == len(record["covered"]))
    except (KeyError, TypeError, ValueError, OverflowError):
        return False


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plan", type=Path)
    parser.add_argument("observations", type=Path)
    args = parser.parse_args()
    with args.observations.open(encoding="utf-8") as stream:
        evidence = qualify(parse(args.plan.read_text()), stream, datetime.now(timezone.utc))
    report = assess(evidence)
    print(json.dumps(evidence, sort_keys=True, indent=2))
    if report["holds"]:
        raise SystemExit(1)
