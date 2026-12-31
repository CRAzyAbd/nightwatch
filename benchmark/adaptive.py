"""Evaluate rolling hourly shadow limits on earlier reviewed days only."""
import argparse
from collections import Counter
from datetime import date, timedelta
import json
from pathlib import Path

from benchmark.hourly import observations, robust_limit
from core import profile
from core.contracts import unique_object, invalid_constant


def limit_for(samples, day, fixed):
    values = []
    for age in range(1, 29):
        if day.toordinal() <= age:
            break
        pair = samples.get(day - timedelta(days=age))
        if pair and pair[1] == "benign":
            if not values and age > 7:
                return None
            values.append(pair[0])
    if len(values) < 7:
        return None
    proposed = robust_limit(values)
    # Cap changes relative to the reviewed policy, never yesterday's suggestion.
    step = max(1, fixed // 4)
    return max(3, fixed-step, min(300, fixed+step, proposed))


def evaluate(routes, application, rows, as_of):
    history = observations(routes, application, rows, labels=("benign", "malicious"))
    totals = Counter()
    suggestions = {}
    for (route, hour), samples in history.items():
        if max(samples) >= as_of:
            raise ValueError("Only completed UTC days before the prediction date are valid")
        spec = routes[route]
        slot = f"{hour:02}"
        fixed = spec.get("shadow_hourly_limits", {}).get(slot, spec["shadow_burst_limit"])
        proposed = limit_for(samples, as_of, fixed)
        supported = Counter()
        counts = Counter()
        for day, (peak, label) in sorted(samples.items()):
            candidate = limit_for(samples, day, fixed)
            if candidate is None:
                counts["fallback"] += 1
                continue
            if candidate == proposed:
                supported[label] += 1
            counts[label] += 1
            old, new = peak > fixed, peak > candidate
            counts["fixed_" + label] += old
            counts["rolling_" + label] += new
            if old != new:
                counts[("added_" if new else "lost_") + label] += 1
        if (proposed is None or supported["benign"] < 7 or supported["malicious"] < 2
                or counts["added_benign"] or counts["lost_malicious"]
                or not (counts["lost_benign"] or counts["added_malicious"])):
            counts["held_hours"] += 1
        elif proposed != fixed:
            suggestions.setdefault(route, {})[slot] = proposed
        totals.update(counts)
    return dict(as_of=as_of.isoformat(), totals=dict(totals), review_only=suggestions)


def demo():
    start = date(2026, 1, 1)
    spec = {"GET /demo": dict(limits={}, numeric=[], shadow_burst_limit=8)}
    rows = []
    for i in range(42):
        for hour in (9, 17):
            flagged = i in (10, 16, 27, 33, 40)
            normal = 5 if hour == 9 else 9
            peak = (8 if hour == 9 else 12) if flagged else normal
            rows.append(dict(application="demo", route="GET /demo", day=(start+timedelta(days=i)).isoformat(),
                             hour=hour, peak=peak, label="malicious" if flagged else "benign"))
    return evaluate(spec, "demo", rows, start + timedelta(days=42))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--application")
    parser.add_argument("--profile", type=Path)
    parser.add_argument("--history", type=Path)
    parser.add_argument("--as-of", type=date.fromisoformat)
    args = parser.parse_args()
    if all(value is None for value in vars(args).values()):
        report = demo()
    elif all(vars(args).values()):
        with args.history.open(encoding="utf8") as stream:
            report = evaluate(profile.load(args.profile), args.application,
                              (json.loads(line, object_pairs_hook=unique_object, parse_constant=invalid_constant)
                               for line in stream), args.as_of)
    else:
        parser.error("Supply the application, profile, history and as-of date together")
    print(json.dumps(report, sort_keys=True, indent=2))
