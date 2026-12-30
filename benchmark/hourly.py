"""Draft hourly repeat limits from reviewed daily aggregates. No live writes."""
import argparse
from collections import defaultdict
from datetime import date
import json
from pathlib import Path
from statistics import median_low

from core import profile
from core.contracts import unique_object
from core.deployment import valid_name


def draft(routes, application, rows):
    if not valid_name(application):
        raise ValueError("Invalid application")
    history = defaultdict(dict)
    for row in rows:
        if (not isinstance(row, dict) or set(row) != {"application", "route", "day", "hour", "peak", "label"}
                or row["application"] != application or row["label"] != "benign"):
            raise ValueError("Expected reviewed benign aggregates for one application")
        route, hour, peak = row["route"], row["hour"], row["peak"]
        if (not isinstance(route, str) or "shadow_burst_limit" not in routes.get(route, {})
                or type(hour) is not int or not 0 <= hour <= 23 or type(peak) is not int or peak < 1
                or not isinstance(row["day"], str)):
            raise ValueError("Invalid exact route or aggregate")
        day = date.fromisoformat(row["day"])
        samples = history[route, hour]
        if day in samples:
            raise ValueError("Duplicate route and UTC hour")
        samples[day] = peak
    changes = {}
    for (route, hour), samples in history.items():
        if len(samples) < 7:
            continue
        peaks = [samples[d] for d in sorted(samples)[-28:]]
        center = median_low(peaks)
        spread = median_low([abs(n - center) for n in peaks])
        proposed = max(3, center + 3 * spread)
        if proposed <= 300:
            changes.setdefault(route, {})[f"{hour:02}"] = proposed
    return changes


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("application")
    parser.add_argument("profile", type=Path)
    parser.add_argument("history", type=Path)
    args = parser.parse_args()
    with args.history.open(encoding="utf-8") as stream:
        result = draft(profile.load(args.profile), args.application,
                       (json.loads(line, object_pairs_hook=unique_object) for line in stream))
    print(json.dumps(result, sort_keys=True, indent=2))
