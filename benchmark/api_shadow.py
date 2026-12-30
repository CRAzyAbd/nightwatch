"""Offline crAPI sensitivity study. No requests, field values or profiles are exported."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
from unittest.mock import patch

from benchmark import api_coverage, public_apps
from core import contracts, engine, profile
from core.repeats import RepeatWindow


def fit(training, routes, padding):
    # Only the synthetic testbed account field, never credentials. This intentionally
    # tests how brittle the lab distribution is. Do not install these ranges.
    limits = api_coverage.burst_limits(training, routes)
    lengths = defaultdict(list)
    for _, key, _ in training:
        route = key[0] + " " + key[1].partition("?")[0]
        fields = routes.get(route, {}).get("json", {}).get("fields", {})
        if fields.get("email") == ["string"]:
            item = contracts.payload(public_apps.request(key))
            if item and isinstance(item.get("email"), str):
                lengths[route].append(len(item["email"]))
    result = {key: dict(spec) for key, spec in routes.items()}
    for route, limit in limits.items():
        result[route]["shadow_burst_limit"] = limit
    for route, sizes in lengths.items():
        if len(sizes) >= 50:
            margin = int(max(sizes) * padding)
            result[route]["shadow_string_lengths"] = {
                "email": [max(0, min(sizes) - margin), max(sizes) + margin]}
    return profile.parse(json.dumps(result))


def replay(events, routes, workers):
    """Simulate chronological round-robin dispatch through real worker-local windows."""
    windows = [RepeatWindow(300, seconds=1) for _ in range(workers)]
    counts = {label: Counter(block=0, burst_only=0, length_only=0, both=0, neither=0)
              for label in ("benign", "malicious")}
    start = min(t for t, _, _ in events)
    with (patch.multiple(engine, ML_AVAILABLE=False, DRIFT_AVAILABLE=False),
          patch("core.repeats.monotonic", new=lambda: now)):
        for i, (stamp, key, label) in enumerate(sorted(events, key=lambda row: row[0])):
            now = (stamp - start).total_seconds()
            req = public_apps.request(key)
            if engine.analyze(req, route_policy=(routes, "known_routes"))["blocked"]:
                counts[label]["block"] += 1
                continue
            spec = routes.get(key[0] + " " + key[1].partition("?")[0], {})
            limit = spec.get("shadow_burst_limit")
            burst = limit and windows[i % workers].observe(1, *key, limit=limit)
            length = profile.shadow_length_review(spec, req)
            bucket = ("both" if length else "burst_only") if burst else ("length_only" if length else "neither")
            counts[label][bucket] += 1
    return counts


def evaluate(folder, split):
    training, events, routes = api_coverage.sample(folder, split)
    candidate = fit(training, routes, .25)
    return dict(events=len(events), training=len(training),
                length_routes=sum("shadow_string_lengths" in spec for spec in candidate.values()),
                workers={str(n): replay(events, candidate, n) for n in (1, 2, 4, 8)},
                wider_margin=replay(events, fit(training, routes, .50), 1))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    args = parser.parse_args()
    print(json.dumps({s: evaluate(args.folder, s) for s in ("development", "test", "combined")},
                     indent=2, sort_keys=True))
