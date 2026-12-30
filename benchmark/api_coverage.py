"""Analyze crAPI review opportunities without replaying or exporting requests."""
import argparse
from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta
import json
from pathlib import Path
from unittest.mock import patch

from benchmark import api_inventory, public_apps
from core import engine

WINDOW = timedelta(minutes=1)


def frequencies(events, window=WINDOW):
    """Count identical visible inputs in (now - 60 seconds, now], including this row."""
    seen = defaultdict(deque)
    for stamp, key, label in sorted(events, key=lambda item: item[0]):
        q = seen[key]
        while q and q[0] <= stamp - window:
            q.popleft()
        q.append(stamp)
        yield key, label, len(q)


def assess(events, peak, blocked):
    # The other label is used only for retrospective attribution.
    support = defaultdict(set)
    for _, key, label in events:
        support[key].add(label)
    decisions, missed, repeated = Counter(), Counter(), set()
    for key, label, count in frequencies(events):
        if blocked(key):
            decision = "blocked"
        elif count > peak:
            decision = "review"
            repeated.add(key)
        else:
            decision = "forward"
        decisions[label, decision] += 1
        if label == "malicious" and decision != "blocked":
            missed["conflicting" if len(support[key]) > 1 else "unambiguous"] += 1
    return dict(peak=peak, repeated_inputs=len(repeated), conflicting_inputs=sum(
        len(labels) > 1 for labels in support.values()), positive_misses=dict(missed),
        decisions={label: {k: decisions[label, k] for k in ("blocked", "review", "forward")}
                   for label in ("benign", "malicious")})


def burst_limits(training, routes):
    window = timedelta(seconds=1)
    limits = Counter()
    for key, label, count in frequencies(training, window):
        if label != "benign":
            raise ValueError("Unexpected label in reference history")
        route = key[0] + " " + key[1].partition("?")[0]
        if route in routes:
            limits[route] = max(3, count, limits[route])
    return {route: limit for route, limit in limits.items() if limit <= 300}


def route_bursts(training, events, routes):
    """Fit exact-route peaks on benign history only. Score in timestamp order."""
    window = timedelta(seconds=1)
    limits = burst_limits(training, routes)
    eligible, counts = [], Counter(benign_reviews=0, malicious_reviews=0, benign_blocked=0)
    for stamp, key, label in events:
        route = key[0] + " " + key[1].partition("?")[0]
        if engine.analyze(public_apps.request(key), route_policy=(routes, "known_routes"))["blocked"]:
            counts[label + "_blocked"] += 1
        elif route in limits:
            eligible.append((stamp, key, label))
    for key, label, count in frequencies(eligible, window):
        route = key[0] + " " + key[1].partition("?")[0]
        if count > limits[route]:
            counts[label + "_reviews"] += 1
    return dict(events=len(events), routes=len(limits), counts=counts)


def sample(folder, split):
    training, events = [], []
    for app, stage, label, (stamp, key) in public_apps.lab_rows(
            folder / "testbed_corpus.tar.gz", "test" if split == "combined" else split, timed=True):
        if app != "crapi":
            continue
        if stage == "fit" and label != "benign":
            raise ValueError("Expected benign history")
        target = training if stage == "fit" else events
        target.append((datetime.fromisoformat(stamp), key, label))
    if split == "combined":
        # The non-development branch above selects test rows. Include all
        # partitions to check sensitivity to traffic omitted by the split.
        events.extend(training)
        events.extend((datetime.fromisoformat(stamp), key, label)
                      for app, stage, label, (stamp, key) in public_apps.lab_rows(
                          folder / "testbed_corpus.tar.gz", "development", timed=True)
                      if app == "crapi" and stage == "score")
    _, routes = api_inventory.inventories([public_apps.request(key) for _, key, _ in training])
    return training, events, routes


def evaluate(folder, split, *, bursts=False):
    training, events, routes = sample(folder, split)
    peak = max(n for _, _, n in frequencies(training))

    def blocked(key):
        return engine.analyze(public_apps.request(key), route_policy=(routes, "known_routes"))["blocked"]

    with patch.multiple(engine, ML_AVAILABLE=False, DRIFT_AVAILABLE=False):
        if bursts:
            return route_bursts(training, events, routes)
        return assess(events, peak, blocked)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--bursts", action="store_true")
    args = parser.parse_args()
    print(json.dumps({s: evaluate(args.folder, s, bursts=args.bursts) for s in ("development", "test", "combined")},
                     indent=2, sort_keys=True))
