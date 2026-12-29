"""Offline later WordPress window, public API replay and independent cart contract checks."""
import argparse
from collections import Counter
import csv
import hashlib
import json
from pathlib import Path
from urllib.parse import urlencode

from benchmark.wordpress_shadow import POLICY

from benchmark import api_inventory, public_apps
from core import engine, profile


def wordpress(folder):
    training, prior, later = [], set(), Counter()
    with public_apps.verified(folder / "srbh.csv", public_apps.SR).open(
            newline="", encoding="utf8", errors="replace") as stream:
        for row in csv.reader(stream):
            if row[24] not in ("0", "1") or not row[6].startswith("/"):
                continue
            key = row[5], row[6], row[19], row[13]
            if row[0][2:11] == "/Jul/2020":
                prior.add(digest(key))
                if row[0].startswith("17/") and row[24] == "1":
                    training.append(key)
            elif row[0][2:11] == "/Nov/2020":
                later["benign" if row[24] == "1" else "positive", key] += 1
    routes = profile.learn((public_apps.request(key) for key in training),
                           structured=True, required_forms=True)
    report = {}
    for name, policy in (("rules", None), ("july_profile", routes)):
        totals, novel, reasons = Counter(), Counter(benign=0, benign_blocked=0), Counter()
        for (label, key), count in later.items():
            result = engine.analyze(public_apps.request(key), route_policy=(policy, "known_routes"))
            totals[label] += count
            totals[label + "_blocked"] += count * result["blocked"]
            if digest(key) not in prior:
                novel[label] += 1
                novel[label + "_blocked"] += result["blocked"]
            if result["blocked"] and label == "benign":
                reasons[result["decision_source"]] += count
        report[name] = dict(records=totals, distinct_unseen=novel, benign_block_sources=reasons)
    return report


def digest(key):
    return hashlib.sha256(json.dumps(key).encode()).digest()


def wordpress_checks():
    counts = Counter()
    for term in ("café & tea", "gift cards", "夏の新刊", "kids’ puzzles", "50% cotton", "A+B"):
        for number in range(1, 21):
            query = urlencode(dict(rest_route="/wp/v2/posts", search=term, page=number, per_page=7))
            result = engine.analyze({"method": "GET", "url": "/?" + query},
                                    route_policy=(POLICY, "known_routes"))
            counts[result["verdict"]] += 1
    if counts != {"ALLOW": 120}:
        raise RuntimeError("Search contract regression")
    return counts


def cart_checks():
    schema = dict(fields={"quantity": ["number"], "delivery": ["string"]},
                  required=["quantity", "delivery"], enum={"delivery": ["pickup", "ship"]},
                  integer_range={"quantity": [1, 25]})
    routes = profile.parse(json.dumps({"@PUT /cart/{id}/line": dict(limits={}, numeric=[], json=schema)}))
    counts = Counter()
    for quantity in [*range(-2, 30), True, None, "2", 1.5]:
        for delivery in ("ship", "pickup", "unknown", None):
            valid = type(quantity) is int and 1 <= quantity <= 25 and delivery in ("ship", "pickup")
            req = dict(method="PUT", url=f"/cart/item-{counts.total()}/line",
                       headers={"Content-Type": "application/json"},
                       body=json.dumps(dict(quantity=quantity, delivery=delivery)))
            result = engine.analyze(req, route_policy=(routes, "known_routes"))
            counts[("valid_" if valid else "invalid_") + result["verdict"]] += 1
    if set(counts) != {"valid_ALLOW", "invalid_BLOCK"}:
        raise RuntimeError("Cart contract regression")
    return counts


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    folder = parser.parse_args().folder
    engine.ML_AVAILABLE = False
    api = api_inventory.evaluate(folder, "test")
    print(json.dumps(dict(synthetic_wordpress=wordpress_checks(), synthetic_cart=cart_checks(), november_wordpress=wordpress(folder),
                          crapi_replay=api["all"]["rules_to_closed"]["candidate"]["confusion"]),
                     indent=2, sort_keys=True))
