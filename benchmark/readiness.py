"""Assess a single deployment using aggregate measurements. Never activate a policy."""
import argparse
import json
import math
from pathlib import Path

from benchmark.metrics import interval
from benchmark.public_apps import BUDGETS
from core.contracts import unique_object, invalid_constant

DOCS = Path(__file__).resolve().parents[1] / "docs"
CHECKS = ("independent_later_labels", "critical_journeys_verified", "rollback_verified",
          "multi_host_failover_verified", "external_alerts_verified", "retention_reviewed",
          "release_scan_passed", "operator_assigned")
MEASURES = ("p95_added_ms", "daily_review_minutes", "restore_seconds", "data_loss_seconds")


def number(value):
    return type(value) in (int, float) and 0 <= value <= 10**12 and math.isfinite(value)


def assess(evidence):
    if not isinstance(evidence, dict):
        raise ValueError("Expected a single evidence object")
    counts = evidence.get("confusion")
    if (not isinstance(counts, dict) or set(counts) != {"tp", "fp", "tn", "fn"}
            or any(type(n) is not int or not number(n) for n in counts.values())):
        raise ValueError("Expected four nonnegative counts")
    fp, tp = counts["fp"], counts["tp"]
    false_rate = interval(fp, fp + counts["tn"])
    recall = interval(tp, tp + counts["fn"])
    reasons = []
    if not false_rate or false_rate[1] > BUDGETS[0]:
        reasons.append("false_block_upper_bound")
    if not recall or recall[0] < BUDGETS[1]:
        reasons.append("recall_lower_bound")
    for key in CHECKS:
        if evidence.get(key) is not True:
            reasons.append(key)
    if type(evidence.get("critical_false_blocks")) is not int or evidence["critical_false_blocks"] != 0:
        reasons.append("critical_false_blocks")
    for key in MEASURES:
        pair = evidence.get(key)
        if (not isinstance(pair, dict) or not number(pair.get("observed"))
                or not number(pair.get("limit")) or pair["observed"] > pair["limit"]):
            reasons.append(key)
    return dict(status="hold" if reasons else "operator_review", holds=reasons, confusion=counts,
                false_block_wilson95=false_rate, recall_wilson95=recall)


def public_report():
    wordpress = json.loads((DOCS / "wordpress-assets.json").read_text())["test"]["candidate"]
    api = json.loads((DOCS / "api-inventory.json").read_text())["test"]["all"]["rules_to_closed"]["candidate"]
    return {name: assess({"confusion": data["confusion"]})
            for name, data in (("wordpress", wordpress), ("crapi", api))}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", type=Path, help="Aggregate results from one private deployment")
    args = parser.parse_args()
    if args.evidence:
        report = assess(json.loads(args.evidence.read_text(), object_pairs_hook=unique_object,
                                   parse_constant=invalid_constant))
    else:
        report = public_report()
    print(json.dumps(report, indent=2, sort_keys=True))
    if args.evidence and report["holds"]:
        raise SystemExit(1)
