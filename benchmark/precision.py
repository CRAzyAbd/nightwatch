"""Compare two frozen policies on the same labelled requests, entirely offline."""
import argparse
from collections import Counter
import json
from pathlib import Path

from benchmark.field_validation import decide, records
from benchmark.metrics import Decisions, interval
from core import engine, profile


class Paired:
    def __init__(self):
        self.before, self.after = Decisions(), Decisions()
        self.changes = Counter()

    def add(self, label, old, new, weight=1):
        self.before.add(label, old, weight)
        self.after.add(label, new, weight)
        if (old == "BLOCK") != (new == "BLOCK"):
            direction = "added" if new == "BLOCK" else "removed"
            self.changes[direction + "_" + label] += weight

    def report(self, max_false_rate=.01, min_recall=.50):
        if not (0 <= max_false_rate <= 1 and 0 <= min_recall <= 1):
            raise ValueError("Expected budgets between zero and one")
        old, new = self.before.report(), self.after.report()
        for row in (old, new):
            c = row["confusion"]
            row["wilson95"]["precision"] = interval(c["tp"], c["tp"] + c["fp"])
        reasons = []
        if new["precision"] is None or old["precision"] is None:
            reasons.append("undefined_precision")
        elif new["precision"] <= old["precision"]:
            reasons.append("no_precision_gain")
        if self.changes["removed_malicious"]:
            reasons.append("lost_detection")
        if self.changes["added_benign"]:
            reasons.append("new_false_block")
        pilot = []
        if new["wilson95"]["false_block_rate"][1] > max_false_rate:
            pilot.append("false_block_upper_bound")
        if new["wilson95"]["recall"][0] < min_recall:
            pilot.append("recall_lower_bound")
        return {"baseline": old, "candidate": new,
                "changed_blocks": {d + "_" + l: self.changes[d + "_" + l]
                                   for d in ("added", "removed") for l in ("benign", "malicious")},
                "observed_improvement": not reasons, "comparison_holds": reasons,
                "max_false_rate": max_false_rate, "min_recall": min_recall,
                "budget_holds": pilot, "screen": "hold" if reasons or pilot else "review"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("labelled", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--baseline", type=Path, help="Default is rules alone")
    parser.add_argument("--mode", choices=profile.MODES, default="known_routes")
    parser.add_argument("--max-false-rate", type=float, default=.01)
    parser.add_argument("--min-recall", type=float, default=.50)
    args = parser.parse_args()
    engine.ML_AVAILABLE = engine.DRIFT_AVAILABLE = False
    old = (profile.load(args.baseline), args.mode) if args.baseline else (None, "monitor")
    new = profile.load(args.candidate), args.mode
    paired = Paired()
    with args.labelled.open(encoding="utf-8") as stream:
        for label, row in records(stream):
            paired.add(label, decide(row, old), decide(row, new))
    print(json.dumps(paired.report(args.max_false_rate, args.min_recall), indent=2))


if __name__ == "__main__":
    main()
