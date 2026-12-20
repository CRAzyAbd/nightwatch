"""Request-level offline metrics. MONITOR requests are forwarded."""
from collections import Counter
from math import sqrt


def interval(hits, count):
    """Two-sided 95% Wilson score interval, conditional on independent observations."""
    if not count:
        return None
    z = 1.959963984540054
    p = hits / count
    denominator = 1 + z*z / count
    center = p + z*z / (2*count)
    margin = z * sqrt((p*(1-p) + z*z/(4*count)) / count)
    return [0. if hits == 0 else max(0., (center-margin)/denominator),
            1. if hits == count else min(1., (center+margin)/denominator)]


class Decisions:
    def __init__(self):
        self.counts = Counter()

    def add(self, label, verdict, weight=1):
        if type(weight) is not int or weight < 1:
            raise ValueError("Expected a positive record count")
        if label not in ("benign", "malicious") or verdict not in ("ALLOW", "BLOCK", "MONITOR"):
            raise ValueError("Unexpected label or verdict")
        self.counts[label] += weight
        self.counts[label + "_" + verdict] += weight

    def report(self):
        c = self.counts
        good, bad = c["benign"], c["malicious"]
        if not good or not bad:
            raise ValueError("Both independently reviewed classes are required")
        tp, fp = c["malicious_BLOCK"], c["benign_BLOCK"]
        return {
            "counts": dict(c),
            "confusion": {"tp": tp, "fp": fp, "tn": good-fp, "fn": bad-tp},
            "precision": tp/(tp+fp) if tp+fp else None,
            "recall": tp/bad, "false_block_rate": fp/good,
            "false_blocks_per_10000": round(10000*fp/good, 2),
            "benign_monitor_rate": c["benign_MONITOR"]/good,
            "balanced_accuracy": (tp/bad + (good-fp)/good)/2,
            "wilson95": {"false_block_rate": interval(fp, good), "recall": interval(tp, bad)},
        }


def assess(baseline, candidate, max_false_rate, min_recall):
    """An offline screen only. No action is taken on the running service."""
    if not (0 <= max_false_rate <= 1 and 0 <= min_recall <= 1):
        raise ValueError("Budgets must be between zero and one")
    reasons = []
    if candidate["wilson95"]["false_block_rate"][1] > max_false_rate:
        reasons.append("false_block_upper_bound")
    if candidate["wilson95"]["recall"][0] < min_recall:
        reasons.append("recall_lower_bound")
    if candidate["recall"] <= baseline["recall"]:
        reasons.append("no_recall_gain")
    return {"status": "hold" if reasons else "review", "reasons": reasons,
            "max_false_rate": max_false_rate, "min_recall": min_recall}
