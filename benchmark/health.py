"""Summarize deployment checks without changing release decisions."""
import json
from benchmark.readiness import DOCS, public_report
from benchmark.public_apps import BUDGETS

GROUPS = {
    "detection": ("false_block_upper_bound", "recall_lower_bound", "independent_later_labels",
                  "critical_journeys_verified", "critical_false_blocks"),
    "operations": ("operator_assigned", "external_alerts_verified", "retention_reviewed",
                   "release_scan_passed", "daily_review_minutes", "p95_added_ms"),
    "recovery": ("rollback_verified", "multi_host_failover_verified", "restore_seconds", "data_loss_seconds"),
}
RELEASE = ("qualification", "inventory", "rollback_identity", "rollback_age", "evidence_identity",
           "evidence_age", "application_scope", "rollback_receipt")


def score(report, evidence, *, release=False):
    groups = dict(GROUPS)
    if release:
        groups["release"] = RELEASE
    blocked = set(report["holds"])
    keys = {key for group in groups.values() for key in group}
    if blocked - keys:
        raise ValueError("Unclassified readiness hold")
    unavailable = {key for key in blocked - set(RELEASE) if key not in evidence}
    for key, field in (("false_block_upper_bound", "false_block_wilson95"),
                       ("recall_lower_bound", "recall_wilson95")):
        if report[field] is not None:
            unavailable.discard(key)
        elif key in blocked:
            unavailable.add(key)
    sections = {}
    for name, group in groups.items():
        sections[name] = dict(passed=len(set(group) - blocked), total=len(group),
                              failed=sorted((set(group) & blocked) - unavailable),
                              missing=sorted(set(group) & unavailable))
    passed = len(keys - blocked)
    return dict(passed=passed, total=len(keys), percent=round(100*passed/len(keys), 1),
                failed=len(blocked - unavailable), missing=len(unavailable), groups=sections)


def public_health():
    applications = {}
    for app, report in public_report().items():
        applications[app] = dict(status=report["status"], health=score(report, {}),
                                 false_block_wilson95=report["false_block_wilson95"],
                                 recall_wilson95=report["recall_wilson95"])
    runs = json.loads((DOCS / "replica-extended.json").read_text())
    # Keep the demo separate from evidence for any individual application.
    demo = {}
    for key, run in runs.items():
        failures = []
        n = run["completed"]
        if run["skipped"] or n != 27000 or run["scheduled"] != 27000:
            failures.append("schedule")
        if run["errors"]:
            failures.append("responses")
        if run["recorded"] != n:
            failures.append("storage")
        if (set(run["replicas"]) != {"waf", "peer"} or min(run["replicas"].values()) <= 0
                or sum(run["replicas"].values()) != n):
            failures.append("replicas")
        demo[key] = dict(completed=n, skipped=run["skipped"], failures=failures)
    return dict(scope="public_and_synthetic_only", applications=applications, isolated_https=demo,
                max_false_block=BUDGETS[0], min_recall=BUDGETS[1])


if __name__ == "__main__":
    print(json.dumps(public_health(), indent=2, sort_keys=True))
