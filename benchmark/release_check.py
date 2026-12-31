"""Bind deployment evidence to a signed rules image and verified staging rollback."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import re

from benchmark.qualification import reconciled
from benchmark.health import score
from benchmark.readiness import assess
from core.contracts import unique_object, invalid_constant
from core.deployment import valid_name
from scripts.release_signature import load_inventory


def image_id(value):
    return isinstance(value, str) and bool(re.fullmatch(r"sha256:[a-f0-9]{64}", value))


def check(inventory, receipt, evidence, application, policy_revision, hours, now):
    if (not valid_name(application) or type(policy_revision) is not int or policy_revision < 0
            or type(hours) is not int or hours < 1):
        raise ValueError("Invalid application, policy revision or maximum age")
    report = assess(evidence)
    holds = report["holds"]
    if not reconciled(evidence, now, hours):
        holds.append("qualification")
    image, revision = inventory.get("image"), inventory.get("revision")
    if (inventory.get("profile") != "rules" or not image_id(image)
            or not isinstance(revision, str) or not re.fullmatch("[a-f0-9]{40}", revision)):
        holds.append("inventory")
    for name, record in (("rollback", receipt), ("evidence", evidence)):
        if record.get("image") != image or record.get("revision") != revision:
            holds.append(name + "_identity")
        try:
            stamp = datetime.fromisoformat(record["verified_at"])
            if not 0 <= (now - stamp).total_seconds() <= hours * 3600:
                holds.append(name + "_age")
        except (KeyError, TypeError, ValueError, OverflowError):
            holds.append(name + "_age")
    if (evidence.get("application") != application or type(evidence.get("policy_revision")) is not int
            or evidence["policy_revision"] != policy_revision):
        holds.append("application_scope")
    originals = receipt.get("previous")
    if (receipt.get("schema") != "nightwatch.rollback.v2" or receipt.get("https_ready") is not True
            or receipt.get("replica_decisions_verified") is not True
            or type(receipt.get("policy_revision")) is not int or receipt["policy_revision"] < 0
            or not isinstance(originals, dict) or set(originals) != {"peer", "waf"}
            or any(not image_id(v) or v == image for v in originals.values())
            or originals != receipt.get("restored")):
        holds.append("rollback_receipt")
    report["status"] = "hold" if holds else "operator_review"
    report["health"] = score(report, evidence, release=True)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("inventory", "receipt", "evidence", "trusted-key"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--application", required=True)
    parser.add_argument("--policy-revision", type=int, required=True)
    parser.add_argument("--max-age-hours", type=int, required=True)
    args = parser.parse_args()
    records = [load_inventory(path, args.trusted_key, object_pairs_hook=unique_object, parse_constant=invalid_constant)
               for path in (args.inventory, args.receipt, args.evidence)]
    if not all(isinstance(record, dict) for record in records):
        parser.error("Expected three signed JSON objects")
    result = check(*records, args.application, args.policy_revision, args.max_age_hours, datetime.now(timezone.utc))
    print(json.dumps(result, indent=2, sort_keys=True))
    if result["holds"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
