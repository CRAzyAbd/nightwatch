"""Roll a local image through the two disposable staging replicas with automatic rollback."""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess as sp
from tempfile import TemporaryDirectory

if __package__:
    from . import replica_probe
    from .pilot import ROOT, COMPOSE, ready
    from .release import version_tag
    from .release_signature import load_inventory
    from .scan_release import scan, blocked
else:
    import replica_probe
    from pilot import ROOT, COMPOSE, ready
    from release import version_tag
    from release_signature import load_inventory
    from scan_release import scan, blocked

REPLICAS = ("peer", "waf")


class RehearsalFailure(Exception):
    pass


def roll(previous, candidate, replace, check, verify_restored=None):
    changed = []
    try:
        for name in REPLICAS:
            changed.append(name)
            replace(name, candidate)
            check(name)
    except (Exception, KeyboardInterrupt, SystemExit) as failure:
        errors = []
        for name in reversed(changed):
            try:
                replace(name, previous[name])
            except (Exception, KeyboardInterrupt, SystemExit):
                errors.append(name)
        if errors:
            raise RuntimeError("Incomplete rollback. Check replicas " + ", ".join(errors)) from failure
        if verify_restored:
            verify_restored()
        raise


def verify_recovery(previous):
    restored = {name: current(name) for name in REPLICAS}
    if restored != previous:
        raise RuntimeError("Restored replicas differ from the original images")
    ready()
    return restored


def inspect(*args):
    return sp.check_output(["docker", *args], text=True, cwd=ROOT).strip()


def current(name):
    container = inspect(*COMPOSE[1:], "ps", "-q", name)
    state = inspect("inspect", "-f", "{{.Config.Image}} {{.Image}} {{.State.Health.Status}}", container)
    tag, image, health = state.split()
    if health != "healthy" or inspect("image", "inspect", "-f", "{{.Id}}", tag) != image:
        raise RuntimeError(f"Unhealthy replica or changed local tag for {name}")
    return tag, image


def replace(name, build):
    tag, image = build
    if inspect("image", "inspect", "-f", "{{.Id}}", tag) != image:
        raise RuntimeError("Unexpected image identity")
    with TemporaryDirectory() as tmp:
        overlay = Path(tmp) / "rollout.json"
        overlay.write_text(json.dumps({"services": {name: {"image": tag}}}))
        sp.run([*COMPOSE, "-f", str(overlay), "up", "-d", "--force-recreate", "--no-build", "--pull",
                "never", "--no-deps", "--wait", "--wait-timeout", "90", name], cwd=ROOT, check=True)
    if current(name)[1] != image:
        raise RuntimeError(f"Wrong deployed image for {name}")
    print(f"Verified {name} at {image[:19]}", flush=True)


def preflight(inventory, key, cache, report, activate):
    if activate and not (key and cache and report):
        raise SystemExit("Activation requires --trusted-key, --cache and --report")
    if bool(cache) != bool(report):
        raise SystemExit("Supply --cache and --report together")
    if report and report.resolve().is_relative_to(ROOT):
        raise SystemExit("Keep the private report outside the checkout")
    data = load_inventory(inventory, key)
    if data.get("profile") != "rules":
        raise SystemExit("Staging requires a rules-only inventory")
    if cache and blocked(scan(data, cache, report)):
        raise SystemExit("High or critical package findings prevent rollout")
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory", type=Path)
    parser.add_argument("--trusted-key", type=Path,
                        help="Require a detached signature from this trusted public key before touching Docker")
    parser.add_argument("--cache", type=Path, help="Fresh local Trivy cache")
    parser.add_argument("--report", type=Path, help="New private report outside the checkout")
    parser.add_argument("--receipt", type=Path, help="Write a new private rollback record after successful rehearsal")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--rehearse", action="store_true", help="Fail the last acceptance check and verify recovery")
    mode.add_argument("--activate", action="store_true", help="Leave a passing candidate running on the fixture")
    args = parser.parse_args()
    if args.receipt and (not args.rehearse or not args.trusted_key or args.receipt.exists()
                         or args.receipt.resolve().is_relative_to(ROOT)):
        parser.error("Use a new external receipt path with --rehearse and --trusted-key")
    data = preflight(args.inventory, args.trusted_key, args.cache, args.report, args.activate)
    tag = data["tag"]
    if inspect("image", "inspect", "-f", '{{index .Config.Labels "io.nightwatch.profile"}}', tag) != "rules":
        raise SystemExit("Unexpected staging image profile")
    version = inspect("image", "inspect", "-f", '{{index .Config.Labels "org.opencontainers.image.version"}}', tag)
    revision = inspect("image", "inspect", "-f", '{{index .Config.Labels "org.opencontainers.image.revision"}}', tag)
    if version_tag(version, revision) != tag or data["revision"] != revision:
        raise SystemExit("Inventory and image labels differ")
    candidate = tag, data["image"]
    if inspect("image", "inspect", "-f", "{{.Id}}", tag) != candidate[1]:
        raise SystemExit("Image ID has changed")
    if (os.environ.get("POLICY_APP") != "staging-fixture" or os.environ.get("WAF_MODE") != "shadow"
            or os.environ.get("TARGET_URL", "http://target:5001") != "http://target:5001"):
        raise SystemExit("Use the synthetic staging fixture with shadow mode")
    previous = {name: current(name) for name in REPLICAS}
    for name in REPLICAS:
        if previous[name][1] == candidate[1]:
            raise SystemExit("Expected a different candidate image")
        sp.run([*COMPOSE, "exec", "-T", name, "python", "-c",
                "import os,sys; sys.exit(0 if os.getenv('POLICY_APP') == 'staging-fixture' "
                "and os.getenv('WAF_MODE') == 'shadow' and os.getenv('TARGET_URL') == 'http://target:5001' else 1)"],
               cwd=ROOT, check=True)
    ready()
    policy_version = replica_probe.revision()
    replica_probe.verify_pair(policy_version)

    def accept(name):
        ready()
        replica_probe.verify_pair(policy_version)
        if args.rehearse and name == REPLICAS[-1]:
            raise RehearsalFailure("Synthetic rejection after both replacements")

    restored = {}

    def verify():
        restored.update(verify_recovery(previous))
        replica_probe.verify_pair(policy_version)

    try:
        roll(previous, candidate, replace, accept, verify)
    except RehearsalFailure:
        if args.receipt:
            record = dict(schema="nightwatch.rollback.v2", image=candidate[1], revision=revision,
                          verified_at=datetime.now(timezone.utc).isoformat(), https_ready=True,
                          replica_decisions_verified=True, policy_revision=policy_version,
                          previous={k: v[1] for k, v in previous.items()},
                          restored={k: v[1] for k, v in restored.items()})
            with args.receipt.open("x", encoding="utf-8") as stream:
                json.dump(record, stream, sort_keys=True)
        print("Synthetic rejection verified. Both original replicas restored and HTTPS ready.")
    else:
        print("Both staging replicas passed the rollout.")


if __name__ == "__main__":
    main()
