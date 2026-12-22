"""Read a named private pilot with kubectl. No mutations or Secret reads."""
import argparse
from datetime import datetime, timedelta, timezone
import json
import re
import subprocess
from time import monotonic, sleep

PILOT = "nightwatch-pilot"
EDGE = "nightwatch-edge"
SELECTOR = {"matchLabels": {"app": "nightwatch"}}
INGRESS = [{"from": [{
    "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": EDGE}},
    "podSelector": {"matchLabels": {"app": "nightwatch-gateway"}},
}], "ports": [{"protocol": "TCP", "port": 8000}]}]


def require(condition, message):
    if not condition:
        raise ValueError(message)


def ready(obj):
    return any(c["type"] == "Ready" and c["status"] == "True"
               for c in obj["status"].get("conditions", []))


def owned(obj, kind, uids):
    return any(r.get("controller") and r["kind"] == kind and r["uid"] in uids
               for r in obj["metadata"].get("ownerReferences", []))


def proxy_image(spec):
    matches = [c["image"] for c in spec["containers"] if c["name"] == "proxy"]
    require(len(matches) == 1, "Expected one proxy container")
    return matches[0]


def validate(get, now, snapshot=None):
    deployment = get(PILOT, "deployment/nightwatch")
    replicas = deployment["spec"]["replicas"]
    status = deployment["status"]
    require(replicas >= 2 and not deployment["metadata"].get("deletionTimestamp")
            and status["observedGeneration"] == deployment["metadata"]["generation"]
            and all(status.get(k) == replicas for k in ("updatedReplicas", "availableReplicas", "replicas")),
            "Wait for all replicas to complete the rollout")
    image = proxy_image(deployment["spec"]["template"]["spec"])
    require(re.fullmatch(r".+@sha256:[a-f0-9]{64}", image), "Pin the proxy image by digest")

    sets = {r["metadata"]["uid"] for r in get(PILOT, "replicasets", "app=nightwatch")["items"]
            if owned(r, "Deployment", {deployment["metadata"]["uid"]})}
    pods = {}
    for pod in get(PILOT, "pods", "app=nightwatch")["items"]:
        meta = pod["metadata"]
        require(not meta.get("deletionTimestamp") and owned(pod, "ReplicaSet", sets)
                and ready(pod) and pod["status"]["phase"] == "Running"
                and proxy_image(pod["spec"]) == image and pod["spec"].get("nodeName"),
                "Unexpected, terminating or unready proxy pod")
        pods[meta["uid"]] = pod["spec"]["nodeName"]
    require(len(pods) == replicas == len(set(pods.values())), "Expected one ready replica per distinct node")

    service = get(PILOT, "service/nightwatch")["spec"]
    require(service["type"] == "ClusterIP" and not service.get("externalIPs")
            and service["selector"] == SELECTOR["matchLabels"] and not service.get("publishNotReadyAddresses"),
            "Check internal service exposure and selector")
    endpoints = set()
    for entry in get(PILOT, "endpointslices.discovery.k8s.io", "kubernetes.io/service-name=nightwatch")["items"]:
        for endpoint in entry["endpoints"]:
            ref = endpoint.get("targetRef", {})
            flags = endpoint.get("conditions", {})
            require(flags.get("ready") is True and not flags.get("terminating")
                    and ref.get("kind") == "Pod" and ref.get("namespace") == PILOT,
                    "Expected ready, non-terminating pod endpoints")
            endpoints.add(ref["uid"])
    require(endpoints == set(pods), "Service endpoints differ from ready proxy pods")

    budget = get(PILOT, "poddisruptionbudget/nightwatch")
    require(budget["spec"]["selector"] == SELECTOR and budget["spec"]["minAvailable"] == 1
            and budget["status"]["observedGeneration"] == budget["metadata"]["generation"]
            and budget["status"]["currentHealthy"] == replicas and budget["status"]["disruptionsAllowed"] >= 1,
            "Check disruption budget before draining a node")
    policy = get(PILOT, "networkpolicy/trusted-edge-only")["spec"]
    require(policy["podSelector"] == SELECTOR and "Ingress" in policy["policyTypes"]
            and policy.get("ingress") == INGRESS, "Review trusted gateway ingress policy")

    cert = get(EDGE, "certificates.cert-manager.io/nightwatch-edge")
    expiry = datetime.fromisoformat(cert["status"]["notAfter"].replace("Z", "+00:00"))
    require(ready(cert) and expiry > now + timedelta(days=7)
            and cert["spec"]["secretName"] == "nightwatch-edge-tls",
            "Review edge certificate readiness, destination and renewal")
    if snapshot is not None:
        snapshot.update(pods=pods, deployment=deployment["metadata"]["uid"],
                        generation=deployment["metadata"]["generation"], image=image)
    return replicas


def observe(get, baseline, seconds):
    """Watch one externally managed replacement. No workload or cluster changes."""
    initial = set(baseline["pods"])
    surviving = initial.copy()
    samples = 0
    started = monotonic()
    while monotonic() - started < seconds:
        slices = get(PILOT, "endpointslices.discovery.k8s.io", "kubernetes.io/service-name=nightwatch")
        current = set()
        for entry in slices["items"]:
            for endpoint in entry["endpoints"]:
                flags = endpoint.get("conditions", {})
                if flags.get("ready") is True and not flags.get("terminating"):
                    ref = endpoint["targetRef"]
                    require(ref["kind"] == "Pod" and ref["namespace"] == PILOT, "Unexpected endpoint")
                    current.add(ref["uid"])
        samples += 1
        surviving &= current
        require(len(surviving) >= len(initial) - 1, "Lost more than one original ready endpoint")
        if len(current) == len(initial) and len(initial - current) == 1:
            after = {}
            try:
                validate(get, datetime.now(timezone.utc), after)
            except ValueError:
                # Budget and rollout status can lag the first ready endpoint.
                sleep(2)
                continue
            require(all(baseline[k] == after[k] for k in ("deployment", "generation", "image")),
                    "Deployment changed during the rehearsal")
            require(set(after["pods"]) == current, "Endpoint set changed during final checks")
            require(len(set(after["pods"].values()) - set(baseline["pods"].values())) == 1,
                    "Replacement did not move to a different node")
            return samples, round(monotonic() - started, 1)
        sleep(2)
    raise ValueError("No verified single-node replacement within the observation period")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--context", required=True)
    parser.add_argument("--observe-replacement", type=int, metavar="SECONDS",
                        help="Observe a separately authorized migration for 30 to 1800 seconds")
    args = parser.parse_args()
    if args.observe_replacement is not None and not 30 <= args.observe_replacement <= 1800:
        parser.error("Observation period must be 30 to 1800 seconds")
    if not args.context.strip():
        parser.error("Specify a nonempty context")

    def get(namespace, resource, selector=None):
        cmd = ["kubectl", "--context", args.context, "--request-timeout=10s",
               "-n", namespace, "get", resource, "-o", "json"]
        if selector:
            cmd.extend(["-l", selector])
        return json.loads(subprocess.check_output(cmd, timeout=30))

    try:
        baseline = {}
        replicas = validate(get, datetime.now(timezone.utc), baseline)
        if args.observe_replacement:
            print("Baseline ready. Observing EndpointSlices without changing the deployment.", flush=True)
            samples, elapsed = observe(get, baseline, args.observe_replacement)
            print(f"Verified replacement on a new node after {elapsed}s across {samples} endpoint samples.")
    except (OSError, subprocess.SubprocessError, KeyError, TypeError, ValueError) as error:
        raise SystemExit(f"Pilot check incomplete: {error}") from None
    print(f"Verified {replicas} ready replicas on distinct nodes, endpoints, budget, ingress rule and certificate status.")


if __name__ == "__main__":
    main()
