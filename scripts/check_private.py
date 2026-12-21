"""Validate a rendered private pilot and local pinned cert-manager schema offline."""
import argparse
import hashlib
from pathlib import Path

import jsonschema
import kubernetes_validate
import yaml

CRDS = "176cc64b25b0fe068bc2e5f474d29e0e2f11114d1cc9e313dd5e5035be48cf1c"


def check(rendered, crds):
    if hashlib.sha256(crds).hexdigest() != CRDS:
        raise ValueError("Use cert-manager v1.22.0 cert-manager.crds.yaml")
    definition = next(o for o in yaml.safe_load_all(crds)
                      if o and o["metadata"]["name"] == "certificates.cert-manager.io")
    spec = next(v["schema"]["openAPIV3Schema"] for v in definition["spec"]["versions"] if v["name"] == "v1")
    objects = list(yaml.safe_load_all(rendered))
    resources = {o["kind"]: o for o in objects}
    if len(objects) != 5 or set(resources) != {
            "Certificate", "Deployment", "PodDisruptionBudget", "Service", "NetworkPolicy"}:
        raise ValueError("Expected the five private pilot resources")
    for kind, obj in resources.items():
        if kind == "Certificate":
            jsonschema.Draft4Validator(spec).validate(obj)
        else:
            kubernetes_validate.validate(obj, "1.36.0", strict=True)
    pod = resources["Deployment"]["spec"]["template"]["spec"]
    constraints = pod["affinity"]["podAntiAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"]
    network = resources["NetworkPolicy"]["spec"]["ingress"]
    gateway = network[0]["from"][0]
    namespace = gateway["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"]
    if (namespace != resources["Certificate"]["metadata"]["namespace"]
            or resources["Service"]["spec"]["type"] != "ClusterIP"
            or resources["Deployment"]["spec"]["replicas"] < 2
            or constraints[0]["topologyKey"] != "kubernetes.io/hostname"
            or len(network) != 1 or len(network[0]["from"]) != 1
            or not gateway["podSelector"]["matchLabels"]):
        raise ValueError("Private gateway or replica settings changed")
    print("Verified four Kubernetes resources and the certificate request offline.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rendered", type=Path)
    parser.add_argument("crds", type=Path)
    args = parser.parse_args()
    check(args.rendered.read_bytes(), args.crds.read_bytes())
