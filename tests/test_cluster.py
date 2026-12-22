"""Offline response fixtures for the read-only private pilot check."""
from copy import deepcopy
from datetime import datetime, timezone
import unittest

from unittest.mock import patch

from scripts.check_cluster import observe, validate

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
IMAGE = "registry.example/proxy@sha256:" + "f" * 64


def owner(kind, uid):
    return [dict(kind=kind, uid=uid, controller=True)]


def fixture():
    selector = dict(matchLabels=dict(app="nightwatch"))
    containers = [dict(name="proxy", image=IMAGE)]
    ready = [dict(type="Ready", status="True")]
    pods = [dict(metadata=dict(uid=node, ownerReferences=owner("ReplicaSet", "rs")),
                 spec=dict(containers=deepcopy(containers), nodeName=node),
                 status=dict(phase="Running", conditions=deepcopy(ready))) for node in ("a", "b")]
    endpoints = [dict(conditions=dict(ready=True), targetRef=dict(kind="Pod", uid=node, namespace="nightwatch-pilot"))
                 for node in ("a", "b")]
    return {
        "deployment/nightwatch": dict(metadata=dict(uid="deployment", generation=2),
            spec=dict(replicas=2, template=dict(spec=dict(containers=containers))),
            status=dict(updatedReplicas=2, availableReplicas=2, replicas=2, observedGeneration=2)),
        "replicasets": dict(items=[dict(metadata=dict(uid="rs", ownerReferences=owner("Deployment", "deployment")))]),
        "pods": dict(items=pods),
        "service/nightwatch": dict(spec=dict(type="ClusterIP", selector=dict(app="nightwatch"))),
        "endpointslices.discovery.k8s.io": dict(items=[dict(endpoints=endpoints)]),
        "poddisruptionbudget/nightwatch": dict(metadata=dict(generation=1),
            spec=dict(selector=deepcopy(selector), minAvailable=1),
            status=dict(observedGeneration=1, currentHealthy=2, disruptionsAllowed=1)),
        "networkpolicy/trusted-edge-only": dict(spec=dict(podSelector=selector, policyTypes=["Ingress"], ingress=[{
            "ports": [dict(protocol="TCP", port=8000)],
            "from": [dict(podSelector=dict(matchLabels=dict(app="nightwatch-gateway")),
                          namespaceSelector=dict(matchLabels={"kubernetes.io/metadata.name": "nightwatch-edge"}))]
        }])),
        "certificates.cert-manager.io/nightwatch-edge": dict(spec=dict(secretName="nightwatch-edge-tls"),
            status=dict(notAfter="2026-03-01T00:00:00Z", conditions=ready)),
    }


class PilotTests(unittest.TestCase):
    def setUp(self):
        self.data = fixture()

    def get(self, namespace, resource, selector=None):
        edge = resource.startswith("certificates.")
        self.assertEqual(namespace, "nightwatch-edge" if edge else "nightwatch-pilot")
        return self.data[resource]

    def test_ready(self):
        self.assertEqual(validate(self.get, NOW), 2)

    def replacement(self, node):
        baseline = {}
        validate(self.get, NOW, baseline)
        pod = self.data["pods"]["items"][0]
        pod["metadata"]["uid"] = "replacement"
        pod["spec"]["nodeName"] = node
        self.data["endpointslices.discovery.k8s.io"]["items"][0]["endpoints"][0]["targetRef"]["uid"] = "replacement"
        self.data["certificates.cert-manager.io/nightwatch-edge"]["status"]["notAfter"] = "2099-01-01T00:00:00Z"
        return baseline

    def test_move_preserves_other_endpoint(self):
        baseline = self.replacement("new-node")
        self.assertEqual(observe(self.get, baseline, 30)[0], 1)

    def test_same_host_restart_is_insufficient(self):
        baseline = self.replacement("a")
        with self.assertRaisesRegex(ValueError, "different node"):
            observe(self.get, baseline, 30)

    def test_reject_rollout_and_endpoint_loss(self):
        baseline = self.replacement("new-node")
        deployment = self.data["deployment/nightwatch"]
        deployment["metadata"]["generation"] = deployment["status"]["observedGeneration"] = 3
        with self.assertRaisesRegex(ValueError, "Deployment changed"):
            observe(self.get, baseline, 30)
        self.data["endpointslices.discovery.k8s.io"]["items"] = []
        with self.assertRaisesRegex(ValueError, "Lost more"):
            observe(self.get, baseline, 30)

    def test_no_replacement_times_out(self):
        baseline = {}
        validate(self.get, NOW, baseline)
        with patch("scripts.check_cluster.monotonic", side_effect=[0, 1, 31]), patch("scripts.check_cluster.sleep"):
            with self.assertRaisesRegex(ValueError, "No verified"):
                observe(self.get, baseline, 30)

    def test_reject_incomplete_or_exposed_pilot(self):
        for path, value in [
            ("deployment/nightwatch status observedGeneration", 1),
            ("deployment/nightwatch spec template spec containers 0 image", "proxy:latest"),
            ("pods items 1 spec nodeName", "a"),
            ("pods items 0 status conditions 0 status", "False"),
            ("pods items 0 metadata deletionTimestamp", "2026-01-01T12:34:56Z"),
            ("replicasets items 0 metadata ownerReferences 0 uid", "other"),
            ("service/nightwatch spec externalIPs", ["192.0.2.1"]),
            ("endpointslices.discovery.k8s.io items 0 endpoints 0 targetRef uid", "old"),
            ("endpointslices.discovery.k8s.io items 0 endpoints 0 conditions ready", False),
            ("poddisruptionbudget/nightwatch status disruptionsAllowed", 0),
            ("networkpolicy/trusted-edge-only spec ingress 0 from", [{}]),
            ("certificates.cert-manager.io/nightwatch-edge status notAfter", "2026-01-04T00:00:00Z"),
        ]:
            with self.subTest(path=path):
                self.data = fixture()
                target = self.data
                *steps, field = path.split()
                for step in steps:
                    target = target[int(step) if step.isdigit() else step]
                target[field] = value
                with self.assertRaises(ValueError):
                    validate(self.get, NOW)


if __name__ == "__main__":
    unittest.main()
