# Private multi-host pilot

**Offline checks passed. Live cluster validation is pending.** The [Kustomize base](../deploy/private) has no public listener. It contains intentionally unresolved image, backend and DNS names. No host, cluster or issuer is provisioned by these files.

## Check offline

Use a separate Python environment and kubectl with Kustomize. Download [the pinned certificate definitions](https://github.com/cert-manager/cert-manager/releases/download/v1.22.0/cert-manager.crds.yaml) to a temporary folder outside the repository. Treat them as validation input only.

```bash
python -m pip install pyyaml==6.0.5 kubernetes-validate==1.37.0 jsonschema==4.26.0
kubectl kustomize deploy/private > ../rendered.yaml
python scripts/check_private.py ../rendered.yaml ../cert-manager.crds.yaml
```

The checker verifies the definition digest, validates the four native objects against strict Kubernetes 1.36 schemas and validates the certificate against its OpenAPI schema. It also checks placement constraints and service scope. Admission, controller behavior, DNS, TLS and failover still require a private rehearsal.

## Deployment prerequisites

1. Prepare isolated `nightwatch-pilot` and `nightwatch-edge` namespaces. Require two schedulable nodes with distinct [hostname labels](https://kubernetes.io/docs/concepts/scheduling-eviction/assign-pod-node/). The [disruption budget](https://kubernetes.io/docs/tasks/run-application/configure-pdb/) requests one available replica during voluntary disruptions. Test capacity with a single remaining replica. Restrict label and namespace changes to trusted operators.
2. Pin a reviewed image digest. Replace the example HTTPS backend and application ID. Keep `WAF_MODE=enforce` for the private gateway. Test shadow only on a disposable upstream. Use different stacks and secrets for different tenants.
3. Supply a high-availability PostgreSQL service, Redis with no eviction, and encrypted connections with verified server identities. Provide the five keys listed in `workload.yaml` via the `nightwatch-runtime` Secret. Use `postgresql+psycopg` and `rediss` URLs, appropriate CA trust and distinct random signing keys. Project [named accounts](operations.md#named-operators) into the `operators.json` key of `nightwatch-operators`. Pin and rotate secret versions across all pods.
4. Back up SQL. Initialize schema once using the reviewed image in a private job with a separate schema owner and `AUTO_CREATE_TABLES=true`, running `python -c 'from app import create_app; create_app()'`. Give runtime workers only required table and sequence rights. Table creation is disabled on the replicas. Plan explicit migrations for existing columns.
5. Install an approved cert-manager controller and a namespace-scoped `private-pilot-issuer` in the edge namespace. Substitute both private DNS names. The [Certificate](https://cert-manager.io/docs/usage/certificate/) requests a rotating key and renewal 30 days before expiry. Bind the resulting `nightwatch-edge-tls` Secret to a trusted private gateway that reloads it. Verify both names and the served serial after a test renewal.
6. Configure the edge separately for the chosen provider. Limit source pods to the gateway in the edge namespace. Verify [NetworkPolicy enforcement](https://kubernetes.io/docs/concepts/services-networking/network-policies/) with your networking plugin and review other additive policies. Require encrypted pod-to-pod transport via the platform. Expose only the traffic hostname to test clients. Require operator identity checks for the separate admin hostname. On both listeners discard incoming forwarding and surface headers, set one verified client address in `X-Forwarded-For`, overwrite `X-Nightwatch-Surface` with `traffic` or `operator` and deny `/metrics`. Add a private metrics path for authenticated scrapers separately. Never route traffic to bare worker ports.

## Check the running pilot

After deployment and before rehearsing a node drain, run this against the approved private environment. Supply a trusted kubeconfig and an explicit context. Use read-only access to get the deployment, service, disruption budget and network policy, list replicasets, pods and endpoint slices in `nightwatch-pilot`, and get the named Certificate in `nightwatch-edge`.

```bash
python3 scripts/check_cluster.py --context YOUR_PRIVATE_CONTEXT
```

The check reads resource status without fetching Secrets or printing manifests. It requires a completed rollout, digest-pinned proxy, ready pods owned by the deployment on distinct node names, matching ready endpoints, an internal service, an available disruption budget, the template gateway rule and a ready certificate with over seven days left. It expects this template's names and selectors. Wait for changes to settle and rerun after recovery. Use `python3 -m tests.test_cluster` to test the checker offline.

Distinct node names cannot establish independent physical failure domains. Verify placement with the infrastructure owner. Other network policies can add access. Confirm the effective network restrictions, certificate actually served and gateway routing separately. The checker cannot demonstrate traffic continuity, database redundancy or certificate rotation.

### Observe a single node replacement

For an approved rehearsal with spare capacity on a third node, start `python3 scripts/check_cluster.py --context YOUR_PRIVATE_CONTEXT --observe-replacement 600`. Wait for the healthy baseline before a separate operator manages the migration. This command cannot initiate a drain. It checks EndpointSlices every two seconds plus API time and requires every unaffected original pod to remain ready at each sample. One replacement must move to a new node name. The final full readiness checks must pass with the same deployment UID, generation and image. A same-node restart, observed loss of multiple original endpoints, rollout or timeout fails the check.

The reported interval starts at the baseline and includes operator wait time. It cannot measure outage duration or catch all interruptions between samples. Keep independent client probes running across the transition and confirm placement with your provider. The repository tests exercise synthetic API responses. No live cluster result is included.

## Rehearsal and rollback

- Verify readiness, TLS trust, operator isolation, audit records, quota sharing and rollback of a test policy. Keep logs private. Confirm both replicas report the same application version.
- Remove a single worker from service during representative load. Measure errors and tail latency, recover capacity and repeat on the other host. Rehearse database and cache failover and verify a restore on a separate host.
- On any unexpected exposure, stop ingress. Restore the prior image, configuration and policy revision. Check database compatibility before resuming. Routinely exercise these steps and connect alarms to an on-call destination before routing real users.
