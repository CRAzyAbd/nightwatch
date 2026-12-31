# Local release candidates

Build a committed revision on a trusted Docker host. Check out the reviewed commit in a dedicated checkout. Keep inventories outside the repository.

```bash
python3 scripts/release.py v1.2.3 ../nightwatch-inventories --rules-only
```

Choose `--rules-only` for the smaller image used by staging and the WordPress fixture. It omits the ML, plotting and training dependencies. Omit the option for the full three-model inference engine. Model binaries are separate from both images. Use different version numbers if building both profiles from one revision. The inventory records the selected profile.

The example version is illustrative. CI reserves `v0.0.0` for disposable checks. Each tag includes the first 12 characters of the commit, and the image labels retain the full revision and version. A Git archive excludes untracked credentials and working changes. The script refuses to replace a local release tag or inventory.

The rules-only build shares a digest-pinned Alpine base with the ML proxy in `Dockerfile`. It updates OS packages at build time and installs binary Python wheels only. The proxy runs as UID and GID 1000 with root-owned application files. Only the test target includes WordPress fixture code. The staging service supplies the writable temporary directory, shared database and cache. The full ML lab accepts only a numeric tree export from the separate offline trainer. Set `ML_BUNDLE_SHA256` to a trusted digest to require that exact export. Use a fresh build with `--no-cache` when refreshing OS patches.

The builder uses a digest-pinned Python base. It runs `pip check` during the build and uninstalls pip from the runtime. The release script checks imports and duplicate package names in a read-only, network-disabled container and records the installed Python distributions, Alpine packages, image ID and architecture in JSON before tagging. The JSON is a package inventory. It does not certify the dependency chain. Build dependencies and package repositories can change, so two builds from the same revision may differ. Keep the tested image itself and record the registry digest separately if approved for publication. A local image ID cannot substitute for a registry digest in the Kubernetes template.

The command performs no registry push, Git tag creation, installation or remote rollout. Inspect dependencies, review the image and test restoration before deployment.

## Sign and verify the inventory

On a trusted builder, review the inventory and use an approved OpenSSL signing key stored outside the project. Give the verifier a separately trusted public key. Keep the detached `.json.sig` beside the inventory.

```bash
python3 scripts/release_signature.py sign "$INVENTORY" "$SIGNING_KEY"
python3 scripts/release_signature.py verify "$INVENTORY" "$TRUSTED_PUBLIC_KEY"
python3 scripts/rollout.py "$INVENTORY" --trusted-key "$TRUSTED_PUBLIC_KEY" --rehearse
```

Set the variables to file paths. The signature covers the exact inventory bytes, including revision, package list and image ID. The rollout verifies before any Docker operation and compares the local image with the signed ID. Only a rollback rehearsal can omit `--trusted-key`. Use a fixed trusted path in controlled automation. CI exercises this path with a disposable key. No production key or registry signature is provisioned.

## Rehearse automatic rollback

Use only the clean two-replica staging project with the bundled target, `POLICY_APP=staging-fixture`, `WAF_MODE=shadow` and `POLICY_ALLOW_BLOCKS=1`. Retain the same Compose project, settings, credentials and trusted checkout throughout. Do not run concurrent deployments, change any image tags or prune the Docker cache. Back up the database before a rollout. Only use a candidate compatible with the existing schema.

```bash
python3 scripts/rollout.py ../nightwatch-inventories/v1.2.3-0123456789ab.json --rehearse
```

Substitute the exact inventory path printed by the builder. The controller verifies the revision, version, candidate image ID, source settings and both healthy starting images. It replaces the peer first, waits for health and checks loopback HTTPS, then repeats for the other replica. The rehearsal rejects the candidate after both replacements. It restores the prior images in reverse order, including any partially replaced service, and verifies both IDs and HTTPS readiness. A real failure still exits unsuccessfully, including when rollback itself is incomplete.

### Per-replica decision checks

The synthetic fixture must permit the normal search for books. Before
replacement, after each replacement and after rollback, a probe sends a
bounded request inside each replica over its own loopback interface. This
prevents the edge from hiding a failed replacement behind its peer. The
probe checks the target and shadow settings, HTTP status, echoed query and
ALLOW header. It uses a fresh synthetic marker per request and requires
exactly one matching PostgreSQL decision with the original shadow ALLOW
marker. The fixture policy version must remain unchanged. The separate
edge HTTPS check still runs. A failed acceptance check initiates rollback.
A failed restoration check prevents a successful receipt.

**Receipt migration.** Qualification now requires a
`nightwatch.rollback.v2` receipt with `replica_decisions_verified` true
and the nonnegative staging `policy_revision`. Rehearse and sign again
for earlier receipts. Do not edit or relabel v1 records. The staging
revision identifies the demo fixture. The application-specific evidence
must still match the requested deployment revision.

In the isolated two-replica exercise, stopping and restoring each replica
produced 146 HTTPS readiness samples with no failures. Both services passed
the direct checks after each restart. A separate PostgreSQL restore
verified all nine tables and a transactional write in 1.8 seconds. Forced
rejection after both replacements restored the original image IDs, and
all four rounds of direct probes reconciled at staging policy revision 2.
These checks cover a single Docker host. Independent host or region
failure remains outside this exercise.

### Require a scan before activation

Use `--activate` only for a reviewed rules-only fixture candidate that should stay running after successful checks. It now requires a trusted signature and a fresh local Trivy scan on the signed image before any replacement. Prepare the cache as described below. Supply a new private report path outside the checkout for each run. Missing evidence, an incomplete scan or a high or critical finding stops the rollout. Include the same options with `--rehearse` to exercise this path with automatic rollback.

```bash
python3 scripts/rollout.py "$INVENTORY" --trusted-key "$TRUSTED_PUBLIC_KEY" \
  --cache "$CACHE" --report "$REPORT" --activate
```

This command changes only the synthetic staging project. A later base Compose recreation can replace it. This controller handles failures during the command. It cannot recover from a host crash or revert data changes. Retain the original image references separately and verify the desired release after any interruption.

## Offline training image

Use a separate version for the CPU trainer. It has its own Wolfi inventory and cannot be rolled into staging. Scan it separately and retain the result even if the proxy passes. Both proxies use the same runtime lock. Re-resolve the two wheel sets in clean CPython 3.12 environments for AMD64 and ARM64. Review changes to PyPI wheel hashes and versions for both platforms before replacing either lock. Each build requires binary wheels with matching hashes. The release check compares all installed distribution names and versions with the lock from the same Git revision.

```bash
python3 scripts/release.py v1.2.4 ../nightwatch-inventories --trainer
```

## Inspect dependency findings

Use a trusted local installation of Trivy (tested with 0.77.0). Refresh the public database separately on an approved connected machine. The scan uses local Docker only. Give the report a fresh path in a private directory outside the checkout.

```bash
trivy image --disable-telemetry --cache-dir "$CACHE" --download-db-only
python3 scripts/scan_release.py "$INVENTORY" "$CACHE" "$REPORT" --trusted-key "$TRUSTED_PUBLIC_KEY" --fail-high
```

The command checks database dates, exact image ID and coverage of the installed Alpine, Wolfi or legacy Debian packages and Python distributions, including versions. It saves the full local report with the database metadata and severity counts. With `--fail-high`, exit 2 after a successful scan means high or critical findings require review, including ones without listed fixes. Treat other nonzero exits as incomplete evidence. The standalone command is useful before signing. Activation always rescans. The staging rehearsal scans only when given a cache and report path.

Counts are package findings, so a single advisory can appear several times. Bundled dependency inventories can contain additional components. Review the affected layer, usage and available fixes. Keep detailed findings private and share a minimized report with the maintainer through an authorized private channel.
