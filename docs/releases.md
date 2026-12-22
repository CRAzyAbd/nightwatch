# Local release candidates

Build a committed revision on a trusted Docker host. Check out the reviewed commit in a dedicated checkout. Keep inventories outside the repository.

```bash
python3 scripts/release.py v1.2.3 ../nightwatch-inventories
```

The example version is illustrative. CI reserves `v0.0.0` for disposable checks. Each tag includes the first 12 characters of the commit, and the image labels retain the full revision and version. A Git archive excludes untracked credentials and working changes. The script refuses to replace a local release tag or inventory.

The builder uses a digest-pinned Python base. It runs `pip check` in an isolated container and records the installed Python distributions, Debian packages, image ID and architecture in JSON before tagging. The JSON is a package inventory. It does not certify the dependency chain. Build dependencies and package repositories can change, so two builds from the same revision may differ. Keep the tested image itself and record the registry digest separately if approved for publication. A local image ID cannot substitute for a registry digest in the Kubernetes template.

The command performs no registry push, Git tag creation, installation or remote rollout. Inspect dependencies, review the image and test restoration before deployment.
