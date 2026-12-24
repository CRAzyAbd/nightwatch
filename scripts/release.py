"""Build an immutable-input local candidate from committed sources, without publishing."""
import argparse
import json
from pathlib import Path
import re
import subprocess as sp
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]


def output(*command):
    return sp.check_output(command, cwd=ROOT, text=True).strip()


def version_tag(version, revision):
    if not re.fullmatch(r"v(?:0|[1-9][0-9]{0,7})(?:\.(?:0|[1-9][0-9]{0,7})){2}", version):
        raise ValueError("Expected a version such as v1.2.3")
    if not re.fullmatch("[a-f0-9]{40}", revision):
        raise ValueError("Expected a full Git revision")
    return f"nightwatch-local:{version}-{revision[:12]}"


def apk_versions(database):
    packages = {}
    for block in database.strip().split("\n\n"):
        fields = dict(line.split(":", 1) for line in block.splitlines() if line.startswith(("P:", "V:")))
        if not fields.get("P") or not fields.get("V") or fields["P"] in packages:
            raise ValueError("Invalid APK package record")
        packages[fields["P"]] = fields["V"]
    return packages


def verify_lock(installed, lock):
    def normalize(name):
        return re.sub("[-_.]+", "-", name.lower())

    expected = {}
    for line in lock.splitlines():
        if line and not line.startswith("#"):
            name, version = line.split()[0].split("==")
            expected[normalize(name)] = version
    if not expected or len(installed) != len(expected) or {
        normalize(p["name"]): p["version"] for p in installed
    } != expected:
        raise ValueError("Installed wheels differ from the committed lock")


def build(version, directory, *, rules_only=False, trainer=False, no_cache=False):
    profile = "trainer" if trainer else "rules" if rules_only else "full"
    target = ["-f", "Dockerfile.trainer"] if trainer else ["--target", "release" if rules_only else "full"]
    revision = output("git", "rev-parse", "HEAD")
    tag = version_tag(version, revision)
    directory = directory.resolve()
    if directory.is_relative_to(ROOT):
        raise ValueError("Keep inventories outside the checkout")
    directory.mkdir(parents=True, exist_ok=True)
    name = directory / (tag.split(":")[1] + ".json")
    if name.exists() or output("docker", "image", "ls", "-q", tag):
        raise ValueError("Release tag or inventory already exists")
    with TemporaryDirectory() as tmp:
        archive = Path(tmp) / "source.tar"
        sp.run(["git", "archive", "--format=tar", "-o", archive, revision], check=True, cwd=ROOT)
        with archive.open("rb") as stream:
            sp.run(["docker", "build", *(["--no-cache"] if no_cache else []),
                    *target,
                    "--label", "org.opencontainers.image.version=" + version,
                    "--label", "org.opencontainers.image.revision=" + revision,
                    "--iidfile", str(Path(tmp) / "id"), "-"], stdin=stream, check=True, cwd=ROOT)
        image = (Path(tmp) / "id").read_text().strip()
    run = ["docker", "run", "--rm", "--network", "none", "--read-only", "--tmpfs", "/tmp",
           "--cap-drop", "ALL", "--security-opt", "no-new-privileges", image]
    python = json.loads(output(*run, "python", "-I", "-c",
                               "import importlib.metadata as m, json; print(json.dumps(["
                               "dict(name=p.name, version=p.version) for p in m.distributions()]))"))
    python.sort(key=lambda row: row["name"].lower())
    lock = "requirements-trainer.lock" if trainer else "requirements-runtime.lock"
    verify_lock(python, output("git", "show", f"{revision}:{lock}"))
    if trainer:
        # Wolfi uses APK 2.x without the JSON query supported by Alpine APK 3.
        system = apk_versions(output(*run, "cat", "/lib/apk/db/installed"))
        sp.run([*run, "python", "-I", "-c", "import lightgbm, xgboost, sklearn"], check=True)
    else:
        packages = json.loads(output(*run, "apk", "--no-network", "query", "--installed",
                                     "--format", "json", "--fields", "name,version", "*"))
        system = {row["name"]: row["version"] for row in packages}
        sp.run([*run, "python", "-I", "-c",
                "import flask, gunicorn, psycopg, redis, requests, shutil; assert shutil.which('gunicorn')"], check=True)
    sp.run([*run, "python", "-I", "-c",
            "import os, pathlib; root = pathlib.Path('/app'); "
            "assert os.getuid() == os.getgid() == 1000; "
            "assert not any((root / name).exists() for name in ('benchmark','tests','.git','.env','ml/models.py')); "
            "assert all(p.stat().st_uid == 0 and not p.stat().st_mode & 0o022 "
            "for p in [root, *root.rglob('*')]); "
            f"assert (root / 'ml/trainer.py').exists() == {trainer}; "
            f"assert (root / 'ml/portable.py').exists() == {not rules_only}"], check=True)
    if profile == "full":
        sp.run([*run, "python", "-c", "from ml.portable import get_ensemble; assert get_ensemble() is None"], check=True)
    platform = output("docker", "image", "inspect", "-f", "{{.Os}}/{{.Architecture}}", image)
    if not system or not python:
        raise ValueError("Missing runtime dependency inventory")
    record = dict(tag=tag, revision=revision, image=image, platform=platform, profile=profile,
                  distribution="wolfi" if trainer else "alpine", python=python, system=system)
    with name.open("x") as stream:
        json.dump(record, stream, indent=2, sort_keys=True)
        stream.write("\n")
    try:
        sp.run(["docker", "tag", image, tag], check=True)
    except sp.CalledProcessError:
        name.unlink()
        raise
    print(f"{tag} on {platform} with {len(python)} Python and {len(system)} OS packages")
    print(name)
    return record


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version")
    parser.add_argument("directory", type=Path)
    profile = parser.add_mutually_exclusive_group()
    profile.add_argument("--trainer", action="store_true", help="Build the isolated CPU trainer")
    profile.add_argument("--rules-only", action="store_true", help="Exclude training, ML and plotting packages")
    parser.add_argument("--no-cache", action="store_true", help="Recheck package repositories during the build")
    args = parser.parse_args()
    build(args.version, args.directory, rules_only=args.rules_only, trainer=args.trainer, no_cache=args.no_cache)
