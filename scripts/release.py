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


def build(version, directory):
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
            sp.run(["docker", "build", "--label", "org.opencontainers.image.version=" + version,
                    "--label", "org.opencontainers.image.revision=" + revision,
                    "--iidfile", str(Path(tmp) / "id"), "-"], stdin=stream, check=True, cwd=ROOT)
        image = (Path(tmp) / "id").read_text().strip()
    run = ["docker", "run", "--rm", "--network", "none", "--read-only", "--tmpfs", "/tmp",
           "--cap-drop", "ALL", "--security-opt", "no-new-privileges", image]
    sp.run([*run, "python", "-m", "pip", "check"], check=True)
    python = json.loads(output(*run, "python", "-m", "pip", "list", "--format=json", "--disable-pip-version-check"))
    packages = output(*run, "dpkg-query", "-W", "-f=${binary:Package}\t${Version}\n")
    system = dict(line.split("\t", 1) for line in packages.splitlines())
    platform = output("docker", "image", "inspect", "-f", "{{.Os}}/{{.Architecture}}", image)
    if not system or not python:
        raise ValueError("Missing runtime dependency inventory")
    record = dict(tag=tag, revision=revision, image=image, platform=platform, python=python, system=system)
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


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version")
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    build(args.version, args.directory)
