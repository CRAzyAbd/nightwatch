"""Test two unpublished images with a fresh, disposable model volume and no network."""
from pathlib import Path
import subprocess as sp
from tempfile import TemporaryDirectory

from scripts.release import build, output

RUN = ["docker", "run", "--rm", "--pull", "never", "--network", "none",
       "--read-only", "--tmpfs", "/tmp", "--cap-drop", "ALL", "--security-opt", "no-new-privileges"]
PROBE = """
from core.engine import analyze, PORTABLE_REPORT
from ml.drift_detector import get_detector
from ml.portable import BUNDLE
import os
result = analyze({"method":"GET", "url":"/books"})
assert result["scoring_mode"] == "hybrid"
assert len(result["ml_result"]["votes"]) == 3
assert PORTABLE_REPORT["training_rows"] + PORTABLE_REPORT["test_rows"] == 406
assert get_detector()._loaded and not os.access(BUNDLE, os.W_OK)
print("Hybrid scoring and model report verified on read-only storage")
"""


def check(proxy, trainer):
    volume = output("docker", "volume", "create")
    try:
        sp.run([*RUN, "--tmpfs", "/app/data:uid=1000,gid=1000", "-v", volume + ":/bundle", trainer], check=True)
        command = [*RUN, "-e", "REQUIRE_ML=1", "-v", volume + ":/bundle:ro"]
        digest = output(*command, proxy, "sha256sum", "/bundle/ensemble.json").split()[0]
        sp.run([*command, "-e", "ML_BUNDLE_SHA256=" + digest, proxy, "python", "-c", PROBE], check=True)
        failed = sp.run([*command, "-e", "ML_BUNDLE_SHA256=" + "0" * 64, proxy, "python", "-c",
                         "import core.engine"], capture_output=True, text=True)
        if failed.returncode != 1 or "Unexpected model digest" not in failed.stderr:
            raise RuntimeError("Expected an explicit model rejection")
    finally:
        sp.run(["docker", "volume", "rm", volume], check=True)


if __name__ == "__main__":
    with TemporaryDirectory() as directory:
        proxy = build("v0.0.1", Path(directory))
        trainer = build("v0.0.2", Path(directory), trainer=True)
        if proxy["revision"] != trainer["revision"]:
            raise RuntimeError("Revision changed between builds")
        check(proxy["image"], trainer["image"])
