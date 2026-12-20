"""Create a short-lived loopback certificate without changing host trust."""
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def stamp(folder):
    return hashlib.sha256((folder / "server.crt").read_bytes() + (folder / "server.key").read_bytes()).hexdigest()


def issue(path):
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
        "-nodes", "-days", "30", "-sha256", "-subj", "/CN=localhost",
        "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
        "-addext", "basicConstraints=critical,CA:FALSE",
        "-addext", "extendedKeyUsage=serverAuth",
        "-keyout", "server.key", "-out", "server.crt"
    ], cwd=path, check=True)
    (path / ".managed").write_text(stamp(path), encoding="ascii")


def main():
    os.umask(0o077)
    destination = ROOT / ".tls"
    if destination.exists():
        raise SystemExit(".tls already exists. See docs/operations.md to rotate it.")
    with tempfile.TemporaryDirectory(dir=ROOT, prefix=".tls-") as path:
        issue(Path(path))
        Path(path).rename(destination)
    print("Created a 30-day local certificate. Trust only .tls/server.crt in test clients.")


if __name__ == "__main__":
    main()
