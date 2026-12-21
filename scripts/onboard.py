"""Write a private Compose overlay. Never connect to the upstream."""
import argparse
import os
from pathlib import Path

from core.deployment import origin, valid_name


def prepare(folder, application, target, private_http=False):
    if not valid_name(application):
        raise ValueError("Choose a lowercase slug of up to 48 letters, digits or hyphens starting with a letter")
    target = origin(target)
    if target.startswith("http:") and not private_http:
        raise ValueError("Use HTTPS or explicitly allow HTTP for an isolated test network")
    path = folder / (".env.app-" + application)
    data = (f"POLICY_APP={application}\nTARGET_URL={target}\n"
            "WAF_MODE=shadow\nPOLICY_ALLOW_BLOCKS=0\n")
    with open(path, "x", opener=lambda p, f: os.open(p, f, 0o600)) as output:
        output.write(data)
    return path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("application")
    parser.add_argument("target", help="Origin only. Do not pass credentials.")
    parser.add_argument("--private-http", action="store_true")
    args = parser.parse_args()
    try:
        path = prepare(Path.cwd(), args.application, args.target, args.private_http)
    except (ValueError, FileExistsError) as exc:
        parser.error(str(exc))
    print(f"Created {path.name} for an isolated shadow pilot. Every engine block will be forwarded.")
    print(f"docker compose --env-file .env.staging --env-file {path.name} -f compose.staging.yml config --quiet")


if __name__ == "__main__":
    main()
