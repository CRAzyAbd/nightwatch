"""Sign exact inventory bytes or check a detached signature against a separate trusted key."""
import argparse
import json
from pathlib import Path
import subprocess as sp


def signature_path(inventory):
    return inventory.with_name(inventory.name + ".sig")


def sign(inventory, key):
    data = inventory.read_bytes()
    signature = sp.check_output(["openssl", "dgst", "-sha256", "-sign", str(key.resolve())], input=data)
    with signature_path(inventory).open("xb") as stream:
        stream.write(signature)


def load_inventory(inventory, trusted_key=None, **json_options):
    data = inventory.read_bytes()
    if trusted_key is not None:
        sp.run(["openssl", "dgst", "-sha256", "-verify", str(trusted_key.resolve()),
                "-signature", str(signature_path(inventory).resolve())], input=data, check=True, stdout=sp.DEVNULL)
    # Parse precisely the bytes passed to OpenSSL, even if the path changes.
    return json.loads(data, **json_options)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("sign", "verify"))
    parser.add_argument("inventory", type=Path)
    parser.add_argument("key", type=Path)
    args = parser.parse_args()
    if args.action == "sign":
        sign(args.inventory, args.key)
        print(signature_path(args.inventory))
    else:
        load_inventory(args.inventory, args.key)
