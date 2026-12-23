from pathlib import Path
import subprocess as sp
from tempfile import TemporaryDirectory
import unittest

from scripts.release_signature import load_inventory, sign, signature_path


class ReleaseSignatures(unittest.TestCase):
    def test_exact_bytes_and_trusted_signer(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / "inventory.json"
            path.write_bytes(b'{"image":"fixture"}')
            key = Path(folder) / "private"
            public = Path(folder) / "trusted"
            other = Path(folder) / "other"
            for destination in (other, public):
                sp.run(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt",
                        "ec_paramgen_curve:prime256v1", "-out", key], check=True)
                sp.run(["openssl", "pkey", "-in", key, "-pubout", "-out", destination], check=True)
            sign(path, key)
            self.assertEqual(load_inventory(path, public), {"image": "fixture"})
            with self.assertRaises(FileExistsError):
                sign(path, key)
            with self.assertRaises(sp.CalledProcessError):
                load_inventory(path, other)
            path.write_bytes(path.read_bytes() + b"\n")
            with self.assertRaises(sp.CalledProcessError):
                load_inventory(path, public)
            signature_path(path).unlink()
            with self.assertRaises(sp.CalledProcessError):
                load_inventory(path, public)


if __name__ == "__main__":
    unittest.main()
