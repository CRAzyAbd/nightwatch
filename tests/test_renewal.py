import tempfile
from pathlib import Path
import unittest
from unittest.mock import Mock

from scripts.renew_tls import renew, issue, stamp


class RenewalTests(unittest.TestCase):
    def test_preserve_custom(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            (folder / "server.crt").write_text("external")
            self.assertFalse(renew(folder, True))
            self.assertEqual((folder / "server.crt").read_text(), "external")
            issue(folder)
            (folder / "server.crt").write_text("changed")
            with self.assertRaises(RuntimeError):
                renew(folder, True)

    def test_rollback(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            issue(folder)
            original = stamp(folder)
            callback = Mock(side_effect=[RuntimeError("reload"), None])
            self.assertFalse(renew(folder, False, callback))
            with self.assertRaisesRegex(RuntimeError, "reload"):
                renew(folder, True, callback)
            self.assertEqual(stamp(folder), original)
            self.assertEqual(callback.call_count, 2)


if __name__ == "__main__":
    unittest.main()
