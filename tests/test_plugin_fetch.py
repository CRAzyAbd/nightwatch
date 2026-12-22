from io import BytesIO
import hashlib
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

from scripts import check_wordpress as store


def failure(status):
    return HTTPError("https://example.invalid", status, "Fixture", {}, None)


class DownloadTests(unittest.TestCase):
    @patch.object(store, "sleep")
    def test_temporary_failure_then_cached_verification(self, pause):
        with TemporaryDirectory() as tmp, patch.object(store, "DIGEST", hashlib.sha256(b"ok").hexdigest()), \
                patch.object(store, "urlopen", side_effect=[failure(502), BytesIO(b"ok")]) as fetch:
            path = store.plugin(Path(tmp), None)
            self.assertEqual(store.plugin(Path(tmp), path), path)
            self.assertEqual(fetch.call_count, 2)
            pause.assert_called_once_with(2)
            path.write_bytes(b"changed")
            with self.assertRaises(RuntimeError):
                store.plugin(Path(tmp), path)

    @patch.object(store, "sleep")
    def test_permanent_errors_and_limit(self, pause):
        for code, count in ((404, 1), (429, 1), (503, 4)):
            with patch.object(store, "urlopen", side_effect=failure(code)) as fetch:
                with self.assertRaises(HTTPError):
                    store.download()
                self.assertEqual(fetch.call_count, count)
        self.assertEqual(pause.call_count, 3)

    @patch.object(store, "sleep")
    def test_only_pinned_release_as_final_fallback(self, pause):
        with patch.object(store, "RELEASE_DIGEST", hashlib.sha256(b"alternate").hexdigest()), \
                patch.object(store, "urlopen", side_effect=[failure(502) for _ in range(3)] + [BytesIO(b"alternate")]) as fetch:
            self.assertEqual(store.download(), b"alternate")
            self.assertTrue(fetch.call_args.args[0].startswith("https://github.com/woocommerce/woocommerce/releases/"))
            self.assertEqual(pause.call_count, 3)

    def test_wrong_download_never_persisted(self):
        with TemporaryDirectory() as tmp, patch.object(store, "urlopen", return_value=BytesIO(b"wrong")):
            with self.assertRaises(RuntimeError):
                store.plugin(Path(tmp), None)
            self.assertFalse(list(Path(tmp).iterdir()))


if __name__ == "__main__":
    unittest.main()
