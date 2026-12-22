"""Only supported, independently checked contracts should reach a private draft."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from benchmark.draft_profile import draft
from benchmark.waf_data import parse


class ScreenTests(unittest.TestCase):
    def test_support_disjoint_and_mismatch(self):
        with TemporaryDirectory() as tmp:
            source, check, dest = [Path(tmp) / k for k in ("training", "validation", "profile")]

            def data(start, stop):
                return "".join(json.dumps(dict(label="benign", url=f"/books?page={i}")) + "\n"
                               for i in range(start, stop))

            source.write_text(data(0, 100))
            for window in (data(0, 100), data(100, 124) * 3,
                           data(100, 126) + '{"label":"benign","url":"/books?page=all"}\n'):
                check.write_text(window)
                with self.assertRaises(ValueError):
                    draft(source, dest, validation=check)
                self.assertFalse(dest.exists())
            check.write_text(data(100, 125))
            with self.assertRaises(ValueError):
                draft(source, dest, validation=check, structured=True)
            self.assertEqual(draft(source, dest, validation=check)["routes"], 1)
            self.assertEqual(json.loads(dest.read_text())["GET /books"]["numeric"], ["query.page"])

    def test_offline_request_conversion(self):
        row = dict(method="get", url="https://example.invalid/books?q=maps", body=None,
                   headers="Accept: text/html\r\nAccept: application/json")
        req = parse(row)
        self.assertEqual(req["url"], "/books?q=maps")
        self.assertEqual(req["headers"], {"accept": "text/html, application/json"})
        with self.assertRaises(ValueError):
            parse(dict(row, url="missing"))


if __name__ == "__main__":
    unittest.main()
