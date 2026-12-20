"""Small inert records only. No public dataset is required in CI."""
import unittest
from collections import Counter
from unittest.mock import patch
from benchmark import field_validation as field


class FieldTests(unittest.TestCase):
    def test_intervention_metadata_is_excluded(self):
        row = (b"--abc-A--\nmeta\n--abc-B--\nGET /books HTTP/1.1\nCookie: private\n"
               b"Accept: text/html\n--abc-F--\nHTTP/1.1 403\n--abc-H--\nAction: Intercepted\n--abc-Z--\n")
        counts = Counter()
        requests = list(field.intercepted(row + row.replace(b"Intercepted", b"Observed"), counts))
        self.assertEqual(counts, {"transactions": 2, "intercepted": 1})
        self.assertEqual(requests, [{"method": "GET", "url": "/books", "body": "",
                                     "headers": {"accept": "text/html"}}])

    def test_metrics(self):
        rows = ['{"url":"/","label":"benign"}', '{"url":"/a","label":"malicious"}',
                '{"url":"/b","label":"malicious"}']
        with patch.object(field, "decide", side_effect=["ALLOW", "BLOCK", "MONITOR"]):
            report = field.labelled(rows)
        self.assertEqual(report["recall"], 0.5)
        self.assertEqual(report["precision"], 1)
        self.assertEqual(report["false_block_rate"], 0)

    def test_no_credentials_or_one_class(self):
        with self.assertRaisesRegex(ValueError, "^Invalid record at line 1$"):
            field.labelled(['{"url":"/","label":"benign","headers":{"Authorization":"example"}}'])
        with self.assertRaisesRegex(ValueError, "Both"):
            field.labelled([])


if __name__ == "__main__":
    unittest.main()
