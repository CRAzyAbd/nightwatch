import json
import unittest
from unittest.mock import patch

from core import engine


class ContextTests(unittest.TestCase):
    @patch.object(engine, "ML_AVAILABLE", False)
    def test_first_match_location_shape_and_rule_floor(self):
        for req, expected in [
            (dict(url="/blog/{{ sample.title }}"), "path.terminal_dotted"),
            (dict(url="/blog/{{ sample.title }}/post"), "path.embedded_dotted"),
            (dict(url="/blog/{{ sample.title }}?a=1"), "path.embedded_dotted"),
            (dict(url="/blog/{{ sample.title() }}"), "path.expression"),
            (dict(url="/docs%3F/{{ sample }}"), "path.placeholder"),
            (dict(url="/docs%3F/?q={{ sample }}"), "query.placeholder"),
            (dict(url="/{{ sample }}"), "path.placeholder"),
            (dict(url="/page?q=%7B%7Bsample%7D%7D"), "query.placeholder"),
            (dict(url="/page", body="{{ sample.title }}"), "body.expression"),
            (dict(url="/page", headers={"X-Note": "{{sample}}"}), "header.placeholder"),
            (dict(url="/sample/.env?view=1"), "path.path_component"),
            (dict(url="/sample.env.example"), "path.embedded_name"),
            (dict(url="/?name=sample.env"), "query.sensitive_reference"),
            (dict(url="/sample", body="web.config"), "body.sensitive_reference"),
        ]:
            result = engine.analyze(req, route_policy=(None, "monitor"))
            self.assertTrue(result["blocked"])
            contexts = [r["context"] for r in result["matched_rules"] if "context" in r]
            self.assertEqual(contexts, [expected])
            self.assertEqual([r["location"] for r in result["matched_rules"] if "context" in r],
                             [expected.split(".")[0]])
            self.assertNotIn("sample", json.dumps(result["matched_rules"]))


if __name__ == "__main__":
    unittest.main()
