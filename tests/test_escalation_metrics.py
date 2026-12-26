import os
import secrets
import unittest
from unittest.mock import patch

from sqlalchemy.exc import OperationalError
from tests.test_reviews import client, publish, visit


class EscalationMetricTests(unittest.TestCase):
    def test_active_handoffs_are_private_scoped_and_persistent(self):
        token = secrets.token_hex(24)
        headers = {"Authorization": "Bearer " + token}
        with patch.dict(os.environ, METRICS_TOKEN=token):
            c = client("incident")
            other = client("unrelated")
        def scrape(client):
            report = client.application.test_client().get("/metrics", headers=headers)
            self.assertEqual(report.status_code, 200)
            self.assertNotIn(b"incident", report.data)
            self.assertNotIn(b"posts", report.data)
            return report.data

        publish(c)
        visit(c)
        visit(c)
        urls = [f"/api/reviews/{item['id']}/workflow" for item in c.get("/api/reviews").json["items"]]
        metric = b"nightwatch_escalation_pending "
        self.assertIn(metric+b"0", scrape(c))
        for url in urls:
            for i, action in enumerate(("claim", "escalate")):
                self.assertEqual(c.post(url, json=dict(base=i, action=action)).status_code, 201)
        self.assertIn(metric+b"1", scrape(c))
        self.assertIn(metric+b"0", scrape(other))
        with patch("api.workflow.awaiting_acceptance", side_effect=OperationalError("private", None, None)):
            result = scrape(c)
            self.assertNotIn(metric, result)
            self.assertNotIn(b"private", result)
            self.assertIn(b"nightwatch_failures_total", result)
        for url, expected in zip(urls, (b"1", b"0"), strict=True):
            self.assertEqual(c.post(url, json=dict(base=2, action="accept")).status_code, 201)
            self.assertIn(metric+expected, scrape(c))


if __name__ == "__main__":
    unittest.main()
