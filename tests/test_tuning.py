import unittest
from unittest.mock import patch

from tests.test_reviews import client, publish, visit


class TuningTests(unittest.TestCase):
    def test_old_conflicts_survive_pagination_and_corrections(self):
        c = client("historycheck")
        publish(c)
        for _ in range(4):
            visit(c)
        rows = c.get("/api/reviews").json["items"]
        for row in rows[:3]:
            self.assertEqual(c.post(f"/api/reviews/{row['id']}", json=dict(base=0, label="benign")).status_code, 201)
        path = f"/api/reviews/{rows[-1]['id']}"
        with patch("api.reviews.WINDOW", 3):
            for version, label in enumerate(("uncertain", "malicious", "benign")):
                advice = c.get("/api/reviews/recommendations").json
                self.assertEqual(advice["considered"], 3)
                self.assertEqual(advice["held_routes"], 1)
                self.assertFalse(advice["suggestions"])
                self.assertEqual(c.post(path, json=dict(base=version, label=label)).status_code, 201)
            advice = c.get("/api/reviews/recommendations").json
            self.assertEqual(advice["held_routes"], 0)
            self.assertEqual(advice["suggestions"][0]["cases"], 3)
            self.assertEqual(c.get("/api/policies").json["version"], 1)


if __name__ == "__main__":
    unittest.main()
