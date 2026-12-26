import json
import unittest
from unittest.mock import patch

from tests.test_reviews import client, publish, visit


class ReviewFilters(unittest.TestCase):
    def test_exact_rule_and_revision_filters_before_pagination(self):
        from datetime import datetime, timezone
        from storage.db import RequestLog, db
        c = client("filters")
        publish(c)
        for _ in range(4):
            visit(c)
        items = c.get("/api/reviews").json["items"]
        with c.application.app_context():
            for i, rule in enumerate(["PROFILEXTYPE", "PROFILE_TYPE_MORE"]):
                log = db.session.get(RequestLog, items[i]["id"])
                log.rules_fired = json.dumps([rule, "@shadow:BLOCK"])
            db.session.commit()
        publish(c, 1)
        visit(c)
        path = "/api/reviews?rule=PROFILE_TYPE&revision=1"
        self.assertEqual(c.get(path + "&day=" + datetime.now(timezone.utc).date().isoformat()
                               ).json["labels"], {"pending": 2})
        with patch("api.reviews.WINDOW", 1):
            page = c.get(path).json
            self.assertEqual(page["items"][0]["id"], items[2]["id"])
            older = c.get(path + "&before=" + str(page["before"])).json
            self.assertEqual(older["items"][0]["id"], items[3]["id"])
            self.assertIsNone(older["before"])
        self.assertEqual(len(c.get("/api/reviews?revision=2").json["items"]), 1)
        self.assertFalse(c.get("/api/reviews?revision=0").json["items"])
        self.assertFalse(client("elsewhere").get(path).json["items"])
        self.assertEqual(client("filters", "viewer").get(path).status_code, 403)
        for query in ("rule=", "rule=%25", "rule=@shadow:BLOCK", "rule=X&rule=Y",
                      "rule=" + "A"*65, "revision=-1", "revision=2147483648",
                      "revision=2&revision=1", "revision=1.2"):
            self.assertEqual(c.get("/api/reviews?" + query).status_code, 400)


if __name__ == "__main__":
    unittest.main()
