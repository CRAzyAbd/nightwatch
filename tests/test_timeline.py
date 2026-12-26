from datetime import datetime
import unittest
from unittest.mock import patch

from storage.db import CaseEvent, Feedback, db
from tests.test_reviews import client, publish, visit


class TimelineTests(unittest.TestCase):
    def test_state_before_cursor_and_labels_in_history(self):
        c = client("timeline")
        publish(c)
        for _ in range(3):
            visit(c)
        root = "/api/reviews"
        ids = [item["id"] for item in c.get(root).json["items"]]

        def cases(state):
            return [r["id"] for r in c.get(root + "?state=" + state).json["items"]]

        url = root + "/" + str(ids[-1])
        timeline = url + "/timeline"
        self.assertEqual(c.get(timeline).json, dict(before=None, items=[]))
        self.assertEqual(cases("open"), ids)
        for i, action in enumerate(("claim", "resolve", "reopen", "claim")):
            self.assertEqual(c.post(url + "/workflow", json=dict(base=i, action=action)).status_code, 201)
            state = ["assigned", "resolved", "open", "mine"][i]
            self.assertIn(ids[-1], cases(state))
        with patch("api.reviews.WINDOW", 1):
            self.assertEqual(cases("assigned"), [ids[-1]])
            self.assertEqual(cases("mine"), [ids[-1]])
            self.assertEqual(cases("open"), ids[:1])
        for i, label in enumerate(("benign", "uncertain")):
            self.assertEqual(c.post(url, json=dict(base=i, label=label)).status_code, 201)
        with c.application.app_context():
            for model in (CaseEvent, Feedback):
                model.query.filter_by(case_id=ids[-1]).update({model.created: datetime(2026, 1, 1)})
            db.session.commit()
        with patch("api.workflow.PAGE", 2):
            events, params = [], {}
            for _ in range(3):
                page = c.get(timeline, query_string=params).json
                events.extend(page["items"])
                params["before"] = page["before"]
            self.assertIsNone(params["before"])
        self.assertEqual([e["value"] for e in events],
                         ["claim", "reopen", "resolve", "claim", "uncertain", "benign"])
        self.assertEqual(set(events[0]), {"actor", "kind", "timestamp", "value", "version"})
        for query in ("?state=unknown", "?state=open&state=mine"):
            self.assertEqual(c.get(root + query).status_code, 400)
        self.assertEqual(c.get(timeline + "?before=no").status_code, 400)
        self.assertEqual(client("other").get(timeline).status_code, 404)
        self.assertEqual(client("timeline", "viewer").get(timeline).status_code, 403)


if __name__ == "__main__":
    unittest.main()
