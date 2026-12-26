from datetime import datetime, timedelta, timezone
import unittest
from unittest.mock import patch

from core.alerts import group_page
from tests.test_reviews import client, publish, visit


def case(i, **overrides):
    instant = datetime(2026, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=i)
    return dict(id=i, timestamp=instant.isoformat(), method="GET", path="/catalog", revision=1,
                workflow=dict(state="open", version=0), label="pending", rules=["A", "B"],
                shadow=True) | overrides


class AlertGroups(unittest.TestCase):
    def test_window_is_anchored_and_rule_order_is_irrelevant(self):
        data = group_page([case(0), case(299), case(300), case(599, rules=["B", "A"])])
        self.assertEqual([g["ids"] for g in data["groups"]], [[599, 300], [299, 0]])
        self.assertEqual(data["collapsed"], 2)
        self.assertEqual(group_page([])["groups"], [])

    def test_distinct_work_and_ambiguous_paths_stay_separate(self):
        for diff in (dict(path="/other"), dict(method="POST"), dict(revision=2), dict(shadow=False),
                     dict(rules=["A"]), dict(label="malicious"), dict(label="benign"),
                     dict(workflow=dict(state="assigned", version=1)),
                     dict(workflow=dict(state="open", version=3))):
            self.assertEqual(group_page([case(1), case(2, **diff)])["rows"], 2)
        for diff in (dict(path="x"*500), dict(rules=[]), dict(label="uncertain")):
            self.assertEqual(group_page([case(1, **diff), case(2, **diff)])["rows"], 2)

    def test_scope_paging_and_original_counts_are_preserved(self):
        c = client("alerts")
        publish(c)
        for _ in range(4):
            visit(c)
        root = "/api/reviews"
        url = root + "?group=5m"
        with patch("api.reviews.WINDOW", 3):
            page = c.get(url).json
            groups = page.pop("grouping")
            self.assertEqual(page, c.get(root).json)
            self.assertEqual(groups["collapsed"], 2)
            self.assertEqual(sorted(groups["groups"][0]["ids"]), sorted(i["id"] for i in page["items"]))
            older = c.get(url + "&before=" + str(page["before"])).json
            self.assertEqual(older["grouping"]["collapsed"], 0)
            self.assertEqual(older["labels"], {"pending": 1})
        self.assertNotIn("last", str(page))
        self.assertEqual(client("separate").get(url).json["grouping"]["groups"], [])
        self.assertEqual(client("alerts", "viewer").get(url).status_code, 403)
        for bad in ("1d", "", "5m&group=5m"):
            self.assertEqual(c.get(root + "?group=" + bad).status_code, 400)


if __name__ == "__main__":
    unittest.main()
