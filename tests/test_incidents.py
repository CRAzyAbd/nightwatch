import json
import unittest
from unittest.mock import patch

from core.alerts import incidents
from tests.test_alert_groups import case
from tests.test_reviews import client, PROFILE


class IncidentTests(unittest.TestCase):
    def test_three_distinct_cases_same_source_and_rules(self):
        sources = dict.fromkeys(range(6), "192.0.2.3")
        rows = [case(0),case(1),case(2,path="/other")]
        report = incidents(rows, sources)
        self.assertEqual(report["groups"][0]["routes"], 2)
        self.assertEqual(report["groups"][0]["ids"], [2,1,0])
        self.assertNotIn("192.0", str(report))
        for change in (dict(shadow=False), dict(revision=2), dict(rules=["A"]), dict(path="/catalog"),
                       dict(label="benign"), dict(workflow=dict(state="assigned", version=1)),
                       dict(path="/x"*250), dict(timestamp=case(300)["timestamp"])):
            report = incidents(rows[:2]+[rows[2]|change], sources)
            self.assertEqual(report["rows"], 3)
        for value in ("unknown","0.0.0.0","192.0.2.4"):
            self.assertEqual(incidents(rows, sources | {1:value})["incidents"], 0)

    def test_scope_and_no_implicit_case_changes(self):
        c = client("incident")
        routes = json.loads(PROFILE)
        routes["GET /books"] = routes["GET /posts"]
        res = c.post("/api/policies",json=dict(base=0,mode="known_routes",document=json.dumps(routes)))
        self.assertEqual(res.status_code,201)
        with patch("api.proxy._forward_request",return_value="ok"):
            for path in ("/books","/posts","/books"):
                c.application.test_client().get(path+"?page=latest")
        url = "/api/reviews?group=incidents"
        data = c.get(url).json
        group = data.pop("grouping")
        self.assertEqual(data,c.get("/api/reviews").json)
        self.assertEqual(group["incidents"],1)
        self.assertNotIn("127.0.0.1",str(data))
        self.assertEqual(client("incident","viewer").get(url).status_code,403)
        self.assertFalse(client("other").get(url).json["items"])
        with patch("api.reviews.WINDOW",2):
            self.assertEqual(c.get(url).json["grouping"]["incidents"],0)
        self.assertEqual(c.get(url+"&group=5m").status_code,400)
        first = data["items"][0]["id"]
        self.assertEqual(c.post(f"/api/reviews/{first}/workflow",json=dict(action="claim",base=0)).status_code,201)
        self.assertEqual(c.get(url).json["grouping"]["incidents"],0)


if __name__ == "__main__":
    unittest.main()
