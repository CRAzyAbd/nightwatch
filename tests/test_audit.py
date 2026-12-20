import os
import unittest

from app import create_app


class AuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = create_app().test_client()

    def login(self, role):
        session = self.client.post("/auth/login", json={
            "username": role, "password": os.environ[role.upper() + "_PASSWORD"]})
        return {"Authorization": "Bearer " + session.json["token"]}

    def test_private_fields_and_permissions(self):
        self.client.post("/auth/login", json={"username": "private", "password": "private"})
        viewer = self.login("viewer")
        self.assertEqual(self.client.get("/api/audit", headers=viewer).status_code, 403)
        admin = self.login("admin")
        response = self.client.get("/api/audit", headers=admin)
        self.assertEqual(response.status_code, 200)
        self.assertIn("no-store", response.headers["Cache-Control"])
        self.assertNotIn(b"private", response.data)
        self.assertNotIn(admin["Authorization"][7:].encode(), response.data)
        self.assertTrue(any(r["status"] == 403 and r["role"] == "viewer" for r in response.json["events"]))

    def test_action_and_cursor(self):
        headers = self.login("admin")
        for op in ("add", "remove"):
            response = self.client.post("/api/blocklist/" + op, headers=headers,
                                        json={"ip": "192.0.2.17", "reason": "private"})
            self.assertEqual(response.status_code, 200)
        event = self.client.get("/api/audit?limit=1", headers=headers).json["events"][0]
        self.assertEqual(event["target_ip"], "192.0.2.17")
        self.assertEqual(event["action"], "api.remove_from_blocklist")
        previous = self.client.get(f"/api/audit?limit=1&before={event['id']}", headers=headers)
        self.assertEqual(previous.json["events"][0]["action"], "api.add_to_blocklist")
        self.assertNotIn(b"private", previous.data)


if __name__ == "__main__":
    unittest.main()
