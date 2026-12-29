"""Defensive regressions for the proxy, operator boundary and service failures."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
import unittest
from unittest.mock import patch

from redis.exceptions import ConnectionError as CacheDown
from sqlalchemy.exc import OperationalError

from app import create_app
from core.engine import analyze
from core.limits import count_attempt
from core.threat_intel import check_ip
from storage.db import db_block_ip, db_check_ip, db_unblock_ip, get_recent_logs


class OperationsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.token = "example-scrape-token-for-unit-tests-only"
        with patch.dict(os.environ, METRICS_TOKEN=cls.token):
            cls.app = create_app()
        cls.client = cls.app.test_client()

    def test_events_are_opt_in_and_exclude_request_data(self):
        with patch("api.operations.os.write") as write, patch("api.proxy.block_ip"):
            self.client.get("/private?token=hidden", headers={"X-Test": "<script>hidden</script>"})
            write.assert_not_called()
            with patch.dict(self.app.config, SECURITY_EVENTS=True):
                write.side_effect = lambda fd, line: len(line)
                self.client.get("/private?token=hidden", headers={"X-Test": "<script>hidden</script>"},
                                environ_base={"REMOTE_ADDR": "192.0.2.112"})
                line = write.call_args.args[1]
                self.assertTrue(line.endswith(b"\n"))
                self.assertNotRegex(line.decode(), "private|hidden|192[.]0|X-Test|script")
                event = json.loads(line)
                self.assertEqual(event["verdict"], "BLOCK")
                self.assertTrue(event["rules"])
                write.side_effect = BrokenPipeError
                self.assertEqual(self.client.get("/private", headers={"X-Test": "<script>x</script>"}).status_code, 403)

    def test_form_field_names(self):
        for field in ("id", "type", "directory", "pwd", "category"):
            with self.subTest(field=field):
                for req in ({"url": f"/store?item=books&{field}=42"},
                            {"method": "POST", "body": f"item=books&{field}=42"}):
                    self.assertEqual(analyze(req)["verdict"], "ALLOW")

    def test_limits_are_atomic(self):
        def attempt(_):
            return count_attempt("test", "192.0.2.17", 60, 10)
        with ThreadPoolExecutor(max_workers=8) as pool:
            counts = list(pool.map(attempt, range(100)))
        self.assertEqual(sum(n <= 10 for n in counts), 10)

    def test_management_lookup_has_no_rate_side_effect(self):
        with self.app.app_context(), patch("core.threat_intel.check_rate_limit") as limit:
            check_ip("192.0.2.32", inspect_only=True)
            limit.assert_not_called()

    def test_manual_block_survives_automation(self):
        with self.app.app_context():
            db_block_ip("192.0.2.8", reason="operator")
            db_block_ip("192.0.2.8", reason="rate", ttl_minutes=1, auto=True)
            self.assertEqual(db_check_ip("192.0.2.8")["reason"], "operator")
            db_unblock_ip("192.0.2.8")

    def test_dashboard_policy_scope(self):
        for path in ("/ui", "/ui/", "/dashboard/index.html"):
            with self.client.get(path) as page:
                self.assertEqual(page.status_code, 200)
                policy = page.headers["Content-Security-Policy"]
                self.assertIn("script-src 'sha256-", policy)
                self.assertIn("script-src-attr 'none'", policy)
                self.assertNotRegex(page.get_data(as_text=True), r' on[a-z]+="')
        with patch("api.proxy._forward_request", return_value="ok"):
            self.assertNotIn("Content-Security-Policy", self.client.get("/home").headers)

    def test_separate_listener_boundaries(self):
        with patch.dict(os.environ, SPLIT_INGRESS="1"):
            self.assertEqual(self.client.get("/ui", headers={"X-Nightwatch-Surface": "traffic"}).status_code, 404)
            self.assertEqual(self.client.get("/books", headers={"X-Nightwatch-Surface": "operator"}).status_code, 404)

    def test_cache_failure_stops_forwarding(self):
        with patch("core.threat_intel.count_attempt", side_effect=CacheDown()), patch("api.proxy._forward_request") as call:
            self.assertEqual(self.client.get("/books").status_code, 503)
            call.assert_not_called()

    def test_database_readiness_is_separate_from_liveness(self):
        with patch("api.operations.db.session.execute", side_effect=OperationalError("private", None, None)):
            result = self.client.get("/readyz")
            self.assertEqual(result.status_code, 503)
            self.assertNotIn(b"private", result.data)
            self.assertEqual(self.client.get("/api/health").status_code, 200)

    def test_prediction_cost_and_decision_sources(self):
        from api.operations import MODEL, PREDICTION, observe_decision
        from core import engine
        with self.app.test_request_context(), patch.object(engine, "ML_AVAILABLE", True), patch.object(engine, "_ensemble") as model:
            model.predict.return_value = {"attack_probability": .99}
            count = MODEL.labels("unchanged")._value.get()
            failed = MODEL.labels("failed")._value.get()
            result = analyze({"url": "/catalog"}, record_drift=False)
            self.assertTrue(result["ml_review"])
            observe_decision(result, "engine")
            self.assertEqual(MODEL.labels("unchanged")._value.get(), count + 1)
            model.predict.side_effect = ValueError
            observe_decision(analyze({"url": "/catalog"}), "engine")
            self.assertEqual(MODEL.labels("failed")._value.get(), failed + 1)
            self.assertGreater(PREDICTION._sum.get(), 0)

    def test_scrape_token_and_log_privacy(self):
        with patch("api.proxy._forward_request", return_value="ok"):
            self.assertEqual(self.client.get("/items?customer=private-value").status_code, 200)
        with self.app.app_context():
            self.assertEqual(get_recent_logs(limit=1)[0]["url"], "/items")
        self.assertEqual(self.client.get("/metrics").status_code, 401)
        r = self.client.get("/metrics", headers={"Authorization": "Bearer " + self.token})
        self.assertEqual(r.status_code, 200)
        self.assertIn(b"nightwatch_proxy_seconds_bucket", r.data)
        for name in ("ip", "policy", "engine", "storage", "upstream"):
            self.assertRegex(r.data.decode(), rf'nightwatch_stage_seconds_count\{{stage="{name}"\}} [1-9]')
        self.assertNotIn(b"private-value", r.data)
        self.assertNotIn(b"/items", r.data)

    def test_sampled_trace_is_local_and_redacted(self):
        inbound = {"Traceparent": "untrusted", "Baggage": "client-secret", "Tracestate": "a=b",
                   "X-Nightwatch-Trace-Id": "spoofed"}
        with (patch.dict(self.app.config, TRACE_PERCENT=100),
              patch("api.proxy.req_lib.request") as upstream,
              self.assertLogs(self.app.logger, "INFO") as logs):
            reply = upstream.return_value
            reply.status_code, reply.content = 200, b"ok"
            reply.raw.headers = inbound
            response = self.client.get("/private?customer=alice", headers=inbound)
        sent = {k.lower(): v for k, v in upstream.call_args.kwargs["headers"].items()}
        trace = json.loads(next(line.split("proxy_trace ")[1] for line in logs.output if "proxy_trace " in line))
        self.assertEqual(response.headers["X-Nightwatch-Trace-Id"], trace["trace_id"])
        self.assertRegex(sent["traceparent"], "^00-[0-9a-f]{32}-[0-9a-f]{16}-01$")
        self.assertEqual(sent["traceparent"], f"00-{trace['trace_id']}-{trace['span_id']}-01")
        self.assertEqual(set(trace["stage_us"]), {"ip", "policy", "engine", "storage", "upstream"})
        for key in inbound:
            self.assertNotIn(inbound[key], sent.values())
            self.assertNotIn(inbound[key], response.headers.values())
        self.assertEqual(set(trace), {"trace_id", "span_id", "stage_us", "status", "total_us"})
        self.assertNotIn("alice", json.dumps(trace))

    def test_unsampled_context_is_stripped_when_tracing(self):
        with (patch.dict(self.app.config, TRACE_PERCENT=1), patch("api.operations.secrets.randbelow", return_value=99),
              patch("api.proxy.req_lib.request") as upstream):
            reply = upstream.return_value
            reply.status_code, reply.content = 200, b"ok"
            reply.raw.headers = {"X-Nightwatch-Trace-Id": "spoofed"}
            response = self.client.get("/books", headers={"Traceparent": "external"})
        self.assertNotIn("traceparent", {k.lower() for k in upstream.call_args.kwargs["headers"]})
        self.assertNotIn("X-Nightwatch-Trace-Id", response.headers)

    def test_login_limit_precedes_verification(self):
        with patch("api.auth.count_attempt", return_value=13), patch("api.auth.bcrypt.checkpw") as verify:
            self.assertEqual(self.client.post("/auth/login", json={}).status_code, 429)
            verify.assert_not_called()

    def test_request_size_limit(self):
        with patch.dict(self.app.config, MAX_CONTENT_LENGTH=16):
            self.assertEqual(self.client.post("/items", data=b"x" * 17).status_code, 413)


if __name__ == "__main__":
    unittest.main()
