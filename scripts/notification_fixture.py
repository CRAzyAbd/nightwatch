"""Simulate both metrics endpoints and a webhook on an isolated Compose network."""
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from time import monotonic


TARGETS = {"waf:8000", "peer:8000"}


class Receiver(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, status):
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; version=0.0.4")
        self.end_headers()

    def do_GET(self):
        if self.path != "/metrics" or self.headers.get("Authorization") != "Bearer fixture":
            self.reply(403)
        else:
            self.reply(200 if self.server.phase >= 2 else 503)
            if self.server.phase >= 2:
                pending = int(self.server.escalation is None)
                self.wfile.write(f"nightwatch_escalation_pending {pending}\n".encode())

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        if self.path != "/notify" or not 0 < length <= 65536:
            self.reply(400)
            return
        data = json.loads(self.rfile.read(length))
        alerts = data["alerts"]
        if (len(alerts) == 1 and alerts[0]["labels"].get("alertname") == "NightwatchCaseEscalated"):
            item = alerts[0]
            if (data["receiver"] != "nightwatch" or data.get("truncatedAlerts") or
                    item["labels"] != {"alertname": "NightwatchCaseEscalated", "severity": "warning"}
                    or not item["annotations"].get("action")):
                self.reply(400)
                return
            if item["status"] == "firing" and self.server.escalation is None:
                self.server.escalation = item["fingerprint"]
                print("Received one aggregate escalation across replicas")
            elif (item["status"] == "resolved" and self.server.escalation == item["fingerprint"]):
                self.server.cleared = True
                print("Verified escalation resolution")
            self.reply(200)
            return
        if data["receiver"] != "nightwatch" or not alerts or not all(
                a["labels"]["alertname"] == "NightwatchUnavailable"
                and a["labels"]["severity"] == "critical" and a["annotations"]["action"]
                for a in alerts):
            self.reply(400)
            return
        firing = {a["labels"]["instance"]: a["fingerprint"] for a in alerts if a["status"] == "firing"}
        resolved = {a["labels"]["instance"]: a["fingerprint"] for a in alerts if a["status"] == "resolved"}
        if (data.get("truncatedAlerts") or not (firing.keys() | resolved.keys()) <= TARGETS
                or len(firing) + len(resolved) != len(alerts)):
            self.reply(400)
            return
        state = self.server
        now = monotonic()
        if firing and state.phase == 0:
            state.phase = 1
            state.rejected = firing
            state.first = now
            print("Declined first firing delivery with HTTP 503")
            self.reply(503)
            return
        if firing and state.phase == 1:
            state.accepted.update(firing)
            if state.rejected.items() <= state.accepted.items() and set(state.accepted) == TARGETS:
                if len(set(state.accepted.values())) != len(TARGETS):
                    self.reply(400)
                    return
                state.phase = 2
                state.retry = now
                print("Accepted retry for both replicas and restored metrics")
        if resolved and state.phase == 2:
            state.resolved.update(resolved)
            if state.accepted == state.resolved and data["status"] == "resolved":
                state.phase = 3
                print("Verified matching resolution for both replicas")
                print(json.dumps(dict(first_delivery_s=round(state.first - state.started, 3),
                                      retry_s=round(state.retry - state.first, 3),
                                      resolution_s=round(now - state.retry, 3))))
        self.reply(200)


if __name__ == "__main__":
    with HTTPServer(("0.0.0.0", 8000), Receiver) as server:
        server.escalation = None
        server.cleared = False
        server.phase = 0
        server.timeout = 1
        server.accepted, server.resolved = {}, {}
        server.started = monotonic()
        deadline = server.started + 210
        while (server.phase != 3 or not server.cleared) and monotonic() < deadline:
            server.handle_request()
        if server.phase != 3 or not server.cleared:
            raise SystemExit(f"Notification check timed out at phase {server.phase}")
