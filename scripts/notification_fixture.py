"""Simulate both metrics endpoints and a webhook on an isolated Compose network."""
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from time import monotonic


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

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        if self.path != "/notify" or not 0 < length <= 65536:
            self.reply(400)
            return
        data = json.loads(self.rfile.read(length))
        alerts = data["alerts"]
        if data["receiver"] != "nightwatch" or not alerts or not all(
                a["labels"]["alertname"] == "NightwatchUnavailable"
                and a["labels"]["severity"] == "critical" and a["annotations"]["action"]
                for a in alerts):
            self.reply(400)
            return
        if data["status"] == "firing" and self.server.phase == 0:
            self.server.phase = 1
            self.server.rejected = {a["fingerprint"] for a in alerts}
            print("Declined first firing delivery with HTTP 503")
            self.reply(503)
            return
        if data["status"] == "firing" and self.server.phase == 1:
            if not self.server.rejected.issubset({a["fingerprint"] for a in alerts}):
                self.reply(400)
                return
            self.server.phase = 2
            print("Accepted retry and restored metrics")
        if data["status"] == "resolved" and self.server.phase == 2:
            if self.server.rejected.issubset({a["fingerprint"] for a in alerts if a["status"] == "resolved"}):
                self.server.phase = 3
                print("Verified matching resolution")
        self.reply(200)


if __name__ == "__main__":
    with HTTPServer(("0.0.0.0", 8000), Receiver) as server:
        server.phase = 0
        server.timeout = 1
        deadline = monotonic() + 210
        while server.phase != 3 and monotonic() < deadline:
            server.handle_request()
        if server.phase != 3:
            raise SystemExit(f"Notification check timed out at phase {server.phase}")
