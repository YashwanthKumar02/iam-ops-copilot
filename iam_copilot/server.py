"""Webhook receiver for monitoring tools, plus a read API.

POST /webhook/dynatrace  body from a Dynatrace custom-integration template, e.g.
  {"ProblemID": "{ProblemID}", "ProblemTitle": "{ProblemTitle}", "State": "{State}",
   "ImpactedEntity": "{ImpactedEntity}", "ProblemSeverity": "{ProblemSeverity}"}
GET  /incidents          stored incidents with triage notes and ticket refs
GET  /healthz
If WEBHOOK_TOKEN is set, POSTs must send the same value in X-Webhook-Token.
"""
import hmac
import json
import os
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import pipeline, store
from .correlate import correlate
from .detect import signal

MAX_BODY = 64 * 1024
SEVERITY = {"AVAILABILITY": "P1", "ERROR": "P2", "PERFORMANCE": "P3", "RESOURCE_CONTENTION": "P3"}


def dynatrace_signal(body):
    for field in ("ProblemID", "ProblemTitle", "State"):
        if not isinstance(body.get(field), str) or not body[field]:
            raise ValueError(f"missing field {field}")
    entity = str(body.get("ImpactedEntity") or "unknown")[:200]
    return signal("dynatrace_problem", SEVERITY.get(str(body.get("ProblemSeverity", "")).upper(), "P3"),
                  int(time.time()), f"Dynatrace {body['ProblemID']}: {body['ProblemTitle'][:300]}", app=entity)


def make_handler(db_path, outbox):
    class Handler(BaseHTTPRequestHandler):
        def reply(self, code, obj):
            data = json.dumps(obj, indent=1).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if self.path == "/healthz":
                return self.reply(200, {"ok": True})
            if self.path == "/incidents":
                return self.reply(200, store.list_incidents(store.connect(db_path)))
            self.reply(404, {"error": "not found"})

        def do_POST(self):
            if self.path != "/webhook/dynatrace":
                return self.reply(404, {"error": "not found"})
            token = os.environ.get("WEBHOOK_TOKEN")
            if token and not hmac.compare_digest(self.headers.get("X-Webhook-Token", ""), token):
                return self.reply(401, {"error": "bad token"})
            length = int(self.headers.get("Content-Length") or 0)
            if not 0 < length <= MAX_BODY:
                return self.reply(413 if length else 400, {"error": "body size"})
            try:
                body = json.loads(self.rfile.read(length))
                if not isinstance(body, dict):
                    raise ValueError("body must be a JSON object")
                if body.get("State") not in (None, "OPEN"):
                    return self.reply(200, {"ignored": f"state {body['State']}"})
                sig = dynatrace_signal(body)
            except ValueError as e:  # includes JSONDecodeError
                return self.reply(400, {"error": str(e)})
            done = pipeline.handle(store.connect(db_path), correlate([sig]), outbox=outbox)
            self.reply(200, {"incident": done[0]["key"], "ticket": done[0]["ticket"], "triage": done[0]["triage"]})

        def log_message(self, fmt, *args):
            pass

    return Handler


def serve(db_path, port=8090, outbox="outbox"):
    httpd = ThreadingHTTPServer(("127.0.0.1", port), make_handler(db_path, outbox))
    print(f"listening on http://127.0.0.1:{port}")
    httpd.serve_forever()
