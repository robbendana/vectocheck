"""Vercel serverless function: the demo's mock email and payments servers, /api/mock?server=mail|pay.

Like a real downstream, it only answers callers holding VECTOCHECK_DOWNSTREAM_TOKEN, so the AI
can't skip the gateway and call it directly. Nothing is sent anywhere; it is a mock."""
import hmac
import json
import os
import sys
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools/vectocheck/examples/gateway_demo"))
import mock_server  # noqa: E402


class handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body=None):
        data = json.dumps(body).encode() if body is not None else b""
        self.send_response(code)
        if data:
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        want = os.environ.get("VECTOCHECK_DOWNSTREAM_TOKEN", "")
        got = self.headers.get("Authorization", "")
        if len(want) < 32 or not hmac.compare_digest(got.encode(), f"Bearer {want}".encode()):
            return self._send(401, {"error": "unauthorized"})
        kind = parse_qs(urlparse(self.path).query).get("server", [""])[0]
        if kind not in mock_server.TOOLS:
            return self._send(404, {"error": "server must be mail or pay"})
        try:
            n = int(self.headers.get("Content-Length", "0"))
            msg = json.loads(self.rfile.read(min(n, 1_000_000)))
        except (ValueError, json.JSONDecodeError):
            return self._send(400, {"error": "bad JSON"})
        resp = mock_server.handle(kind, msg)
        self._send(202 if resp is None else 200, resp)
