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


MAX_BODY = 1_000_000


def _no_nan(tok: str):
    raise ValueError(f"non-finite JSON number {tok!r}")


def _strict_json(raw: bytes):
    def no_dupes(pairs):
        d = {}
        for k, v in pairs:
            if k in d:
                raise ValueError(f"duplicate key {k!r}")
            d[k] = v
        return d
    return json.loads(raw.decode("utf-8"), object_pairs_hook=no_dupes, parse_constant=_no_nan)


class handler(BaseHTTPRequestHandler):
    timeout = 30

    def log_message(self, *a):
        pass

    def _send(self, code, body=None, headers=None):
        if code >= 400 and getattr(self, "command", "") == "POST" and not getattr(self, "_body_read", False):
            try:
                n = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                n = -1
            if 0 < n <= 65_536:
                self._body_read = True
                try:
                    self.rfile.read(n)
                except OSError:
                    pass
            elif n != 0:
                self.close_connection = True
        data = json.dumps(body, allow_nan=False).encode("utf-8") if body is not None else b""
        self.send_response(code)
        if data:
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if data:
            self.wfile.write(data)

    def _not_allowed(self):
        self._send(405, {"error": "method not allowed"}, {"Allow": "POST"})

    do_GET = do_DELETE = do_PUT = do_PATCH = do_OPTIONS = _not_allowed

    def do_HEAD(self):
        self.send_response(405)
        self.send_header("Allow", "POST")
        self.send_header("Content-Length", "0")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()

    def do_POST(self):
        want = os.environ.get("VECTOCHECK_DOWNSTREAM_TOKEN", "")
        got = self.headers.get("Authorization", "")
        if len(want) < 32 or not hmac.compare_digest(got.encode(), f"Bearer {want}".encode()):
            return self._send(401, {"error": "unauthorized"})
        kind = parse_qs(urlparse(self.path).query).get("server", [""])[0]
        if kind not in mock_server.TOOLS:
            return self._send(404, {"error": "server must be mail or pay"})
        if self.headers.get("Content-Type", "").split(";")[0].strip().lower() != "application/json":
            return self._send(415, {"error": "Content-Type must be application/json"})
        raw_len = self.headers.get("Content-Length")
        if raw_len is None:
            return self._send(411, {"error": "Content-Length required"})
        try:
            n = int(raw_len)
        except ValueError:
            return self._send(400, {"error": "invalid Content-Length"})
        if n < 0:
            return self._send(400, {"error": "invalid Content-Length"})
        if n > MAX_BODY:
            return self._send(413, {"error": "body too large"})
        self._body_read = True
        try:
            msg = _strict_json(self.rfile.read(n))
        except (ValueError, UnicodeDecodeError, RecursionError):
            return self._send(400, {"error": "bad JSON"})
        resp = mock_server.handle(kind, msg)
        self._send(202 if resp is None else 200, resp)
