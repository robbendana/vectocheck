"""Entry point for a serverless deployment (Vercel's Python runtime; see api/mcp.py and docs/GATEWAY.md).

Configuration comes from environment variables, never from the request:
  VECTOCHECK_GATEWAY_CONFIG        path of the gateway config, relative to the repository root
  VECTOCHECK_GATEWAY_TOKENS        client bearer tokens (required: without them every request is refused)
  VECTOCHECK_GATEWAY_ADMIN_TOKENS  approver tokens (optional; enables /admin)
  VECTOCHECK_GATEWAY_STATE         writable folder for the audit log and approvals (default /tmp/vectocheck-gateway)
  VECTOCHECK_AUDIT_KEY                 hex HMAC key for the audit chain (recommended)

Serverless limits, stated plainly: each instance keeps its own sessions, audit log and approvals in
/tmp, which is wiped when the instance is recycled. Decisions are still enforced on every call; what
you lose is durability of the log and approvals across instances. See docs/GATEWAY.md.
"""
from __future__ import annotations

import json
import os
import sys
from http.server import BaseHTTPRequestHandler
from pathlib import Path

from .config import load_config
from .core import Gateway
from .http_transport import ADMIN_ENV, TOKENS_ENV, make_handler, parse_tokens

REPO = Path(__file__).resolve().parents[4]
DEFAULT_CONFIG = "deploy/vercel/vectocheck-gateway.json"


def _unavailable(reason: str):
    sys.stderr.write(f"vectocheck-gateway unavailable: {reason}\n")

    class Unavailable(BaseHTTPRequestHandler):
        def _headers(self, length: int) -> None:
            self.send_header("Content-Length", str(length))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")

        def _no(self):
            data = json.dumps({"error": "gateway unavailable"}).encode()
            self.send_response(503)
            self.send_header("Content-Type", "application/json")
            self._headers(len(data))
            self.end_headers()
            self.wfile.write(data)

        def do_OPTIONS(self):
            self.send_response(204)
            self._headers(0)
            self.end_headers()

        do_GET = do_POST = do_DELETE = _no

        def log_message(self, *a):
            pass
    return Unavailable


def build_handler(env: dict | None = None):
    env = dict(os.environ if env is None else env)
    env.setdefault("VECTOCHECK_GATEWAY_STATE", "/tmp/vectocheck-gateway")
    if "VECTOCHECK_PUBLIC_URL" in env:
        env["VECTOCHECK_PUBLIC_URL"] = env["VECTOCHECK_PUBLIC_URL"].rstrip("/")
    try:
        tokens = parse_tokens(env.get(TOKENS_ENV), TOKENS_ENV)
        if not tokens:
            return _unavailable(f"set {TOKENS_ENV}")
        admin = parse_tokens(env.get(ADMIN_ENV), ADMIN_ENV)
        cfg = load_config(REPO / env.get("VECTOCHECK_GATEWAY_CONFIG", DEFAULT_CONFIG), env=env)
        gw = Gateway(cfg)
        return make_handler(gw, tokens, admin, loopback_only=False, allowed_origins=cfg.allowed_origins)
    except Exception as e:  # fail closed with a reason, never a stack trace
        return _unavailable(f"{type(e).__name__}: {str(e)[:300]}")
