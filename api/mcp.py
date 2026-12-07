"""Vercel serverless function: the VectoCheck MCP gateway at /mcp (and /api/mcp).
All logic is in tools/vectocheck/vectocheck/gateway; see docs/GATEWAY.md for setup."""
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
for _sub in ("tools/vectocheck", "verifiers/python", "runtimes/python"):
    if str(_ROOT / _sub) not in sys.path:
        sys.path.insert(0, str(_ROOT / _sub))

from http.server import BaseHTTPRequestHandler  # noqa: E402

from vectocheck.gateway.vercel import build_handler  # noqa: E402

_Gateway = build_handler()


# Vercel's Python builder finds the entry point by reading this file's syntax: it needs a top-level
# class named `handler` that subclasses BaseHTTPRequestHandler. An assignment such as
# `handler = build_handler()` is not detected, and the function is silently left out (404).
class handler(_Gateway, BaseHTTPRequestHandler):
    pass
