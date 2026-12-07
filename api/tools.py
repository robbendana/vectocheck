"""Vercel serverless function: the hosted VectoCheck connector at / (and /mcp-tools, /api/tools).
No sign-in, nothing stored; all logic is in tools/vectocheck/vectocheck/hosted.py. See docs/CONNECTOR.md."""
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
for _sub in ("tools/vectocheck", "verifiers/python", "runtimes/python"):
    if str(_ROOT / _sub) not in sys.path:
        sys.path.insert(0, str(_ROOT / _sub))

from http.server import BaseHTTPRequestHandler  # noqa: E402

from vectocheck.hosted import make_handler  # noqa: E402

_Tools = make_handler()


# Vercel's Python builder needs a top-level class named `handler` that subclasses
# BaseHTTPRequestHandler (see api/mcp.py).
class handler(_Tools, BaseHTTPRequestHandler):
    pass
