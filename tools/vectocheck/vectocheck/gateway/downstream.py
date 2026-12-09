"""MCP clients for the servers behind the gateway.

Both clients speak JSON-RPC 2.0 and expose `request(method, params) -> result`, raising
DownstreamError for any transport failure, timeout or JSON-RPC error. A downstream server's
own requests to us (sampling, elicitation, roots) are refused: it gets no authority through
the gateway beyond answering the calls the policy allowed.
"""
from __future__ import annotations

import json
import os
import queue
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from typing import Any

from .. import __version__
from .config import ServerSpec

CLIENT_INFO = {"name": "vectocheck-gateway", "version": __version__}
PROTOCOL = "2025-06-18"
MAX_LINE = 8_000_000
# Only these variables reach a stdio server unless the config passes more by name.
BASE_ENV = ("PATH", "HOME", "LANG", "LC_ALL", "SYSTEMROOT", "TMPDIR", "TEMP", "TMP", "PYTHONIOENCODING")


class DownstreamError(Exception):
    pass


def _no_nan(tok: str) -> Any:
    raise ValueError(f"non-finite JSON number {tok!r}")


def _strict_json(text: str) -> Any:
    def no_dupes(pairs):
        d = {}
        for k, v in pairs:
            if k in d:
                raise ValueError(f"duplicate key {k!r}")
            d[k] = v
        return d
    return json.loads(text, object_pairs_hook=no_dupes, parse_constant=_no_nan)


class _Base:
    spec: ServerSpec

    def __init__(self, spec: ServerSpec):
        self.spec = spec
        self._next = 0
        self._lock = threading.Lock()
        self.server_info: dict = {}
        self.protocol = PROTOCOL

    def _id(self) -> int:
        self._next += 1
        return self._next

    def initialize(self) -> None:
        res = self.request("initialize", {"protocolVersion": PROTOCOL, "capabilities": {}, "clientInfo": CLIENT_INFO})
        if not isinstance(res, dict):
            raise DownstreamError("initialize returned no result")
        self.server_info = res.get("serverInfo") or {}
        self.protocol = res.get("protocolVersion") or PROTOCOL
        self.notify("notifications/initialized", {})

    def list_tools(self) -> list[dict]:
        tools: list[dict] = []
        cursor = None
        for _ in range(100):  # bounded pagination
            res = self.request("tools/list", {"cursor": cursor} if cursor else {})
            page = res.get("tools") if isinstance(res, dict) else None
            if not isinstance(page, list):
                raise DownstreamError("tools/list returned no tools array")
            tools += [t for t in page if isinstance(t, dict) and isinstance(t.get("name"), str)]
            cursor = res.get("nextCursor")
            if not cursor:
                return tools
        raise DownstreamError("tools/list paginated more than 100 pages")

    def call_tool(self, name: str, arguments: dict) -> dict:
        res = self.request("tools/call", {"name": name, "arguments": arguments})
        if not isinstance(res, dict):
            raise DownstreamError("tools/call returned no result")
        return res

    # implemented by subclasses
    def request(self, method: str, params: dict) -> Any:  # pragma: no cover
        raise NotImplementedError

    def notify(self, method: str, params: dict) -> None:  # pragma: no cover
        raise NotImplementedError

    def close(self) -> None:
        pass


class StdioDownstream(_Base):
    def __init__(self, spec: ServerSpec):
        super().__init__(spec)
        env = {k: os.environ[k] for k in BASE_ENV if k in os.environ}
        env.update(spec.env)
        try:
            self.proc = subprocess.Popen(
                spec.command, cwd=str(spec.cwd) if spec.cwd else None, env=env,
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, encoding="utf-8", bufsize=1)
        except OSError as e:
            raise DownstreamError(f"could not start server {spec.name!r}: {e}") from None
        self._inbox: "queue.Queue[Any]" = queue.Queue()
        threading.Thread(target=self._read, daemon=True).start()
        threading.Thread(target=self._drain_stderr, daemon=True).start()

    def _read(self) -> None:
        try:
            self._read_lines()
        except (ValueError, OSError):  # pipe closed by close()
            pass
        self._inbox.put(None)

    def _read_lines(self) -> None:
        assert self.proc.stdout is not None
        for line in self.proc.stdout:
            if len(line) > MAX_LINE:
                continue
            line = line.strip()
            if not line:
                continue
            try:
                self._inbox.put(_strict_json(line))
            except (ValueError, RecursionError):
                continue  # not protocol; ignore

    def _drain_stderr(self) -> None:
        assert self.proc.stderr is not None
        try:
            for line in self.proc.stderr:
                sys.stderr.write(f"[{self.spec.name}] {line[:2000]}")
        except (ValueError, OSError):
            pass

    def _send(self, msg: dict) -> None:
        if self.proc.poll() is not None or self.proc.stdin is None:
            raise DownstreamError(f"server {self.spec.name!r} is not running")
        try:
            self.proc.stdin.write(json.dumps(msg, ensure_ascii=False, allow_nan=False) + "\n")
            self.proc.stdin.flush()
        except (BrokenPipeError, OSError):
            raise DownstreamError(f"server {self.spec.name!r} closed its input") from None

    def notify(self, method: str, params: dict) -> None:
        with self._lock:
            self._send({"jsonrpc": "2.0", "method": method, "params": params})

    def request(self, method: str, params: dict) -> Any:
        with self._lock:
            mid = self._id()
            self._send({"jsonrpc": "2.0", "id": mid, "method": method, "params": params})
            while True:
                try:
                    msg = self._inbox.get(timeout=self.spec.timeout)
                except queue.Empty:
                    raise DownstreamError(f"server {self.spec.name!r} did not answer {method} "
                                          f"within {self.spec.timeout:g}s") from None
                if msg is None:
                    raise DownstreamError(f"server {self.spec.name!r} exited")
                if not isinstance(msg, dict):
                    continue
                if "method" in msg:
                    if "id" in msg:  # a request from the server to us: refuse it
                        self._send({"jsonrpc": "2.0", "id": msg["id"],
                                    "error": {"code": -32601, "message": "not available through the VectoCheck gateway"}})
                    continue
                if msg.get("id") != mid:
                    continue
                if "error" in msg:
                    err = msg["error"] if isinstance(msg["error"], dict) else {}
                    raise DownstreamError(f"{method} failed: {str(err.get('message', 'error'))[:300]}")
                return msg.get("result")

    def close(self) -> None:
        try:
            if self.proc.stdin:
                self.proc.stdin.close()
            self.proc.wait(timeout=3)
        except Exception:
            self.proc.kill()
            self.proc.wait(timeout=3)
        for f in (self.proc.stdout, self.proc.stderr):
            try:
                if f:
                    f.close()
            except Exception:
                pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow redirects: urllib would resend our Authorization header to the new host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, f"redirect to {newurl} refused", headers, fp)


class HttpDownstream(_Base):
    """Streamable HTTP client: POST each message, accept a JSON or SSE answer, keep Mcp-Session-Id."""

    def __init__(self, spec: ServerSpec, opener: Any = None):
        super().__init__(spec)
        self.session_id: str | None = None
        self._opener = opener or urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
        self._initialized = False

    def _post(self, msg: dict, expect_id: Any) -> Any:
        headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
                   **self.spec.headers}
        if self._initialized:
            headers["MCP-Protocol-Version"] = self.protocol
        if self.session_id:
            headers["Mcp-Session-Id"] = self.session_id
        req = urllib.request.Request(self.spec.url, data=json.dumps(msg, allow_nan=False).encode("utf-8"), headers=headers,
                                     method="POST")
        try:
            with self._opener.open(req, timeout=self.spec.timeout) as resp:
                sid = resp.headers.get("Mcp-Session-Id")
                if sid:
                    self.session_id = sid
                ctype = (resp.headers.get("Content-Type") or "").split(";")[0].strip().lower()
                body = resp.read(MAX_LINE + 1)
        except urllib.error.HTTPError as e:
            raise DownstreamError(f"server {self.spec.name!r} answered HTTP {e.code}") from None
        except (urllib.error.URLError, OSError, TimeoutError) as e:
            raise DownstreamError(f"server {self.spec.name!r} unreachable: {getattr(e, 'reason', e)}") from None
        if len(body) > MAX_LINE:
            raise DownstreamError(f"server {self.spec.name!r} sent an answer over {MAX_LINE} bytes")
        if expect_id is None:
            return None
        text = body.decode("utf-8", errors="replace")
        msgs: list[Any] = []
        try:
            if ctype == "text/event-stream":
                data: list[str] = []
                for line in text.splitlines() + [""]:
                    if line.startswith("data:"):
                        data.append(line[5:].lstrip())
                    elif line == "" and data:
                        msgs.append(_strict_json("\n".join(data)))
                        data = []
            elif text.strip():
                m = _strict_json(text)
                msgs = m if isinstance(m, list) else [m]
        except (ValueError, RecursionError):
            raise DownstreamError(f"server {self.spec.name!r} sent malformed JSON") from None
        for m in msgs:
            if isinstance(m, dict) and m.get("id") == expect_id and "method" not in m:
                if "error" in m:
                    err = m["error"] if isinstance(m["error"], dict) else {}
                    raise DownstreamError(f"{msg['method']} failed: {str(err.get('message', 'error'))[:300]}")
                return m.get("result")
        raise DownstreamError(f"server {self.spec.name!r} sent no answer to {msg['method']}")

    def request(self, method: str, params: dict) -> Any:
        with self._lock:
            mid = self._id()
            res = self._post({"jsonrpc": "2.0", "id": mid, "method": method, "params": params}, mid)
            if method == "initialize":
                self._initialized = True
            return res

    def notify(self, method: str, params: dict) -> None:
        with self._lock:
            self._post({"jsonrpc": "2.0", "method": method, "params": params}, None)


def connect(spec: ServerSpec) -> _Base:
    c: _Base = StdioDownstream(spec) if spec.kind == "stdio" else HttpDownstream(spec)
    try:
        c.initialize()
    except Exception:
        c.close()
        raise
    return c
