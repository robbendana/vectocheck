"""MCP stdio transport for the gateway (for Claude Code, Claude Desktop, Cursor and other local clients).

Approvals use MCP elicitation when the client says it supports it: the gateway sends
`elicitation/create` and the client shows the question to the person. While waiting, other
incoming requests are held and handled afterwards, in order.
"""
from __future__ import annotations

import contextlib
import io
import json
import queue
import sys
import threading
from typing import Any

from .core import Gateway, Session
from .protocol import err, handle

ELICIT_TIMEOUT = 600.0
MAX_LINE = 8_000_000
SCHEMA = {"type": "object", "properties": {"approve": {"type": "boolean", "title": "Approve this call?",
                                                         "description": "Yes sends it; No refuses it."}},
          "required": ["approve"]}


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


class StdioTransport:
    def __init__(self, gw: Gateway, stdin=None, stdout=None, elicit_timeout: float = ELICIT_TIMEOUT):
        self.gw = gw
        self.stdin = stdin or sys.stdin
        self.stdout = stdout or sys.stdout
        self.session = Session()
        self.can_elicit = False
        self.timeout = elicit_timeout
        self._inbox: "queue.Queue[Any]" = queue.Queue()
        self._backlog: list[Any] = []
        self._next = 0

    def _reader(self) -> None:
        for line in self.stdin:
            if len(line) > MAX_LINE:
                self._inbox.put(("parse-error",))
                continue
            line = line.strip()
            if not line:
                continue
            try:
                self._inbox.put(_strict_json(line))
            except (ValueError, RecursionError):
                self._inbox.put(("parse-error",))
        self._inbox.put(None)

    def _write(self, msg: Any) -> None:
        self.stdout.write(json.dumps(msg, ensure_ascii=False, allow_nan=False) + "\n")
        self.stdout.flush()

    def _on_init(self, params: dict) -> None:
        caps = params.get("capabilities") or {}
        self.can_elicit = isinstance(caps, dict) and isinstance(caps.get("elicitation"), dict)

    def ask_human(self, message: str, _meta: dict) -> bool | None:
        self._next += 1
        rid = f"vectocheck-approve-{self._next}"
        self._write({"jsonrpc": "2.0", "id": rid, "method": "elicitation/create",
                     "params": {"message": message, "requestedSchema": SCHEMA}})
        while True:
            try:
                msg = self._inbox.get(timeout=self.timeout)
            except queue.Empty:
                return None
            if msg is None:
                self._backlog.append(None)
                return None
            if isinstance(msg, dict) and msg.get("id") == rid and "method" not in msg:
                res = msg.get("result")
                if not isinstance(res, dict) or res.get("action") != "accept":
                    return False
                content = res.get("content")
                return isinstance(content, dict) and content.get("approve") is True
            self._backlog.append(msg)  # handle after this call finishes

    def _next_msg(self) -> Any:
        if self._backlog:
            return self._backlog.pop(0)
        return self._inbox.get()

    def serve(self) -> int:
        threading.Thread(target=self._reader, daemon=True).start()
        try:
            while True:
                msg = self._next_msg()
                if msg is None:
                    return 0
                if isinstance(msg, tuple):
                    self._write(err(None, -32700, "Parse error"))
                    continue
                batch = msg if isinstance(msg, list) else [msg]
                out = []
                for m in batch:
                    with contextlib.redirect_stdout(io.StringIO()):
                        r = handle(self.gw, self.session, m, self.ask_human if self.can_elicit else None, self._on_init)
                    if r is not None:
                        out.append(r)
                if out:
                    self._write(out if isinstance(msg, list) else out[0])
        finally:
            self.gw.close()
