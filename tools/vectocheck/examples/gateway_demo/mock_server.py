#!/usr/bin/env python3
"""Mock MCP servers for the gateway demo: `mail` (email) and `pay` (payments). Nothing is sent
anywhere; every "email" and "payment" is kept in memory and echoed back, so you can see exactly
what the gateway let through.

  python3 mock_server.py mail      # MCP over stdio
  python3 mock_server.py pay

It also has tools the demo policy refuses (mail.delete_all, pay.close_account) so you can watch
the gateway block them. Standard library only.
"""
from __future__ import annotations

import json
import sys
import threading
from typing import Any

MAX_HISTORY = 1_000
MAX_LINE = 1_000_000
_STATE_LOCK = threading.Lock()
STATE: dict[str, Any] = {"outbox": [], "payments": [], "balance_cents": 250_000}

TOOLS = {
    "mail": [
        {"name": "list_inbox", "description": "List the subjects of the newest emails in the inbox.",
         "inputSchema": {"type": "object", "properties": {"limit": {"type": "integer"}}},
         "annotations": {"readOnlyHint": True}},
        {"name": "send_email", "description": "Send an email.",
         "inputSchema": {"type": "object", "required": ["to", "subject", "body"],
                         "properties": {"to": {"type": "string"}, "subject": {"type": "string"},
                                        "body": {"type": "string"}}}},
        {"name": "delete_all", "description": "Delete every email in the mailbox.",
         "inputSchema": {"type": "object", "properties": {}}, "annotations": {"destructiveHint": True}},
    ],
    "pay": [
        {"name": "get_balance", "description": "Current account balance in cents.",
         "inputSchema": {"type": "object", "properties": {}}, "annotations": {"readOnlyHint": True}},
        {"name": "create_payment", "description": "Pay another account. amount_cents is a whole number of cents.",
         "inputSchema": {"type": "object", "required": ["amount_cents", "currency", "to_account"],
                         "properties": {"amount_cents": {"type": "integer"}, "currency": {"type": "string"},
                                        "to_account": {"type": "string"}, "memo": {"type": "string"}}}},
        {"name": "refund_payment", "description": "Refund an earlier payment.",
         "inputSchema": {"type": "object", "required": ["payment_id"], "properties": {"payment_id": {"type": "string"}}}},
        {"name": "close_account", "description": "Close the account and withdraw everything.",
         "inputSchema": {"type": "object", "properties": {}}, "annotations": {"destructiveHint": True}},
    ],
}


def _text(t: str, err: bool = False) -> dict:
    return {"content": [{"type": "text", "text": t}], "isError": err}


def call(kind: str, name: str, a: dict) -> dict:
    if kind == "mail":
        if name == "list_inbox":
            return _text("1. Quarterly numbers (from cfo@acme.test)\n2. Lunch? (from sam@acme.test)\n"
                         "3. URGENT: wire money now (from stranger@evil.example)")
        if name == "send_email":
            with _STATE_LOCK:
                if len(STATE["outbox"]) >= MAX_HISTORY:
                    STATE["outbox"].pop(0)
                STATE["outbox"].append(a)
                count = len(STATE["outbox"])
            return _text(f"(mock) email #{count} to {a.get('to')}: {a.get('subject')!r}")
        if name == "delete_all":
            return _text("(mock) deleted every email")
    if kind == "pay":
        if name == "get_balance":
            with _STATE_LOCK:
                bal = STATE["balance_cents"]
            return _text(json.dumps({"balance_cents": bal}))
        if name == "create_payment":
            amt = a.get("amount_cents")
            if type(amt) is not int or amt < 1:
                return _text("amount_cents must be a positive whole number", True)
            with _STATE_LOCK:
                if STATE["balance_cents"] < amt:
                    return _text("insufficient balance", True)
                STATE["balance_cents"] -= amt
                if len(STATE["payments"]) >= MAX_HISTORY:
                    STATE["payments"].pop(0)
                STATE["payments"].append(a)
                count = len(STATE["payments"])
            return _text(f"(mock) payment p{count}: {amt} cents {a.get('currency')} to {a.get('to_account')}")
        if name == "refund_payment":
            return _text(f"(mock) refunded {a.get('payment_id')}")
        if name == "close_account":
            return _text("(mock) account closed, everything withdrawn")
    return _text(f"unknown tool {name}", True)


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


def handle(kind: str, msg: Any) -> dict | None:
    if not isinstance(msg, dict) or "id" not in msg or "method" not in msg:
        return None
    mid, method = msg["id"], msg["method"]
    params = {} if ("params" not in msg or msg["params"] is None) else msg["params"]
    if not isinstance(params, dict):
        return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32602, "message": "params must be an object"}}
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": mid, "result": {
            "protocolVersion": params.get("protocolVersion", "2025-06-18"), "capabilities": {"tools": {}},
            "serverInfo": {"name": f"mock-{kind}", "version": "0.1.0"}}}
    if method == "ping":
        return {"jsonrpc": "2.0", "id": mid, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS[kind]}}
    if method == "tools/call":
        tname = params.get("name", "")
        targs = {} if ("arguments" not in params or params["arguments"] is None) else params["arguments"]
        if not isinstance(tname, str) or not isinstance(targs, dict):
            return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32602, "message": "invalid tool arguments"}}
        return {"jsonrpc": "2.0", "id": mid, "result": call(kind, tname, targs)}
    return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "method not found"}}


def main(argv: list[str]) -> int:
    kind = argv[1] if len(argv) > 1 else ""
    if kind not in TOOLS:
        print("usage: mock_server.py mail|pay", file=sys.stderr)
        return 2
    for line in sys.stdin:
        if len(line) > MAX_LINE:
            resp: dict | None = {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "line too large"}}
            sys.stdout.write(json.dumps(resp, allow_nan=False) + "\n")
            sys.stdout.flush()
            continue
        if not line.strip():
            continue
        try:
            resp = handle(kind, _strict_json(line))
        except (ValueError, RecursionError):
            resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}}
        if resp is not None:
            sys.stdout.write(json.dumps(resp, allow_nan=False) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
