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
from typing import Any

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
            STATE["outbox"].append(a)
            return _text(f"(mock) email #{len(STATE['outbox'])} to {a.get('to')}: {a.get('subject')!r}")
        if name == "delete_all":
            return _text("(mock) deleted every email")
    if kind == "pay":
        if name == "get_balance":
            return _text(json.dumps({"balance_cents": STATE["balance_cents"]}))
        if name == "create_payment":
            amt = a.get("amount_cents")
            if type(amt) is not int or amt < 1:
                return _text("amount_cents must be a positive whole number", True)
            STATE["balance_cents"] -= amt
            STATE["payments"].append(a)
            return _text(f"(mock) payment p{len(STATE['payments'])}: {amt} cents {a.get('currency')} to {a.get('to_account')}")
        if name == "refund_payment":
            return _text(f"(mock) refunded {a.get('payment_id')}")
        if name == "close_account":
            return _text("(mock) account closed, everything withdrawn")
    return _text(f"unknown tool {name}", True)


def handle(kind: str, msg: Any) -> dict | None:
    if not isinstance(msg, dict) or "id" not in msg or "method" not in msg:
        return None
    mid, method, params = msg["id"], msg["method"], msg.get("params") or {}
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": mid, "result": {
            "protocolVersion": params.get("protocolVersion", "2025-06-18"), "capabilities": {"tools": {}},
            "serverInfo": {"name": f"mock-{kind}", "version": "0.1.0"}}}
    if method == "ping":
        return {"jsonrpc": "2.0", "id": mid, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS[kind]}}
    if method == "tools/call":
        return {"jsonrpc": "2.0", "id": mid,
                "result": call(kind, params.get("name", ""), params.get("arguments") or {})}
    return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "method not found"}}


def main(argv: list[str]) -> int:
    kind = argv[1] if len(argv) > 1 else ""
    if kind not in TOOLS:
        print("usage: mock_server.py mail|pay", file=sys.stderr)
        return 2
    for line in sys.stdin:
        if not line.strip():
            continue
        try:
            resp = handle(kind, json.loads(line))
        except json.JSONDecodeError:
            resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}}
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
