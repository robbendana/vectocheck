"""JSON-RPC / MCP method handling shared by the stdio and HTTP transports."""
from __future__ import annotations

from typing import Any, Callable

from .. import __version__
from .core import INSTRUCTIONS, AskHuman, Gateway, Session

PROTOCOL_VERSIONS = ("2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
VERSION = __version__


def ok(mid: Any, result: dict) -> dict:
    return {"jsonrpc": "2.0", "id": mid, "result": result}


def err(mid: Any, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": mid, "error": {"code": code, "message": message}}


def handle(gw: Gateway, session: Session, msg: Any, ask_human: AskHuman | None = None,
           on_initialize: Callable[[dict], None] | None = None) -> dict | None:
    """One JSON-RPC message in, one response (or None for notifications and stray responses) out."""
    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or not isinstance(msg.get("method"), str):
        if isinstance(msg, dict) and ("result" in msg or "error" in msg):
            return None
        return err(msg.get("id") if isinstance(msg, dict) else None, -32600, "Invalid Request")
    method, mid = msg["method"], msg.get("id")
    params = {} if ("params" not in msg or msg["params"] is None) else msg["params"]
    if "id" not in msg:
        return None
    if not isinstance(params, dict):
        return err(mid, -32602, "params must be an object")
    try:
        if method == "initialize":
            asked = params.get("protocolVersion")
            version = asked if asked in PROTOCOL_VERSIONS else PROTOCOL_VERSIONS[0]
            if on_initialize is not None:
                on_initialize(params)
            return ok(mid, {
                "protocolVersion": version,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": f"vectocheck-gateway/{gw.cfg.name}", "title": f"VectoCheck gateway: {gw.cfg.name}",
                               "version": VERSION},
                "instructions": INSTRUCTIONS,
            })
        if method == "ping":
            return ok(mid, {})
        if method == "tools/list":
            return ok(mid, {"tools": gw.list_tools()})
        if method == "tools/call":
            return ok(mid, gw.call_tool(session, params.get("name"), params.get("arguments"), ask_human))
        if method in ("resources/list", "prompts/list", "resources/templates/list"):
            key = {"resources/list": "resources", "prompts/list": "prompts",
                   "resources/templates/list": "resourceTemplates"}[method]
            return ok(mid, {key: []})
        return err(mid, -32601, f"Method not found: {method}")
    except Exception as e:  # one bad request never takes the gateway down
        return err(mid, -32603, f"Internal error: {type(e).__name__}")
