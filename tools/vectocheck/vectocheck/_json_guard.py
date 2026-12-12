"""Shared strict JSON parser for VectoCheck HTTP transports.

Rejects duplicate object keys, non-finite numbers (`NaN`, `Infinity`), and
excessive nesting depth consistently across Python versions (including 3.13+).
"""
from __future__ import annotations

import json
from typing import Any

MAX_JSON_DEPTH = 128


def _no_nan(tok: str) -> Any:
    raise ValueError(f"non-finite JSON number {tok!r}")


def check_json_depth(text: str, max_depth: int = MAX_JSON_DEPTH) -> None:
    """Reject deeply nested JSON consistently across Python versions before calling json.loads."""
    if text.count("{") + text.count("[") <= max_depth:
        return
    depth = 0
    in_str = False
    escaped = False
    for ch in text:
        if in_str:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "{" or ch == "[":
            depth += 1
            if depth > max_depth:
                raise ValueError("JSON nesting depth limit exceeded")
        elif ch == "}" or ch == "]":
            if depth > 0:
                depth -= 1


def strict_json_loads(raw: bytes, *, max_depth: int = MAX_JSON_DEPTH) -> Any:
    """Decode UTF-8 bytes and parse strict JSON without duplicate keys, non-finite numbers, or excessive depth."""
    def no_dupes(pairs):
        d = {}
        for k, v in pairs:
            if k in d:
                raise ValueError(f"duplicate key {k!r}")
            d[k] = v
        return d

    text = raw.decode("utf-8")
    check_json_depth(text, max_depth=max_depth)
    return json.loads(text, object_pairs_hook=no_dupes, parse_constant=_no_nan)
