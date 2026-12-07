"""Conformance runner: vectocheck-run's JSON-lines protocol, executed through the ctypes binding.

Usage: python3 -m vectocheck_engine.conformance < requests.jsonl > answers.jsonl
"""
from __future__ import annotations

import json
import sys

from . import ContractError, Engine


class HostFault(Exception):
    pass


def main() -> int:
    engine = Engine()
    for line in sys.stdin:
        if not line.strip():
            continue
        req = json.loads(line)
        try:
            info = engine.verify(req["source"])
        except ContractError as e:
            print(json.dumps({"load": {"error": {"code": e.code, "message": e.message, "line": e.line}}}))
            continue
        script = req.get("host", {})
        calls: list = []

        def binding(cap: str):
            state = {"i": 0}

            def call(*args):
                calls.append([cap, list(args)])
                items = script.get(cap, [])
                if state["i"] >= len(items):
                    raise HostFault("no scripted response")
                r = items[state["i"]]
                state["i"] += 1
                if "fault" in r:
                    raise HostFault(r["fault"])
                return r["value"]
            return call

        with engine.contract(req["source"], {c: binding(c) for c in info["capabilities"]}, fuel=req.get("fuel", 100_000)) as c:
            result = c.call(req["entry"], *req.get("args", []))
        print(json.dumps({"load": {"ok": True}, "result": result, "calls": calls}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
