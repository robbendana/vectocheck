"""Command-line entrypoint for VectoCheck Static Verifier (`python -m vectocheck_py.cli`)."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import sys

from .air_verifier import VerificationError, parse_and_verify_air

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify a VectoCheck (.air) specification for decidability and capability safety.")
    parser.add_argument("air_file", type=Path, help="Path to the .air specification file")
    parser.add_argument("--json", action="store_true", help="Emit structured JSON verification report")
    args = parser.parse_args(argv)

    try:
        src = args.air_file.read_text(encoding="utf-8")
    except Exception as exc:
        if args.json:
            print(json.dumps({"ok": False, "code": "E_IO_ERROR", "error": str(exc)}))
        else:
            print(f"IO Error reading '{args.air_file}': {exc}", file=sys.stderr)
        return 2

    try:
        mod = parse_and_verify_air(src)
    except VerificationError as verr:
        if args.json:
            print(json.dumps({"ok": False, "code": verr.code, "line": verr.line, "error": verr.message}))
        else:
            print(f"REJECTED: {verr}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps({"ok": True, **mod.to_summary_dict()}, indent=2))
    else:
        print(
            f"VERIFIED: module '{mod.name}' v{mod.version} | "
            f"{len(mod.module.caps)} caps | {len(mod.module.functions)} DAG functions {list(mod.topological_order)}"
        )
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
