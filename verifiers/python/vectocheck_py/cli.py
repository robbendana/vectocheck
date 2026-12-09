"""Command-line entrypoint for VectoCheck Static Verifier (`python -m vectocheck_py.cli`)."""
from __future__ import annotations
import argparse
import json
import os
from pathlib import Path
import stat
import sys

from .air_verifier import MAX_SOURCE_BYTES, VerificationError, parse_and_verify_air


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify a VectoCheck (.air) specification for decidability and capability safety.")
    parser.add_argument("air_file", type=Path, help="Path to the .air specification file")
    parser.add_argument("--json", action="store_true", help="Emit structured JSON verification report")
    args = parser.parse_args(argv)

    # Guard against symlink escapes, FIFOs (/dev/zero), and oversized DoS files prior to reading
    try:
        st = os.lstat(args.air_file)
    except OSError as exc:
        if args.json:
            print(json.dumps({"ok": False, "code": "E_IO_ERROR", "error": str(exc)}))
        else:
            print(f"IO Error inspecting '{args.air_file}': {exc}", file=sys.stderr)
        return 2

    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        msg = f"'{args.air_file}' must be a regular non-symlink file"
        if args.json:
            print(json.dumps({"ok": False, "code": "E_IO_ERROR", "error": msg}))
        else:
            print(f"Security Error: {msg}", file=sys.stderr)
        return 2

    if st.st_size > MAX_SOURCE_BYTES:
        if args.json:
            print(json.dumps({
                "ok": False,
                "code": "E_SOURCE_TOO_LARGE",
                "line": 1,
                "error": f"Source exceeds {MAX_SOURCE_BYTES} bytes",
            }))
        else:
            print(f"REJECTED [E_SOURCE_TOO_LARGE]: '{args.air_file}' exceeds {MAX_SOURCE_BYTES} bytes", file=sys.stderr)
        return 1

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
