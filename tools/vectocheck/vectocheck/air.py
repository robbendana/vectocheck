"""Compatibility layer over the VectoCheck checker and interpreter.

VectoCheck never re-implements the language. It uses the parser-based checker in verifiers/python
(`vectocheck_py.checker`) and the interpreter in runtimes/python (`vectocheck_runtime.lang`). When those
aren't importable (no PYTHONPATH, e.g. run from a plugin copy of the repository), they are found
relative to this file.
"""
from __future__ import annotations

import hashlib
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_REPO = Path(__file__).resolve().parents[3]
for _sub in ("verifiers/python", "runtimes/python"):
    _p = _REPO / _sub
    if _p.is_dir() and str(_p) not in sys.path:
        try:
            __import__("vectocheck_py" if _sub.startswith("verifiers") else "vectocheck_runtime")
        except ImportError:
            sys.path.append(str(_p))

from vectocheck_py.checker import load_air as _load_air  # type: ignore  # noqa: E402
from vectocheck_py.errors import AirError  # type: ignore  # noqa: E402
CHECKER = "vectocheck_py.checker"

from vectocheck_runtime.lang import Interpreter  # noqa: E402
from vectocheck_runtime.lang import interpreter as _interp  # noqa: E402

from vectocheck_py.checker import BUILTINS as _BUILTINS  # type: ignore  # noqa: E402

Variant = _interp.Variant
Record = _interp.Record
FrozenMap = _interp.FrozenMap
UNIT = _interp.UNIT
Ok = _interp.Ok
Err = _interp.Err
INT32_MIN = getattr(_interp, "INT32_MIN", -(2**31))
INT32_MAX = getattr(_interp, "INT32_MAX", 2**31 - 1)

REPO_ROOT = Path(__file__).resolve().parents[3]


@dataclass(frozen=True)
class Problem:
    """One reason a project is not ready. Fed back to the model verbatim."""
    stage: str          # contract | manifest | examples
    code: str
    message: str
    line: int = 0
    where: str = ""

    def render(self, with_hint: bool = True) -> str:
        loc = f" line {self.line}" if self.line else ""
        ctx = f" [{self.where}]" if self.where else ""
        out = f"{self.stage}{ctx}{loc}: [{self.code}] {self.message}"
        if with_hint:
            from .hints import hint
            h = hint(self.code)
            if h and self.code != "X_FAILED":
                out += f" Fix: {h}"
        return out

    def as_dict(self) -> dict:
        from .hints import hint
        d = {"stage": self.stage, "code": self.code, "message": self.message, "line": self.line, "where": self.where}
        if hint(self.code):
            d["hint"] = hint(self.code)
        return d


def check_contract(source: str):
    """Returns (checked_module, None) or (None, Problem). Never raises."""
    try:
        return _load_air(source), None
    except AirError as e:
        return None, Problem("contract", getattr(e, "code", "E_UNKNOWN"), getattr(e, "message", str(e)),
                             int(getattr(e, "line", 0) or 0))
    except RecursionError:
        return None, Problem("contract", "E_NESTING_TOO_DEEP", "contract nests too deeply to parse")
    except Exception as e:  # a checker crash is still a rejection, never an acceptance
        return None, Problem("contract", "E_CHECKER_CRASH", f"{type(e).__name__}: {e}")


def module_of(checked: Any) -> Any:
    return checked.module


def builtins() -> dict[str, int]:
    return dict(_BUILTINS)


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def find_spec_file(*candidates: str) -> Path | None:
    for c in candidates:
        p = REPO_ROOT / c
        if p.is_file():
            return p
    return None


def grammar_text() -> str:
    p = find_spec_file("specs/grammar/vectocheck_v0_3.ebnf", "docs/proposals/vectocheck_v0_3_draft.ebnf")
    return p.read_text(encoding="utf-8") if p else ""
