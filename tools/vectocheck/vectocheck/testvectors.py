"""Language-neutral test vectors exported from a verified project's examples.

The examples in examples.json are checked against the contract in the interpreter. This module
turns them into plain data that any language's test suite can replay against real code, so the
code and the contract can't drift apart unnoticed:

  {
    "format": "vectocheck-testvectors/1",
    "project": "expense-approver",
    "source": {"app.air": "<sha256>", "vectocheck.json": "<sha256>", "examples.json": "<sha256>"},
    "entrypoints": {"submit_expense": {"params": [{"name": "amount", "type": "Amount"}, ...],
                                       "returns": "Result[Decision, String]"}},
    "capabilities": {"ledger.save": {"params": ["String", "String"], "returns": "Result[Unit, String]",
                                     "max_calls": 1}},
    "cases": [
      {"name": "...", "says": "...", "entry": "submit_expense",
       "args": {"amount": 900, ...},                         # always by name, in canonical JSON shape
       "mocks": {"boss.approve": {"mode": "sequence", "answers": [{"ok": true}]},
                 "clock.today":  {"mode": "always",   "answers": [{"ok": "2026-11-28"}]}},
       "expect": {"ok": ...} | {"err": ...} | {"err_contains": "text"} | {"ok_kind": "Variant"},
       "expect_calls": [...] | null,                       # what the example promised, if it did
       "forbid_calls": [...],
       "observed_calls": [...],                            # what the verified contract actually called
       "observed_result": {"ok": ...} | {"err": ...}}
    ]
  }

Values use the JSON shapes documented in values.py (Union -> {"tag", "args"}, Option -> null or
the value, Result -> {"ok"}/{"err"}, Unit -> null). Every value is round-tripped through the
declared type, so equal values always have the same JSON.

Replay rules every adapter follows (they mirror examples.run_example exactly):
  1. A capability call is recorded by name. Past its max_calls, it is a fault.
  2. "sequence" mocks are consumed one answer per call; running out is a fault. "always" answers
     every call. A call to a capability with no mock is a fault.
  3. The case fails if a forbidden capability was called (checked first), then on any fault,
     then if the result differs from "expect", then if the calls differ from the expected list.
     err_contains passes when the result is an err whose value (as text, or as JSON when it is
     not a string) contains the text. When the text is the checker's own out-of-range wording ("does not conform to",
     RuntimeFault) it is exported as "" so any err passes: real code has its own words for refusing. ok_kind passes when the result is an ok holding that union
     variant, with any arguments: {"ok": "Ask"} or {"ok": {"tag": "Ask", "args": [...]}}.
"""
from __future__ import annotations

import json
from typing import Any

from . import __version__
from .adapters import DEFAULT_MAX_CALLS
from .project import CONTRACT, EXAMPLES, MANIFEST, Project, validate
from .values import from_json, to_json

FORMAT = "vectocheck-testvectors/1"

# Wording that only the VectoCheck checker produces when a value is out of range for its type.
# (RequiresViolated texts stay exact: an app may be built to say them, and a planted bug in the benchmark relies on it.)
# A real program (Python, TypeScript, Go, Rust) has its own words for refusing, so an example that says
# {"err_contains": "does not conform to"} is exported as "any error": the test checks that the program
# refuses, not that it echoes the checker's sentence. Examples that name the app's own words still match them.
INTERNAL_ERRORS = ("RuntimeFault", "does not conform to")


class NotVerified(Exception):
    """The project does not verify, so its examples are not a trustworthy spec yet."""


def _canon(v: Any, t: Any, module: Any, where: str) -> Any:
    return to_json(from_json(v, t, module, where), t, module)


def build(proj: Project) -> dict:
    """Verify the project and export its examples. Raises NotVerified if it does not verify."""
    files = proj.read()
    rep = validate(files)
    if not rep.ok:
        lines = "\n".join(f"- {p.render()}" for p in rep.problems[:10])
        raise NotVerified(f"{proj.root} does not verify, so its examples can't be exported yet:\n{lines}")
    module = rep.checked.module
    manifest = rep.manifest
    examples = json.loads(files.examples)
    # Table-driven and property examples (when the validator supports them) expand into concrete
    # cases first, so every exported case is one the validator actually ran.
    from . import examples as _examples
    expand = getattr(_examples, "expand_examples", None)
    if expand is not None:
        examples, _ = expand(examples)

    caps_cfg = manifest.get("capabilities", {}) or {}
    capabilities = {}
    for name, decl in sorted(module.caps.items()):
        cfg = (caps_cfg.get(name) or {}).get("config") or {}
        capabilities[name] = {"params": [str(p) for p in decl.params], "returns": str(decl.ret),
                              "max_calls": int(cfg.get("max_calls", DEFAULT_MAX_CALLS))}
    entrypoints = {}
    for ep in manifest.get("entrypoints", []):
        fn = module.functions[ep]
        entrypoints[ep] = {"params": [{"name": p.name, "type": str(p.type)} for p in fn.params],
                           "returns": str(fn.ret)}

    by_name = {r.name: r for r in rep.examples}
    cases = []
    for ex in examples:
        fn = module.functions[ex["entry"]]
        raw_args = ex.get("args", [])
        names = [p.name for p in fn.params]
        named = raw_args if isinstance(raw_args, dict) else dict(zip(names, raw_args))
        args = {}
        for p in fn.params:
            # Arguments that break a refinement (e.g. 0 people) are kept as given: rejecting them
            # is part of the behaviour under test, so only the base shape is canonicalised.
            args[p.name] = _canon(named[p.name], p.type, module, p.name)
        mocks = {}
        for cname, spec in sorted((ex.get("mocks") or {}).items()):
            ret = module.caps[cname].ret
            answers = spec if isinstance(spec, list) else [spec]
            mocks[cname] = {"mode": "sequence" if isinstance(spec, list) else "always",
                            "answers": [_canon(a, ret, module, f"mock for {cname}") for a in answers]}
        kind, want = next(iter(ex["expect"].items()))
        if kind == "err_contains" and str(want).startswith(INTERNAL_ERRORS):
            expect = {"err_contains": ""}   # the checker's own wording: real code can only be asked to refuse
        elif kind in ("err_contains", "ok_kind"):
            expect = {kind: str(want)}
        else:
            expect = _canon({kind: want}, fn.ret, module, "expect")
        r = by_name[ex["name"]]
        cases.append({
            "name": ex["name"], "says": ex.get("says", ""), "entry": ex["entry"], "args": args, "mocks": mocks,
            "expect": expect,
            "expect_calls": list(ex["expect_calls"]) if "expect_calls" in ex else None,
            "forbid_calls": list(ex.get("forbid_calls") or []),
            "observed_calls": list(r.calls), "observed_result": r.result,
        })
    return {
        "format": FORMAT,
        "generated_by": f"vectocheck {__version__}",
        "project": manifest.get("name", proj.root.name),
        "description": manifest.get("description", ""),
        "source": files.digest(),
        "entrypoints": entrypoints,
        "capabilities": capabilities,
        "cases": cases,
    }


def dumps(vectors: dict) -> str:
    return json.dumps(vectors, indent=2, ensure_ascii=False) + "\n"


__all__ = ["FORMAT", "NotVerified", "build", "dumps", "CONTRACT", "MANIFEST", "EXAMPLES"]
