"""Run one entrypoint over a corpus of inputs (for example every product code, status or tool name) and group the
outcomes, so a person can see at a glance which names go ahead and which ask.

A corpus file holds one value per line (blank lines and lines starting with # are skipped), or is a
JSON array. Capabilities are mocked exactly as in examples.json, so nothing outside is touched.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .air import Interpreter
from .examples import _mock_bindings
from .values import ValueError_, bind_args, to_json

MAX_CORPUS = 5_000
MAX_CORPUS_BYTES = 2_000_000


class CorpusError(Exception):
    pass


def read_corpus(path: Path) -> list[Any]:
    try:
        if path.stat().st_size > MAX_CORPUS_BYTES:
            raise CorpusError(f"{path} is larger than {MAX_CORPUS_BYTES} bytes")
        text = path.read_text(encoding="utf-8")
    except OSError as e:
        raise CorpusError(f"cannot read {path}: {e}") from None
    if path.suffix == ".json":
        try:
            vals = json.loads(text)
        except json.JSONDecodeError as e:
            raise CorpusError(f"{path} is not valid JSON: {e.msg}") from None
        if not isinstance(vals, list):
            raise CorpusError(f"{path} must hold a JSON array")
    else:
        vals = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
    if len(vals) > MAX_CORPUS:
        raise CorpusError(f"corpus has {len(vals)} values; at most {MAX_CORPUS}")
    return vals


def outcome_label(got: Any) -> str:
    """{"ok": "Go"} -> "Go"; {"ok": {...}} -> its JSON; {"err": "x"} -> "Err: x"."""
    if isinstance(got, dict) and set(got) == {"ok"}:
        v = got["ok"]
        if isinstance(v, dict) and isinstance(v.get("tag"), str) and set(v) <= {"tag", "args"}:
            args = v.get("args") or []   # {"tag": "Moved", "args": ["paid"]} -> Moved("paid")
            return v["tag"] + (f"({', '.join(json.dumps(a, ensure_ascii=False, sort_keys=True) for a in args)})" if args else "")
        return v if isinstance(v, str) else json.dumps(v, ensure_ascii=False, sort_keys=True)
    if isinstance(got, dict) and set(got) == {"err"}:
        v = got["err"]
        return "Err: " + (v if isinstance(v, str) else json.dumps(v, ensure_ascii=False))
    return json.dumps(got, ensure_ascii=False, sort_keys=True)


@dataclass
class CorpusReport:
    entry: str
    arg: str
    total: int = 0
    groups: dict[str, list[Any]] = field(default_factory=dict)       # outcome label -> values, in corpus order
    problems: dict[str, str] = field(default_factory=dict)           # value -> why it could not run
    expected: str | None = None
    mismatches: list[Any] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.problems and not self.mismatches

    def as_dict(self) -> dict:
        d = {"entry": self.entry, "arg": self.arg, "total": self.total,
             "groups": {k: [_show(v) for v in vs] for k, vs in self.groups.items()},
             "problems": self.problems}
        if self.expected is not None:
            d["expected"] = self.expected
            d["mismatches"] = [_show(v) for v in self.mismatches]
        return d

    def render(self, show: int = 50) -> str:
        out = [f"Ran {self.entry} on {self.total} value(s) of '{self.arg}':"]
        kinds: dict[str, int] = {}
        for label, vals in self.groups.items():
            head = label.split("(", 1)[0] if "(" in label and label[:1].isalpha() else label
            kinds[head] = kinds.get(head, 0) + len(vals)
        if len(self.groups) > 3 and len(kinds) < len(self.groups):   # many exact answers: show the kinds first
            out.append("By kind: " + ", ".join(f"{k} ({n})" for k, n in sorted(kinds.items(), key=lambda kv: (-kv[1], kv[0]))))
        for label, vals in sorted(self.groups.items(), key=lambda kv: (-len(kv[1]), kv[0])):
            names = ", ".join(_show(v) for v in vals[:show])
            more = f", ... and {len(vals) - show} more" if len(vals) > show else ""
            out.append(f"- {label} ({len(vals)}): {names}{more}")
        for v, why in list(self.problems.items())[:20]:
            out.append(f"- could not run {v}: {why}")
        if self.expected is not None:
            if self.mismatches:
                shown = ", ".join(_show(v) for v in self.mismatches[:show])
                out.append(f"NOT as expected ({self.expected}): {len(self.mismatches)} value(s): {shown}")
            else:
                out.append(f"Every value gives {self.expected}, as expected.")
        return "\n".join(out)


def _show(v: Any) -> str:
    return v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)


def run_corpus(checked: Any, entry: str, arg: str, values: list[Any], base_args: dict | None = None,
               mocks: dict | None = None, expect: dict | None = None,
               limits: dict[str, int] | None = None) -> CorpusReport:
    module = checked.module
    if entry not in module.functions:
        raise CorpusError(f"'{entry}' is not a function in the contract")
    fn = module.functions[entry]
    params = [p.name for p in fn.params]
    if arg not in params:
        raise CorpusError(f"'{entry}' has no parameter '{arg}'; its parameters are {params}")
    base_args = dict(base_args or {})
    missing = [p for p in params if p != arg and p not in base_args]
    if missing:
        raise CorpusError(f"give the other arguments with --args, e.g. {json.dumps({m: '...' for m in missing})}")
    mocks = mocks or {}
    unknown = set(mocks) - set(module.caps)
    if unknown:
        raise CorpusError(f"mocks for undeclared capabilities {sorted(unknown)}")
    want_label, want_kind = None, None
    if expect is not None:
        if not isinstance(expect, dict) or len(expect) != 1 or next(iter(expect)) not in ("ok", "err", "ok_kind"):
            raise CorpusError('expect must be {"ok": v}, {"err": v} or {"ok_kind": "Variant"}')
        if "ok_kind" in expect:
            from .examples import ok_kind_problem
            why = ok_kind_problem(fn.ret, module, expect["ok_kind"])
            if why:
                raise CorpusError(why)
            want_kind = expect["ok_kind"]
            want_label = f"{want_kind} (any details)"
        else:
            want_label = outcome_label(expect)
    rep = CorpusReport(entry, arg, expected=want_label)
    for v in values[:MAX_CORPUS]:
        rep.total += 1
        try:
            args = bind_args(fn, {**base_args, arg: v}, module)
        except ValueError_ as e:
            rep.problems[_show(v)] = f"bad argument: {e}"
            continue
        calls: list[str] = []
        faults: list[str] = []
        res = Interpreter(checked, _mock_bindings(module, mocks, calls, faults, limits)).call(entry, args)
        if faults:
            rep.problems[_show(v)] = "; ".join(faults)
            continue
        got = to_json(res, fn.ret, module)
        label = outcome_label(got)
        rep.groups.setdefault(label, []).append(v)
        if want_kind is not None:
            from .examples import outcome
            if outcome(got) != want_kind:
                rep.mismatches.append(v)
        elif want_label is not None and label != want_label:
            rep.mismatches.append(v)
    return rep
