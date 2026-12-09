"""examples.json: plain-English behaviours, each checked against the contract in the interpreter.

Capabilities are mocked, so examples are deterministic and touch nothing. Shape:
[
  {
    "name": "big expense needs approval",
    "says": "When an expense is over 500, it asks for approval and saves it only if approved.",
    "entry": "submit_expense",
    "args": {"amount": 900, "note": "laptop"},
    "mocks": {"boss.approve": [{"ok": true}], "ledger.save": {"ok": null}},
    "expect": {"ok": "saved"},
    "expect_calls": ["boss.approve", "ledger.save"],
    "forbid_calls": []
  }
]
mocks: a list is consumed one entry per call; a single object answers every call. A call with no
mock left fails the example. expect: {"ok": v} | {"err": v} | {"err_contains": "text"} | {"ok_kind": "Variant"}.
{"ok_kind": "Variant"} is "this kind of outcome, any details": it passes when the result is Ok and holds the
union variant Variant, whatever it carries (e.g. {"ok_kind": "NotAllowed"} passes for NotAllowed("too late")
and NotAllowed("unknown state"); {"ok_kind": "Ask"} for Ask("send") and Ask("delete")). Use it when only the
kind of outcome matters, not its details, so one table covers every row without splitting it by detail.

Many similar cases: a TABLE is one entry whose rows each become one case. Columns are parameter
names of the entry, or any of says / expect / mocks / expect_calls / forbid_calls. The other keys are
defaults for every row. In "says", {column} is replaced by that row's value.
  {"table": "age limits", "entry": "signup", "says": "age {age_text} gives {expect}",
   "args": {"email": "a@b.co"}, "columns": ["age_text", "expect"],
   "rows": [["12", {"ok": "TooYoung"}], ["13", {"ok": "Accepted"}], ["121", {"ok": "ImplausibleAge"}]]}

A PROPERTY is one promise checked for every value in a list (all combinations if several):
  {"property": "a refused refund never pays out", "entry": "refund",
   "for_each": {"days_since_purchase": [31, 90, 365]},
   "args": {"order_id": "o1", "amount": 100}, "expect": {"ok": "Expired"}, "forbid_calls": ["payments.refund"]}
Each row or value is checked as its own case, named "<table> [row N]" or "<property> [value]".

Every example run also records which `return` statements it reached and which `requires`/`ensures`
clauses it saw fail. `vectocheck check` uses the first to flag outcome branches no example reaches;
the mutation check uses the second to find rules no change to the contract ever breaks.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from .air import Interpreter, Problem, Variant
from vectocheck_py.parser import Block, If, ListOp, MatchExpr, Return  # type: ignore  # noqa: E402  (path set by .air)
from .values import ValueError_, bind_args, from_json, plain, to_json

EXAMPLE_KEYS = {"name", "says", "entry", "args", "mocks", "expect", "expect_calls", "forbid_calls"}
CASE_COLUMNS = {"says", "expect", "mocks", "expect_calls", "forbid_calls"}
TABLE_KEYS = {"table", "says", "entry", "args", "mocks", "expect", "expect_calls", "forbid_calls", "columns", "rows"}
PROPERTY_KEYS = {"property", "says", "entry", "args", "mocks", "expect", "expect_calls", "forbid_calls", "for_each"}
MAX_EXAMPLES = 100           # entries in examples.json
MAX_CASES = 5_000            # concrete cases after tables and properties are expanded


@dataclass
class ExampleResult:
    name: str
    says: str
    passed: bool
    detail: str = ""
    calls: list[str] = field(default_factory=list)
    result: Any = None
    reached: frozenset = frozenset()      # (function, line) of every `return` the run reached
    tripped: frozenset = frozenset()      # rules seen failing, e.g. "ensures review 1"


class _Tracer(Interpreter):
    """The interpreter, unchanged, plus a note of which returns ran and which rules failed.
    It only observes: values, capability calls, fuel and depth are exactly the interpreter's."""

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.reached: set[tuple[str, int]] = set()
        self.tripped: set[str] = set()
        self.ops: list[list] = []                 # open list ops: [node, item number, item count]
        self.line = 0                             # line of the statement being run
        self.fuel_where: tuple | None = None      # (op or None, line, item, count) when fuel ran out

    def _eval(self, e, env, fn):
        if self.ops and e is self.ops[-1][0].body:
            self.ops[-1][1] += 1
        res = super()._eval(e, env, fn)
        if self.ops and e is self.ops[-1][0].seq and isinstance(res, tuple):
            self.ops[-1][2] = len(res)
        return res

    def _eval_inner(self, e, env, fn):
        if not isinstance(e, ListOp):
            return super()._eval_inner(e, env, fn)
        self.ops.append([e, 0, 0])
        try:
            return super()._eval_inner(e, env, fn)
        finally:
            self.ops.pop()

    def _burn(self, k: int = 1):
        try:
            super()._burn(k)
        except Exception:
            if self.fuel_where is None and self.fuel < 0:
                if self.ops:   # the outermost list op is the one walking the example's own inputs
                    node, item, total = self.ops[0]
                    self.fuel_where = (node.op, node.line, max(item, 1), total)
                else:
                    self.fuel_where = (None, self.line, 0, 0)
            raise

    def _stmt_inner(self, s, env, fn):
        self.line = getattr(s, "line", self.line)
        if isinstance(s, Return):
            self.reached.add((fn.name, s.line))
        return super()._stmt_inner(s, env, fn)

    def _call_fn_inner(self, fn, args):
        res = super()._call_fn_inner(fn, args)
        if isinstance(res, Variant) and res.name == "Err" and res.args and isinstance(res.args[0], str):
            for kind in ("Requires", "Ensures"):
                prefix = f"{kind}Violated: {fn.name} clause "
                if res.args[0].startswith(prefix):
                    self.tripped.add(f"{kind.lower()} {fn.name} {res.args[0][len(prefix):]}")
        return res


def return_sites(module: Any) -> dict[tuple[str, int], str]:
    """Every `return` statement in the contract: (function, line) -> function name."""
    out: dict[tuple[str, int], str] = {}

    def walk(stmts, fn):
        for s in stmts:
            if isinstance(s, Return):
                out[(fn, s.line)] = fn
            elif isinstance(s, If):
                walk(s.then.stmts, fn)
                if s.orelse is not None:
                    walk(s.orelse.stmts, fn)
            elif isinstance(s, MatchExpr):
                for arm in s.arms:
                    if isinstance(arm.body, Block):
                        walk(arm.body.stmts, fn)
    for f in module.functions.values():
        walk(f.body.stmts, f.name)
    return out


class _MockFault(Exception):
    pass


def _mock_bindings(module: Any, mocks: dict, calls: list[str], faults: list[str], limits: dict[str, int] | None = None):
    bindings = {}
    for cname, decl in module.caps.items():
        spec = mocks.get(cname)

        def make(cname=cname, decl=decl, spec=spec):
            queue = list(spec) if isinstance(spec, list) else None

            def cap(*args):
                calls.append(cname)
                limit = (limits or {}).get(cname)
                if limit is not None and calls.count(cname) > limit:
                    faults.append(f"calls '{cname}' more than its max_calls ({limit}) in vectocheck.json allows; "
                                  "the real run would fail with CallBudgetExceeded")
                    return Variant("Err", ("CallBudgetExceeded",))
                if spec is None:
                    faults.append(f"called '{cname}' but the example gives no mock for it")
                    return Variant("Err", ("NoMock",))
                if queue is not None:
                    if not queue:
                        faults.append(f"called '{cname}' more times than the example has mocks for")
                        return Variant("Err", ("NoMockLeft",))
                    answer = queue.pop(0)
                else:
                    answer = spec
                try:
                    return from_json(answer, decl.ret, module, f"mock for {cname}")
                except ValueError_ as e:
                    faults.append(str(e))
                    return Variant("Err", ("BadMock",))
            return cap
        bindings[cname] = make()
    return bindings


def run_example(checked: Any, ex: dict, limits: dict[str, int] | None = None) -> ExampleResult:
    module = checked.module
    name = str(ex.get("name", "?"))
    says = str(ex.get("says", ""))
    tracer: list = []
    fail = lambda d, calls=(), res=None: ExampleResult(name, says, False, d, list(calls), res,  # noqa: E731
                                                       *(_trace(tracer[0]) if tracer else ()))
    extra = set(ex) - EXAMPLE_KEYS
    if extra:
        return fail(f"unknown keys {sorted(extra)}")
    entry = ex.get("entry")
    if entry not in module.functions:
        return fail(f"entry '{entry}' is not a function in the contract")
    fn = module.functions[entry]
    mocks = ex.get("mocks", {}) or {}
    if not isinstance(mocks, dict):
        return fail("mocks must be an object")
    unknown = set(mocks) - set(module.caps)
    if unknown:
        return fail(f"mocks for undeclared capabilities {sorted(unknown)}")
    try:
        args = bind_args(fn, ex.get("args", []), module)
    except ValueError_ as e:
        return fail(f"bad args: {e}")
    expect = ex.get("expect")
    if not isinstance(expect, dict) or len(expect) != 1 or next(iter(expect)) not in EXPECT_KINDS:
        return fail('expect must be {"ok": v}, {"err": v}, {"err_contains": "text"} or {"ok_kind": "Variant"}')
    if "ok_kind" in expect:
        why = ok_kind_problem(fn.ret, module, expect["ok_kind"])
        if why:
            return fail(why)

    calls: list[str] = []
    faults: list[str] = []
    interp = _Tracer(checked, _mock_bindings(module, mocks, calls, faults, limits))
    tracer.append(interp)
    res = interp.call(entry, args)
    got = to_json(res, fn.ret, module)
    forbidden = [c for c in ex.get("forbid_calls", []) or [] if c in calls]
    if forbidden:  # reported first: a broken safety promise matters more than a missing mock
        return fail(f"called forbidden capabilities {forbidden} (calls made: {calls})", calls, got)
    if faults:
        return fail("; ".join(faults), calls, got)

    kind, want = next(iter(expect.items()))
    if kind == "err_contains":
        if res.name != "Err" or str(want) not in json.dumps(plain(res.args[0])):
            return fail(f"expected an error containing {want!r}, got {short(got)}" + fuel_note(interp), calls, got)
    elif kind == "ok_kind":
        if outcome(got) != want:
            return fail(f"expected {want} (any details), got {short(got)}" + fuel_note(interp), calls, got)
    else:
        try:
            want_v = from_json({kind: want}, fn.ret, module, "expect")
            want_json = to_json(want_v, fn.ret, module)
        except ValueError_ as e:
            return fail(f"expect does not fit {fn.ret}: {e}", calls, got)
        if got != want_json:
            return fail(mismatch(want_json, got) + fuel_note(interp), calls, got)
    if "expect_calls" in ex and list(ex["expect_calls"]) != calls:
        return fail(f"expected capability calls {ex['expect_calls']}, got {calls}", calls, got)
    return ExampleResult(name, says, True, "", calls, got, *_trace(interp))


SHORT = 160
EXPECT_KINDS = ("ok", "err", "err_contains", "ok_kind")


def outcome(x: Any) -> str | None:
    """The union variant inside an Ok result: {"ok": "Go"} and {"ok": {"tag": "Ask", ...}} -> the name."""
    if not (isinstance(x, dict) and set(x) == {"ok"}):
        return None
    v = x["ok"]
    if isinstance(v, str):
        return v
    if isinstance(v, dict) and isinstance(v.get("tag"), str) and set(v) <= {"tag", "args"}:
        return v["tag"]
    return None


def ok_union(ret: Any, module: Any) -> list[str] | None:
    """The variant names of the union inside Result[Union, E], or None if the Ok type is not a union."""
    if getattr(ret, "name", None) != "Result" or not getattr(ret, "args", None):
        return None
    td = module.types.get(ret.args[0].name) if hasattr(module, "types") else None
    vs = getattr(getattr(td, "definition", None), "variants", None)
    return [v for v, _ in vs] if vs else None


def ok_kind_problem(ret: Any, module: Any, want: Any) -> str | None:
    """Why {"ok_kind": want} can't be used with this return type, or None."""
    names = ok_union(ret, module)
    if names is None:
        return f"ok_kind needs a function that returns Result[<a Union type>, ...]; this one returns {ret}"
    if not isinstance(want, str) or want not in names:
        return f"ok_kind must name one of {', '.join(names)}; got {json.dumps(want, ensure_ascii=False)}"
    return None


def short(v: Any) -> str:
    """JSON of v, cut to one readable line."""
    t = json.dumps(v, ensure_ascii=False)
    return t if len(t) <= SHORT else t[:SHORT - 25] + f"... ({len(t)} characters)"


def first_difference(want: Any, got: Any, path: str = "") -> tuple[str, Any, Any] | None:
    """The first place two JSON values differ: (path, expected part, actual part), or None if equal."""
    if want == got and type(want) is type(got):
        return None
    if isinstance(want, list) and isinstance(got, list):
        for i, (a, b) in enumerate(zip(want, got)):
            d = first_difference(a, b, f"{path}[{i}]")
            if d:
                return d
        if len(want) != len(got):
            i = min(len(want), len(got))
            return (f"{path}[{i}]", want[i] if i < len(want) else "(nothing: the list ends here)",
                    got[i] if i < len(got) else "(nothing: the list ends here)")
        return None
    if isinstance(want, dict) and isinstance(got, dict):
        for k in list(want) + [k for k in got if k not in want]:
            if k not in got:
                return f"{path}.{k}", want[k], "(missing)"
            if k not in want:
                return f"{path}.{k}", "(missing)", got[k]
            d = first_difference(want[k], got[k], f"{path}.{k}")
            if d:
                return d
        return None
    return path, want, got


def mismatch(want: Any, got: Any) -> str:
    """One readable line: the whole values when short, else only the first item that differs."""
    whole = f"expected {json.dumps(want, ensure_ascii=False)}, got {json.dumps(got, ensure_ascii=False)}"
    if len(whole) <= 2 * SHORT or not (isinstance(want, dict) and isinstance(got, dict) and set(want) == set(got)):
        return f"expected {short(want)}, got {short(got)}"
    d = first_difference(want, got)
    if d is None:
        return whole[:2 * SHORT] + "..."
    where, a, b = d
    return (f"first difference at {where.lstrip('.') or 'the top level'}: expected {short(a)}, got {short(b)} "
            f"(expected {short(want)}, got {short(got)})")


def fuel_note(interp: "_Tracer") -> str:
    """Where the run was when it ran out of fuel, if it did."""
    w = interp.fuel_where
    if not w:
        return ""
    op, line, item, total = w
    if op is None:
        return f" (it ran out of fuel at line {line}, outside any map/filter/all/any)"
    return (f" (it ran out of fuel in {op} at line {line}, on item {item} of {total}; "
            "split the inputs into table rows, one per case, so each gets its own fuel)")


def _trace(interp: "_Tracer") -> tuple[frozenset, frozenset]:
    return frozenset(interp.reached), frozenset(interp.tripped)


def _cell_text(v: Any) -> str:
    return v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)


def _fill(template: str, values: dict) -> str:
    for k, v in values.items():
        template = template.replace("{" + k + "}", _cell_text(v))
    return template


def _base_case(entry: dict, keys: set[str]) -> dict:
    return {k: entry[k] for k in ("entry", "mocks", "expect", "expect_calls", "forbid_calls") if k in entry and k in keys}


def _expand_table(t: dict) -> tuple[list[dict], list[Problem]]:
    name = str(t.get("table"))
    bad = lambda msg: ([], [Problem("examples", "X_BAD_TABLE", msg, 0, name)])  # noqa: E731
    extra = set(t) - TABLE_KEYS
    if extra:
        return bad(f"unknown keys {sorted(extra)}")
    cols, rows = t.get("columns"), t.get("rows")
    if not isinstance(cols, list) or not cols or not all(isinstance(c, str) for c in cols) or len(set(cols)) != len(cols):
        return bad("columns must be a non-empty list of distinct names")
    if not isinstance(rows, list) or not rows:
        return bad("rows must be a non-empty list")
    base_args = t.get("args", {})
    if not isinstance(base_args, dict):
        return bad("a table's args must be an object (named arguments)")
    if len(rows) > MAX_CASES:
        return bad(f"table has more than {MAX_CASES} rows")
    out = []
    for i, row in enumerate(rows, 1):
        if not isinstance(row, list) or len(row) != len(cols):
            return bad(f"row {i} must be a list of {len(cols)} values, one per column")
        cells = dict(zip(cols, row))
        case = _base_case(t, TABLE_KEYS)
        case["name"] = f"{name} [row {i}]"
        case["args"] = {**base_args, **{c: v for c, v in cells.items() if c not in CASE_COLUMNS}}
        for c in CASE_COLUMNS & set(cells):
            case[c] = cells[c]
        says = cells.get("says", t.get("says", name))
        case["says"] = _fill(str(says), cells)
        out.append(case)
    return out, []


def _expand_property(p: dict) -> tuple[list[dict], list[Problem]]:
    name = str(p.get("property"))
    bad = lambda msg: ([], [Problem("examples", "X_BAD_PROPERTY", msg, 0, name)])  # noqa: E731
    extra = set(p) - PROPERTY_KEYS
    if extra:
        return bad(f"unknown keys {sorted(extra)}")
    fe = p.get("for_each")
    if not isinstance(fe, dict) or not fe or not all(isinstance(v, list) and v for v in fe.values()):
        return bad('for_each must map each parameter name to a non-empty list of values, e.g. {"name": ["a", "b"]}')
    if "expect" not in p:
        return bad("a property needs an expect that holds for every value")
    base_args = p.get("args", {})
    if not isinstance(base_args, dict):
        return bad("a property's args must be an object (named arguments)")
    total = 1
    for vals in fe.values():
        total *= len(vals)
        if total > MAX_CASES:
            return bad(f"for_each makes more than {MAX_CASES} cases")
    combos: list[dict] = [{}]
    for k, vals in fe.items():
        combos = [{**c, k: v} for c in combos for v in vals]
    out = []
    for c in combos:
        case = _base_case(p, PROPERTY_KEYS)
        label = _cell_text(next(iter(c.values()))) if len(c) == 1 else ", ".join(f"{k}={_cell_text(v)}" for k, v in c.items())
        case["name"] = f"{name} [{label}]"
        case["args"] = {**base_args, **c}
        case["says"] = _fill(str(p["says"]), c) if "says" in p else f"{name} ({label})"
        out.append(case)
    return out, []


def expand_examples(examples: Any) -> tuple[list[Any], list[Problem]]:
    """examples.json entries -> concrete cases. Tables and properties become one case per row/value;
    ordinary examples pass through unchanged. Exporters and runners should call this first."""
    if not isinstance(examples, list):
        return [], [Problem("examples", "X_NOT_LIST", "examples.json must be a JSON array")]
    cases: list[Any] = []
    problems: list[Problem] = []
    for ex in examples:
        if isinstance(ex, dict) and "table" in ex:
            got, probs = _expand_table(ex)
        elif isinstance(ex, dict) and "property" in ex:
            got, probs = _expand_property(ex)
        else:
            got, probs = [ex], []
        cases += got
        problems += probs
        if len(cases) > MAX_CASES:
            return cases[:MAX_CASES], problems + [Problem("examples", "X_TOO_MANY",
                                                          f"tables and properties expand to more than {MAX_CASES} cases")]
    return cases, problems


def run_examples(checked: Any, examples: Any, limits: dict[str, int] | None = None) -> tuple[list[ExampleResult], list[Problem]]:
    """limits: per-capability max_calls from vectocheck.json, enforced here exactly as the runtime does."""
    if not isinstance(examples, list):
        return [], [Problem("examples", "X_NOT_LIST", "examples.json must be a JSON array")]
    if not examples:
        return [], [Problem("examples", "X_EMPTY", "write at least one example per entrypoint")]
    if len(examples) > MAX_EXAMPLES:
        return [], [Problem("examples", "X_TOO_MANY", f"at most {MAX_EXAMPLES} examples. Put inputs that share a "
                            "shape into a table (one row per input) or a property (for_each): each counts as "
                            "one example, with up to 5,000 rows in all")]
    examples, expand_problems = expand_examples(examples)
    if expand_problems:
        return [], expand_problems
    results, problems = [], []
    for ex in examples:
        r = run_example(checked, ex, limits) if isinstance(ex, dict) else ExampleResult("?", "", False, "example must be an object")
        results.append(r)
        if not r.passed:
            problems.append(Problem("examples", "X_FAILED", r.detail, 0, r.name))
    return results, problems
