"""Experimental offline verifier. Unsupported is never a proof."""
from __future__ import annotations

from dataclasses import dataclass
from itertools import chain

from ._finite_tier import OutsideTierScope, select_tier_arm, tier_partitions
from ._literal_text import PREDICATES, contradicts, holds
from .air import FrozenMap, Interpreter, Record, UNIT, INT32_MIN, INT32_MAX
from vectocheck_runtime.lang.interpreter import MAX_STRING_CHARS
from vectocheck_py.parser import Binary, Call, Field, If, Let, Lit, MatchExpr, Name, RecordDef, Return, Unary, UnionDef


class Unknown(Exception):
    """The bounded engine cannot decide this case."""


@dataclass(frozen=True)
class Slot:
    path: tuple[str, ...]
    kind: str


@dataclass(frozen=True)
class _Shift:
    slot: Slot
    offset: int


@dataclass(frozen=True)
class Ctor:
    name: str
    args: tuple = ()


# Seeds are concrete replay defaults, never facts about opaque inputs.
_REPLAY_DEFAULTS = {
    "String": "",
    "Int32": 0,
    "Bool": False,
    "Map": FrozenMap.make({}),
    "List": (),
    "Option": Ctor("None"),
}


@dataclass(frozen=True)
class Atom:
    kind: str
    left: object
    right: object


@dataclass(frozen=True)
class Formula:
    op: str
    args: tuple


@dataclass(frozen=True)
class Report:
    verdict: str
    eligibility: str = "unknown"
    witness: tuple | None = None
    clause: int | None = None
    reason: str | None = None


def _not(a):
    return not a if type(a) is bool else Formula("not", (a,))


def _and(a, b):
    if type(a) is bool:
        return b if a else False
    if type(b) is bool:
        return a if b else False
    return Formula("and", (a, b))


def _or(a, b):
    return _not(_and(_not(a), _not(b)))


def _bool(value):
    if type(value) is bool or isinstance(value, (Atom, Formula)):
        return value
    if isinstance(value, Slot) and value.kind == "Bool":
        return Atom("bool", value, True)
    raise Unknown("unsupported Boolean value")


def _kind(value):
    if isinstance(value, _Shift):
        return "Int32"
    if isinstance(value, Slot):
        return value.kind
    return {int: "Int32", str: "String", bool: "Bool"}.get(type(value))


def _eq(a, b):
    if isinstance(a, Ctor) and isinstance(b, Ctor):
        if a.name != b.name or len(a.args) != len(b.args):
            return False
        out = True
        for left, right in zip(a.args, b.args):
            out = _and(out, _eq(left, right))
        return out
    if a is UNIT and b is UNIT:
        return True
    ka, kb = _kind(a), _kind(b)
    if ka == kb == "Int32":
        return _and(_le(a, b), _le(b, a))
    if ka == kb == "String":
        if type(a) is str and type(b) is str:
            return a == b
        if type(a) is str:
            a, b = b, a
        if type(b) is str:
            return Atom("equal", a, b)
    if ka == kb == "Bool" or all(isinstance(v, (bool, Atom, Formula)) for v in (a, b)):
        a, b = _bool(a), _bool(b)
        return _or(_and(a, b), _and(_not(a), _not(b)))
    raise Unknown("unsupported equality")


def _le(a, b, offset=0):
    if _kind(a) != "Int32" or _kind(b) != "Int32":
        raise Unknown("unsupported comparison")
    if isinstance(a, _Shift):
        offset -= a.offset
        a = a.slot
    if isinstance(b, _Shift):
        offset += b.offset
        b = b.slot
    if type(a) is int and type(b) is int:
        return a - b <= offset
    return Atom("le", a, (b, offset))


class _Solver:
    def __init__(self, checked, budget):
        self.checked, self.module, self.budget = checked, checked.module, budget
        self.slots = {}
        self.tier_path, self.variants, self.tag = None, (), None

    def step(self, count=1):
        if self.budget < count:
            raise Unknown("solver work budget exhausted")
        self.budget -= count

    def domain(self, t, path, collect=True, seen=frozenset(), depth=0):
        self.step()
        if depth > 24:
            raise Unknown("value shape exceeds proof scope")
        n = t.name
        if n in _REPLAY_DEFAULTS:
            if collect:
                self.slots[path] = Slot(path, n)
            else:
                for item in t.args:
                    self.domain(item, (), False, seen, depth + 1)
            return _REPLAY_DEFAULTS[n]
        if n == "Unit":
            return UNIT
        if n == "Result" and not collect:
            for item in t.args:
                self.domain(item, (), False, seen, depth + 1)
            return None
        decl = self.module.types.get(n)
        d = decl.definition if decl else None
        if n in seen:
            raise Unknown("recursive value shape")
        if isinstance(d, RecordDef):
            return Record.make(n, {k: self.domain(ft, (*path, k), collect, seen | {n}, depth + 1)
                                   for k, ft in d.fields})
        if collect and path == self.tier_path and isinstance(d, UnionDef):
            return Ctor(self.tag)
        if isinstance(d, UnionDef) and not collect:
            for _, fields in d.variants:
                for ft in fields:
                    self.domain(ft, (), False, seen | {n}, depth + 1)
            return None
        raise Unknown("unsupported type or refinement: " + n)

    def arithmetic(self, op, a, b, guard):
        if op == "+" and type(a) is int and type(b) is not int:
            a, b = b, a
        if _kind(a) != "Int32" or type(b) is not int:
            raise Unknown("arithmetic outside one-variable Int32 scope")
        offset = b if op == "+" else -b
        if type(a) is int:
            value = a + offset
        elif isinstance(a, _Shift):
            value = _Shift(a.slot, a.offset + offset)
        else:
            value = _Shift(a, offset)
        outside = _or(_le(value, INT32_MIN, -1), _le(INT32_MAX, value, -1))
        if self.solve(_and(guard, outside))[0] != "empty":
            raise Unknown("Int32 arithmetic range not proved")
        return value

    def expr(self, e, env, guard=True):
        self.step()
        if isinstance(e, Lit):
            v = e.value
            if type(v) is str and len(v) > MAX_STRING_CHARS:
                raise Unknown("oversized literal")
            return UNIT if v is None else v
        if isinstance(e, Name):
            if e.ident in env:
                return env[e.ident]
            if e.ident in self.module.consts:
                return self.expr(self.module.consts[e.ident].value, {}, guard)
            if e.ident == "None" or e.ident in self.checked.ctors:
                return Ctor(e.ident)
        if isinstance(e, Field):
            obj = self.expr(e.obj, env, guard)
            if isinstance(obj, Record):
                try:
                    return obj.get(e.name)
                except KeyError:
                    raise Unknown("unknown field") from None
        if isinstance(e, Unary) and e.op == "not":
            return _not(_bool(self.expr(e.operand, env, guard)))
        if (isinstance(e, Unary) and e.op == "-" and isinstance(e.operand, Lit)
                and type(e.operand.value) is int and 0 <= e.operand.value <= INT32_MAX):
            self.step()  # literal operand
            return -e.operand.value
        if isinstance(e, Binary):
            a = self.expr(e.left, env, guard)
            if e.op in ("and", "or"):
                a = _bool(a)
                if (e.op == "and" and a is False) or (e.op == "or" and a is True):
                    return a
                right_guard = _and(guard, a if e.op == "and" else _not(a))
                if self.solve(right_guard)[0] == "empty":
                    return a
                b = _bool(self.expr(e.right, env, right_guard))
                return _and(a, b) if e.op == "and" else _or(a, b)
            b = self.expr(e.right, env, guard)
            if e.op in ("+", "-"):
                return self.arithmetic(e.op, a, b, guard)
            if e.op in ("==", "!="):
                eq = _eq(a, b)
                return eq if e.op == "==" else _not(eq)
            if e.op in ("<", "<=", ">", ">="):
                if e.op in (">", ">="):
                    a, b = b, a
                return _le(a, b, -1 if e.op in ("<", ">") else 0)
        if isinstance(e, Call) and isinstance(e.callee, Name):
            n = e.callee.ident
            if n not in env and n not in self.module.functions and n not in self.module.caps:
                if n in ("Ok", "Err", "Some") or n in self.checked.ctors:
                    return Ctor(n, tuple(self.expr(x, env, guard) for x in e.args))
                if n in PREDICATES and len(e.args) == 2:
                    a, b = (self.expr(x, env, guard) for x in e.args)
                    if _kind(a) == "String" and type(b) is str:
                        if type(a) is str:
                            return holds(n, a, b)
                        return True if not b else Atom(n, a, b)
            raise Unknown("unsupported call: " + n)
        raise Unknown("unsupported expression: " + (e.op if isinstance(e, (Unary, Binary)) else type(e).__name__))

    def clauses(self, f, positive=True):
        """Yield conjunctions lazily. No distinction between guessed and proved UNSAT."""
        self.step()
        if type(f) is bool:
            if f == positive:
                yield ()
        elif isinstance(f, Atom):
            yield ((f, positive),)
        elif f.op == "not":
            yield from self.clauses(f.args[0], not positive)
        elif (f.op == "and") == positive:
            for a in self.clauses(f.args[0], positive):
                for b in self.clauses(f.args[1], positive):
                    self.step()
                    yield (*a, *b)
        else:
            for sub in f.args:
                yield from self.clauses(sub, positive)

    def conjunction(self, items):
        # Edge (u,v,k) means v <= u+k. None is the distinguished zero potential.
        ints = [s for s in self.slots.values() if s.kind == "Int32"]
        edges = list(chain.from_iterable(((None, s, INT32_MAX), (s, None, -INT32_MIN)) for s in ints))
        values = {}
        words = {}
        for a, yes in items:
            self.step()
            if a.kind == "le":
                x, (y, k) = a.left, a.right
                if not yes:
                    x, y, k = y, x, -k - 1
                if type(x) is int:
                    k, x = k - x, None
                if type(y) is int:
                    k, y = k + y, None
                edges.append((y, x, k))
            elif a.kind == "bool":
                if a.left in values and values[a.left] != yes:
                    return "empty", {}
                values[a.left] = yes
            else:
                words.setdefault(a.left, []).append((a.kind, a.right, yes))

        d = dict.fromkeys([None, *ints], 0)
        for _ in d:
            changed = False
            for u, v, k in edges:
                self.step()
                if d[v] > d[u] + k:
                    d[v] = d[u] + k
                    changed = True
            if not changed:
                break
        else:
            return "empty", {}
        values.update({s: d[s] - d[None] for s in ints})
        unknown = False
        for s, facts in words.items():
            def matches(candidate):
                for op, literal, expected in facts:
                    self.step(1 + (len(candidate) + len(literal)) // 256)
                    if holds(op, candidate, literal) != expected:
                        return False
                return True

            eq = next((p for op, p, yes in facts if op == "equal" and yes), None)
            if eq is not None:
                if not matches(eq):
                    return "empty", {}
                values[s] = eq
                continue
            for i, first in enumerate(facts):
                for j in range(i):
                    second = facts[j]
                    self.step(1 + (len(first[1]) + len(second[1])) // 256)
                    if contradicts(first, second):
                        return "empty", {}
            found = next((c for c in self.text_candidates(facts)
                          if len(c) <= MAX_STRING_CHARS and matches(c)), None)
            if found is None:
                unknown = True
            else:
                values[s] = found
        if unknown:
            return "unknown", {}
        for atom, required in items:
            self.step()
            left = values.get(atom.left, atom.left)
            if atom.kind == "le":
                right, limit = atom.right
                actual = left - values.get(right, right) <= limit
            elif atom.kind in ("equal", "bool"):
                actual = left == atom.right
            else:
                actual = holds(atom.kind, left, atom.right)
            if actual != required:
                return "unknown", {}
        return "witness", values

    def text_candidates(self, facts):
        # A candidate can witness satisfiability. Running out is never a proof.
        yield from ("", "a", "0")
        prefix = max((p for op, p, yes in facts if op == "starts_with" and yes),
                     key=len, default="")
        suffix = max((p for op, p, yes in facts if op == "ends_with" and yes),
                     key=len, default="")
        parts = [p for op, p, yes in facts if yes]
        yield from parts
        for k in range(min(len(prefix), len(suffix), 64), -1, -1):
            self.step()
            if prefix[len(prefix) - k:] == suffix[:k]:
                yield prefix + suffix[k:]
        middle = list(dict.fromkeys(p for op, p, yes in facts if op == "contains" and yes))
        size = sum(map(len, middle)) + len(prefix) + len(suffix)
        if size > MAX_STRING_CHARS:
            return
        yield prefix + "".join(middle) + suffix
        if size + len(middle) + 1 <= MAX_STRING_CHARS:
            for sep in ("x", "_", "0", " "):
                self.step()
                yield sep.join((prefix, *middle, suffix))

    def solve(self, f):
        unknown = False
        for items in self.clauses(f):
            kind, values = self.conjunction(items)
            if kind == "witness":
                return kind, values
            unknown |= kind == "unknown"
        return ("unknown" if unknown else "empty"), {}

    def symbolic(self, value, path):
        if isinstance(value, Record):
            return Record.make(value.type_name, {k: self.symbolic(v, (*path, k)) for k, v in value.fields})
        return self.slots.get(path, value)

    def concrete(self, value, model):
        if isinstance(value, Slot):
            return self.concrete(model.get(value, _REPLAY_DEFAULTS[value.kind]), model)
        if isinstance(value, Record):
            return Record.make(value.type_name, {k: self.concrete(v, model) for k, v in value.fields})
        if isinstance(value, Ctor):
            from .air import Variant
            return Variant(value.name, tuple(self.concrete(a, model) for a in value.args))
        return value

    def paths(self, stmts, env, guard):
        """Yield returns, unsupported paths, and local block fallthrough."""
        for s in stmts:
            self.step()
            try:
                if isinstance(s, Return):
                    yield "return", guard, self.expr(s.value, env, guard)
                    return
                if isinstance(s, Let):
                    env = {**env, s.name: self.expr(s.value, env, guard)}
                    continue
                if isinstance(s, If):
                    cond = _bool(self.expr(s.cond, env, guard))
                    fall = False
                    for block, test in ((s.then, cond), (s.orelse, _not(cond))):
                        path = _and(guard, test)
                        if self.solve(path)[0] == "empty":
                            continue
                        if block is None:
                            fall = _or(fall, path)
                            continue
                        for kind, outcome, value in self.paths(block.stmts, env, path):
                            if kind == "fall":
                                fall = _or(fall, outcome)
                            else:
                                yield kind, outcome, value
                    guard = fall
                    if guard is False:
                        return
                    continue
                if isinstance(s, MatchExpr) and self.tier_path is not None:
                    tag = self.expr(s.scrutinee, env, guard)
                    if not isinstance(tag, Ctor) or tag.args or tag.name not in self.variants:
                        raise Unknown("unsupported match value")
                    _, block = select_tier_arm(s, tag.name, self.variants, self.step)
                    fall = False
                    for kind, outcome, value in self.paths(block.stmts, env, guard):
                        if kind == "fall":
                            fall = _or(fall, outcome)
                        else:
                            yield kind, outcome, value
                    guard = fall
                    if guard is False:
                        return
                    continue
                raise Unknown("unsupported statement: " + type(s).__name__)
            except Unknown as exc:
                yield "unknown", guard, str(exc)
                return
        yield "fall", guard, None


class _Replay(Interpreter):
    def __init__(self, checked):
        super().__init__(checked, {})
        self.clause = None

    def _observe_false_postcondition(self, fn, clause):
        if self.depth == 1:
            self.clause = clause


def check_function(checked, name: str, *, budget: int = 50_000) -> Report:
    """Check one statically accepted pure function without changing runtime behavior."""
    if type(budget) is not int or budget < 0:
        return Report("Inconclusive", reason="invalid solver work budget")
    fn = checked.module.functions.get(name)
    if fn is None or fn.effects or not fn.ensures or checked.module.caps:
        return Report("Inconclusive", reason="requires a capability-free function with postconditions")
    solver = _Solver(checked, budget)
    try:
        solver.tier_path, solver.variants = tier_partitions(solver.module, fn.params, solver.step)
        solver.domain(fn.ret, (), False)
        eligible = "proved_empty"
        unresolved = None
        for solver.tag in solver.variants:
            solver.slots.clear()
            report = _check_partition(solver, fn, name)
            if report.verdict == "Refuted":
                return report
            if report.verdict == "Inconclusive":
                unresolved = unresolved or report.reason
            if report.eligibility == "witnessed":
                eligible = "witnessed"
        if unresolved:
            return Report("Inconclusive", "witnessed" if eligible == "witnessed" else "unknown",
                          reason=unresolved)
        return Report("Verified", eligible)
    except (Unknown, OutsideTierScope, RecursionError) as exc:
        return Report("Inconclusive", reason=str(exc) or "solver recursion limit")


def _check_partition(solver, fn, name):
    eligible = "unknown"
    try:
        seed = {p.name: solver.domain(p.type, (p.name,)) for p in fn.params}
        env = {p: solver.symbolic(v, (p,)) for p, v in seed.items()}
        entry = True
        for expr in fn.requires:
            if solver.solve(entry)[0] == "empty":
                return Report("Verified", "proved_empty")
            entry = _and(entry, _bool(solver.expr(expr, env, entry)))
        outcome, _ = solver.solve(entry)
        if outcome == "empty":
            return Report("Verified", "proved_empty")
        if outcome == "witness":
            eligible = "witnessed"
        reason = None if eligible == "witnessed" else "input eligibility is uncertain"
        for kind, path, value in solver.paths(fn.body.stmts, env, entry):
            if kind != "return":
                reason = reason or (value if kind == "unknown" else "no supported return")
                continue
            post = {**env, "result": value}
            for expr in fn.ensures:
                try:
                    condition = _bool(solver.expr(expr, post, path))
                    negated = _and(path, _not(condition))
                    status, model = solver.solve(negated)
                except Unknown as exc:
                    reason = reason or str(exc)
                    break
                if status == "empty":
                    path = _and(path, condition)
                    continue
                if status == "witness":
                    args = tuple(solver.concrete(env[p.name], model) for p in fn.params)
                    replay = _Replay(solver.checked)
                    replay.call(name, list(args))
                    if replay.clause is not None:
                        return Report("Refuted", "witnessed", args, replay.clause)
                reason = reason or "unable to prove or replay a violation"
                # Following clauses are only evaluated after this clause succeeds.
                break
        return Report("Inconclusive", eligible, reason=reason) if reason else Report("Verified", eligible)
    except (Unknown, OutsideTierScope, RecursionError) as exc:
        return Report("Inconclusive", eligible, reason=str(exc) or "solver recursion limit")
