"""Standalone, offline checker for Slice-1 AIR proof hints.

The checked program supplies coverage and arithmetic facts. The certificate
supplies no bounds, environments or route assumptions, and cannot add authority.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass

from ._finite_tier import OutsideTierScope, select_tier_arm, tier_partitions
from ._literal_text import PREDICATES, STRING_ATOMS, contradicts, holds
from .air import INT32_MAX, INT32_MIN, check_contract
from vectocheck_py.parser import Binary, Call, Field, If, Let, Lit, MatchExpr, Name, RecordDef, Return, Unary, UnionDef
from vectocheck_runtime.lang.interpreter import MAX_STRING_CHARS

_MAX_STEPS = 20_000
_MAX_DEPTH = 48
_MAX_ROUTE = 48


@dataclass(frozen=True)
class Split:
    atom: tuple
    yes: Split | Close
    no: Split | Close


@dataclass(frozen=True)
class Close:
    kind: str
    # neg_cycle: (AST address, "comparison" | "eq_le" | "eq_ge");
    # str_conflict: the two AST addresses of active string predicates.
    edges: tuple = ()


@dataclass(frozen=True)
class CertificateResult:
    verdict: str
    reason: str = ""


class _Unknown(Exception):
    pass


class _Reject(Exception):
    pass


@dataclass(frozen=True)
class _Int:
    path: tuple


@dataclass(frozen=True)
class _Str:
    path: tuple


@dataclass(frozen=True)
class _Atom:
    ref: tuple


@dataclass(frozen=True)
class _Bool:
    op: str
    left: object
    right: object = None


@dataclass(frozen=True)
class _Ctor:
    name: str
    args: tuple


class _Checker:
    def __init__(self, checked, budget):
        self.module = checked.module
        self.ctors = checked.ctors
        self.budget = budget
        self.atoms = {}
        self.obligations = {}

    def step(self, count=1):
        self.budget -= count
        if self.budget < 0:
            raise _Unknown("certificate work budget exhausted")

    def key(self, value, parts=0):
        self.step()
        if type(value) is tuple and len(value) <= _MAX_DEPTH + 4 and parts < 5:
            return all(self.key(v, parts + 1) for v in value)
        return ((type(value) is int and 0 <= value <= _MAX_STEPS)
                or (type(value) is str and len(value) <= 256)
                or type(value) is bool)

    def ty(self, t, path, *, param=False, depth=0):
        self.step()
        if depth >= 16:
            raise _Unknown("unsupported type depth")
        if t.name == "Int32":
            return _Int(path) if param else None
        if t.name == "Bool":
            return self.atom(("input", *path), ("bool",)) if param else None
        if t.name == "String":
            return _Str(path) if param else None
        if t.name == "Result" and not param:
            for i, part in enumerate(t.args):
                self.ty(part, (*path, i), depth=depth + 1)
            return None
        decl = self.module.types.get(t.name)
        if param and path == self.tier_path and decl is not None and isinstance(decl.definition, UnionDef):
            return _Ctor(self.tag, ())
        if param and decl is not None and isinstance(decl.definition, RecordDef):
            return {k: self.ty(ft, (*path, k), param=True, depth=depth + 1)
                    for k, ft in decl.definition.fields}
        raise _Unknown("unsupported type: " + t.name)

    def atom(self, ref, comparison):
        if self.atoms.setdefault(ref, comparison) != comparison:
            raise _Unknown("ambiguous source coordinate")
        return _Atom(ref)

    @staticmethod
    def boolean(v):
        if type(v) is bool or isinstance(v, (_Atom, _Bool)):
            return v
        raise _Unknown("unsupported Boolean value")

    def equal(self, a, b, ref):
        self.step()
        if isinstance(a, _Ctor) and isinstance(b, _Ctor):
            if (a.name, len(a.args)) != (b.name, len(b.args)):
                return False
            expr = True
            for i, (x, y) in enumerate(zip(a.args, b.args)):
                expr = _Bool("and", expr, self.equal(x, y, (*ref, i)))
            return expr
        if type(a) is type(b) and type(a) in (str, int, bool):
            return a == b
        if all(type(v) is int or isinstance(v, _Int) for v in (a, b)):
            return self.atom(ref, ("eq", a, b, 0))
        if isinstance(b, _Str) and type(a) is str:
            a, b = b, a
        if isinstance(a, _Str) and type(b) is str:
            return self.atom(ref, ("equal", a, b))
        a, b = self.boolean(a), self.boolean(b)
        if type(a) is bool:
            return b if a else _Bool("not", b)
        if type(b) is bool:
            return a if b else _Bool("not", a)
        return _Bool("or", _Bool("and", a, b), _Bool("and", _Bool("not", a), _Bool("not", b)))

    def expr(self, e, env, ref):
        self.step()
        if len(ref) > _MAX_DEPTH:
            raise _Unknown("source nesting outside certificate scope")
        if isinstance(e, Lit):
            v = e.value
            if (type(v) is bool or (type(v) is int and INT32_MIN <= v <= INT32_MAX)
                    or (type(v) is str and len(v) <= MAX_STRING_CHARS)):
                return v
        elif isinstance(e, Name):
            if e.ident in env:
                return env[e.ident]
            if e.ident in self.variants and e.ident not in self.module.consts:
                return _Ctor(e.ident, ())
        elif isinstance(e, Field):
            obj = self.expr(e.obj, env, (*ref, "obj"))
            if type(obj) is dict and e.name in obj:
                return obj[e.name]
        elif isinstance(e, Unary) and e.op == "not":
            return _Bool("not", self.boolean(self.expr(e.operand, env, (*ref, "arg"))))
        elif (isinstance(e, Unary) and e.op == "-" and isinstance(e.operand, Lit)
              and type(e.operand.value) is int and 0 <= e.operand.value <= INT32_MAX):
            self.step()  # literal operand
            return -e.operand.value
        elif isinstance(e, Binary):
            a = self.expr(e.left, env, (*ref, "l"))
            # Only total expressions in the supported subset; a literal
            # short circuit still need not translate an unevaluated operand.
            if (e.op == "and" and a is False) or (e.op == "or" and a is True):
                return a
            b = self.expr(e.right, env, (*ref, "r"))
            if e.op in ("and", "or"):
                return _Bool(e.op, self.boolean(a), self.boolean(b))
            if e.op in ("==", "!="):
                value = self.equal(a, b, ref)
                return value if e.op == "==" else _Bool("not", value)
            if e.op in ("<", "<=", ">", ">=") and all(
                type(v) is int or isinstance(v, _Int) for v in (a, b)
            ):
                if e.op in (">", ">="):
                    a, b = b, a
                k = -int(e.op in ("<", ">"))
                if type(a) is type(b) is int:
                    return a - b <= k
                return self.atom(ref, ("le", a, b, k))
        elif isinstance(e, Call) and isinstance(e.callee, Name):
            n = e.callee.ident
            if n in ("Ok", "Err") and n not in self.module.functions and len(e.args) == 1:
                return _Ctor(n, (self.expr(e.args[0], env, (*ref, "arg")),))
            if (n in PREDICATES and n not in env and n not in self.module.functions
                    and n not in self.module.caps and len(e.args) == 2):
                a = self.expr(e.args[0], env, (*ref, "arg", 0))
                b = self.expr(e.args[1], env, (*ref, "arg", 1))
                if type(b) is str:
                    if type(a) is str:
                        return holds(n, a, b)
                    if isinstance(a, _Str):
                        return True if not b else self.atom(ref, (n, a, b))
        raise _Unknown("unsupported expression: " + getattr(e, "op", type(e).__name__))

    def walk(self, block, env, path, incoming):
        if len(path) > _MAX_DEPTH:
            raise _Unknown("source nesting outside certificate scope")
        env = dict(env)
        routes = incoming
        for index, s in enumerate(block.stmts):
            self.step(len(routes) + 1)
            if not routes:
                break
            pos = (*path, index)
            if isinstance(s, Let):
                env[s.name] = self.expr(s.value, env, (*pos, "let"))
            elif isinstance(s, Return):
                v = self.expr(s.value, env, (*pos, "value"))
                if not isinstance(v, _Ctor):
                    raise _Unknown("return is outside constructor scope")
                post_env = {**self.entry, "result": v}
                for route, guards in routes:
                    previous = ()
                    for j, clause in enumerate(self.fn.ensures):
                        self.step()
                        # Include the return coordinate because 'result' is bound here.
                        claim = self.boolean(self.expr(clause, post_env, (*pos, "ensures", j)))
                        self.obligations[(route, pos, j)] = (self.requires + guards + previous, claim)
                        previous = (*previous, claim)
                return []
            elif isinstance(s, If):
                g = self.boolean(self.expr(s.cond, env, (*pos, "if")))
                if any(len(route) >= _MAX_ROUTE for route, _ in routes):
                    raise _Unknown("route length outside certificate scope")
                yes = [(r + ((pos, True),), f + (g,)) for r, f in routes]
                no = [(r + ((pos, False),), f + (_Bool("not", g),)) for r, f in routes]
                before = len(self.obligations)
                y = self.walk(s.then, env, (*pos, "then"), yes)
                n = self.walk(s.orelse, env, (*pos, "else"), no) if s.orelse is not None else no
                if len(self.obligations) != before or y != yes or n != no:
                    routes = y + n
                # Both branches completed without a return or escaping binding.
            elif isinstance(s, MatchExpr) and self.tier_path is not None:
                tag = self.expr(s.scrutinee, env, (*pos, "match"))
                if not isinstance(tag, _Ctor) or tag.args or tag.name not in self.variants:
                    raise _Unknown("unsupported match value")
                index, arm = select_tier_arm(s, tag.name, self.variants, self.step)
                routes = self.walk(arm, env, (*pos, "arm", index), routes)
            else:
                raise _Unknown("unsupported statement: " + type(s).__name__)
        return routes

    def truth(self, expr, choices):
        self.step()
        if type(expr) is bool:
            return expr
        if isinstance(expr, _Atom):
            return choices.get(expr.ref)
        a = self.truth(expr.left, choices)
        if expr.op == "not":
            return None if a is None else not a
        if (expr.op == "and" and a is False) or (expr.op == "or" and a is True):
            return a
        if a is None:
            return None
        return self.truth(expr.right, choices)

    def cycle(self, edges, choices):
        if not edges:
            return False
        balance, bound = Counter(), 0
        for cite in edges:
            self.step()
            if not self.key(cite) or type(cite) is not tuple or len(cite) != 2:
                return False
            ref, direction = cite
            info = self.atoms.get(ref)
            if info is None or ref not in choices or info[0] not in ("eq", "le"):
                return False
            op, a, b, k = info
            if op == "eq":
                if not choices[ref] or direction not in ("eq_le", "eq_ge"):
                    return False
                if direction == "eq_ge":
                    a, b = b, a
            elif direction != "comparison":
                return False
            elif not choices[ref]:
                a, b, k = b, a, -k - 1
            if isinstance(a, _Int):
                balance[a] += 1
            else:
                k -= a
            if isinstance(b, _Int):
                balance[b] -= 1
            else:
                k += b
            bound += k
        return bound < 0 and not any(balance.values())

    def text_conflict(self, refs, choices):
        if len(refs) != 2:
            return False
        facts = []
        slots = []
        for ref in refs:
            if type(ref) is not tuple or not self.key(ref) or ref not in choices:
                return False
            info = self.atoms.get(ref)
            if info is None or info[0] not in STRING_ATOMS:
                return False
            op, slot, literal = info
            slots.append(slot)
            facts.append((op, literal, choices[ref]))
        self.step(1 + sum(len(fact[1]) for fact in facts) // 256)
        return slots[0] == slots[1] and contradicts(*facts)

    def hint(self, node, assumptions, claim, choices, depth=0):
        self.step()
        if depth >= _MAX_DEPTH:
            raise _Unknown("hint nesting outside certificate scope")
        if type(node) is Split:
            ref = node.atom
            if not self.key(ref) or ref not in self.atoms or ref in choices:
                raise _Reject("invalid or repeated split")
            for yes, child in ((True, node.yes), (False, node.no)):
                choices[ref] = yes
                self.hint(child, assumptions, claim, choices, depth + 1)
            del choices[ref]
            return
        if type(node) is not Close or type(node.edges) is not tuple:
            raise _Reject("invalid proof hint")
        if len(node.edges) > self.budget:
            raise _Unknown("certificate work budget exhausted")
        if node.kind == "neg_cycle" and self.cycle(node.edges, choices):
            return
        if node.kind == "str_conflict" and self.text_conflict(node.edges, choices):
            return
        if not node.edges:
            if node.kind == "off_spine" and any(self.truth(x, choices) is False for x in assumptions):
                return
            if node.kind == "tautology" and self.truth(claim, choices) is True:
                return
        raise _Reject("proof hint does not discharge its obligation")

    def verify(self, name, certificate):
        self.fn = self.module.functions.get(name)
        if self.fn is None or self.fn.effects or not self.fn.ensures:
            raise _Unknown("expected a pure function with postconditions")
        self.tier_path, self.variants = tier_partitions(self.module, self.fn.params, self.step)
        self.ty(self.fn.ret, (), param=False)
        if self.tier_path is None:
            self.tag = None
            self.verify_partition(certificate)
            return
        if type(certificate) is not dict:
            raise _Reject("expected a proof map indexed by declared enum variants")
        self.step(len(certificate))
        if any(type(k) is not str or k not in self.variants for k in certificate):
            raise _Reject("unexpected enum variant proof")
        for self.tag in self.variants:
            self.verify_partition(certificate.get(self.tag, {}))

    def verify_partition(self, certificate):
        # A source address in one variant cannot borrow a fact from another.
        self.atoms.clear()
        self.obligations.clear()
        self.entry = {p.name: self.ty(p.type, (p.name,), param=True) for p in self.fn.params}
        self.requires = tuple(self.boolean(self.expr(e, self.entry, ("requires", i)))
                              for i, e in enumerate(self.fn.requires))
        if self.walk(self.fn.body, self.entry, ("body",), [((), ())]) or not self.obligations:
            raise _Unknown("unsupported path without a return")
        if type(certificate) is not dict:
            raise _Reject("expected a proof map")
        self.step(len(certificate))
        if any(not self.key(k) or k not in self.obligations for k in certificate):
            raise _Reject("unexpected proof obligation")
        for k, (assumptions, claim) in self.obligations.items():
            self.step()
            if k not in certificate:
                raise _Reject("missing proof obligation")
            self.hint(certificate[k], assumptions, claim, {})


def verify_certificate(source: str, function: str, certificate: dict, *, budget: int = _MAX_STEPS):
    """Check explicit hints against a freshly parsed AIR rule, with no solver calls."""
    if type(budget) is not int or not 0 < budget <= _MAX_STEPS:
        return CertificateResult("Inconclusive", "invalid certificate work budget")
    if type(source) is not str or len(source) > 64_000 or type(function) is not str:
        return CertificateResult("Inconclusive", "source outside certificate scope")
    checked, problem = check_contract(source)
    if problem is not None:
        return CertificateResult("Inconclusive", "AIR did not pass static checking: " + problem.code)
    try:
        _Checker(checked, budget).verify(function, certificate)
    except _Reject as e:
        return CertificateResult("Rejected", str(e))
    except (_Unknown, OutsideTierScope) as e:
        return CertificateResult("Inconclusive", str(e))
    except RecursionError:
        return CertificateResult("Inconclusive", "certificate evaluation nesting limit")
    return CertificateResult("Certified")
