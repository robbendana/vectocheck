"""Static checker for VectoCheck v0.3.

Works on the AST, so every check below applies to the program the interpreter will run, not
to a regex view of its text. Enforces:
  * name resolution: every name and callee is a local, a declared fn/cap/constructor or a fixed
    builtin; unknown callees, method calls and bare fn/cap references are rejected
  * zero ambient authority + transitive effect soundness over the call DAG
  * pure contracts (no fn or cap calls, no `?`) and refinement predicates over `self` only
  * acyclic call graph and a bound on the worst-case call tree (decidable AND tractable)
  * totality: every path through a fn body ends in `return`; match is exhaustive
  * no silently dropped results: an expression statement must end in `?`
  * every type referenced in a signature or declaration exists; cap/fn returns are Result[T, E]
Types of expressions are checked dynamically by the interpreter (vectocheck_runtime.lang).

verifiers/rust/src/lib.rs is a line-for-line port. Both must report the same error code for
every input; tests/redteam/fuzz/differential_fuzzer.py enforces that in CI.
"""
from __future__ import annotations
from dataclasses import dataclass, field
from typing import Optional

from .errors import AirError
from .parser import (
    LIST_OPS, Binary, Block, Call, ExprStmt, Field, FnDecl, If, Let, ListLit, ListOp, Lit, MatchExpr, Module,
    Name, Pattern, RecordDef, RecordLit, RefinementDef, Return, Try, TypeRef, Unary, UnionDef, With, parse_module,
)

MAX_FUNCTIONS = 64
MAX_CALL_TREE = 4_096        # worst-case fn + cap invocations reachable from any single entry
MAX_LIST_LEN = 1_024         # runtime list cap; a call inside a list-op body counts this many times

PRIMS = {"Int32", "Bool", "String", "Unit"}
GENERICS = {"Result": 2, "List": 1, "Map": 2, "Option": 1}
# name -> arity. Pure, total, first-order. Nothing here can loop, recurse or touch the host.
BUILTINS = {
    "contains": 2, "len": 1, "append": 2, "concat": 2, "take_last": 2, "join": 2, "get_or": 3, "int_to_string": 1,
    "clip": 2, "sha256": 1,
    # v0.3.1 text and arithmetic. parse_int, div and mod return Result[Int32, String], so a bad
    # number or a zero divisor is an Err the program has to handle, never a crash.
    "lower": 1, "upper": 1, "trim": 1, "starts_with": 2, "ends_with": 2, "parse_int": 1, "div": 2, "mod": 2,
    # v0.4 text: split a string, split a name into lowercase words (camelCase too), find, replace.
    "split": 2, "words": 1, "index_of": 2, "replace": 3,
    # v0.4.1: split a name only at non-letter/digit characters, never inside camelCase.
    "words_plain": 1,
    # v0.4 JSON: parse strictly, read nested values. Readers return JNull / None / [] when absent.
    "json_parse": 1, "json_get": 2, "json_at": 2, "json_path": 2, "json_str": 1, "json_int": 1, "json_bool": 1,
    "json_list": 1, "json_keys": 1,
}
# The builtin Json type is a union with these constructors (v0.4).
JSON_CTORS = {"JNull": 0, "JBool": 1, "JInt": 1, "JNum": 1, "JStr": 1, "JList": 1, "JObj": 1}
BUILTIN_CTORS = {"Ok": 1, "Err": 1, "Some": 1, "None": 0, **JSON_CTORS}
BUILTIN_TYPES = {"Json"}


@dataclass
class FnInfo:
    called_fns: list[str] = field(default_factory=list)     # one entry per call site
    called_caps: list[str] = field(default_factory=list)
    weights: list[int] = field(default_factory=list)          # per called_fns entry: 1, or 1024**k inside k list ops
    call_tree: int = 0


@dataclass
class CheckedModule:
    module: Module
    ctors: dict[str, tuple[str, int]]                       # ctor -> (union type, arity)
    info: dict[str, FnInfo]
    topological_order: tuple[str, ...]

    @property
    def cap_namespaces(self) -> set[str]:
        return {c.split(".", 1)[0] for c in self.module.caps}

    @property
    def name(self) -> str:
        return self.module.name

    @property
    def version(self) -> str:
        return self.module.version

    def to_summary_dict(self) -> dict:
        return self.summary()

    def summary(self) -> dict:
        m = self.module
        return {
            "module": m.name,
            "version": m.version,
            "decidable_dag": True,
            "capabilities": sorted(m.caps),
            "types": sorted(m.types),
            "functions": {
                n: {
                    "effects": list(m.functions[n].effects),
                    "called_caps": sorted(set(self.info[n].called_caps)),
                    "called_fns": sorted(set(self.info[n].called_fns)),
                    "worst_case_call_tree": self.info[n].call_tree,
                }
                for n in m.order
            },
            "topological_order": list(self.topological_order),
        }


class _Checker:
    def __init__(self, mod: Module):
        self.m = mod
        self.cap_ns = {c.split(".", 1)[0] for c in mod.caps}
        self.ctors: dict[str, tuple[str, int]] = {}
        self.info: dict[str, FnInfo] = {n: FnInfo() for n in mod.functions}
        self.list_op_depth = 0       # > 0 while checking the body of map / filter / all / any

    # ------------------------------------------------------------ declarations
    def check_decls(self) -> None:
        m = self.m
        if not m.functions:
            raise AirError("E_EMPTY_MODULE", "Module must define at least one fn", 1)
        if len(m.functions) > MAX_FUNCTIONS:
            raise AirError("E_TOO_MANY_FNS", f"Module exceeds {MAX_FUNCTIONS} functions", 1)
        reserved = (set(BUILTINS) | set(BUILTIN_CTORS) | PRIMS | set(GENERICS) | BUILTIN_TYPES | set(LIST_OPS)
                    | {"self", "result", "_"})
        for cname, cap in m.caps.items():
            if "." not in cname:
                raise AirError("E_INVALID_CAP_NAME", f"Capability '{cname}' must be namespaced", cap.line)
            if cap.ret.name != "Result":
                raise AirError("E_UNSAFE_CAP_RETURN", f"Capability '{cname}' must return Result[T, E]", cap.line)
            for t in cap.params + (cap.ret,):
                self.check_type_ref(t)
        for tname, td in m.types.items():
            if not _is_upper(tname):
                raise AirError("E_MALFORMED_TYPE", f"Type name '{tname}' must start uppercase", td.line)
            if tname in reserved or tname in self.cap_ns:
                raise AirError("E_NAME_SHADOWING", f"Type '{tname}' shadows a reserved or capability name", td.line)
            d = td.definition
            if isinstance(d, UnionDef):
                for vname, vargs in d.variants:
                    if vname in self.ctors or vname in BUILTIN_CTORS or vname in m.types:
                        raise AirError("E_DUPLICATE_CTOR", f"Constructor '{vname}' declared twice", td.line)
                    if not _is_upper(vname):
                        raise AirError("E_MALFORMED_TYPE", f"Constructor '{vname}' must start uppercase", td.line)
                    for t in vargs:
                        self.check_type_ref(t)
                    self.ctors[vname] = (tname, len(vargs))
            elif isinstance(d, RecordDef):
                seen: set[str] = set()
                for fname, ftype in d.fields:
                    if fname in seen:
                        raise AirError("E_DUPLICATE_FIELD", f"Field '{fname}' repeated in '{tname}'", td.line)
                    seen.add(fname)
                    self.check_type_ref(ftype)
            else:
                assert isinstance(d, RefinementDef)
                if d.base.name not in PRIMS or d.base.args:
                    raise AirError("E_MALFORMED_TYPE", f"Refinement '{tname}' must refine a primitive", td.line)
                self.check_pure(d.predicate, {"self"}, f"refinement '{tname}'")
        for kname, k in m.consts.items():
            self.check_const(kname, k, reserved)
        for fname, fn in m.functions.items():
            if fname in reserved or fname in self.cap_ns or fname in self.ctors or fname in m.types:
                raise AirError("E_NAME_SHADOWING", f"Function '{fname}' shadows a reserved, type or capability name", fn.line)
            if fn.ret.name != "Result":
                raise AirError("E_UNSAFE_FN_RETURN", f"Function '{fname}' must return Result[T, E]", fn.line)
            self.check_type_ref(fn.ret)
            seen_p: set[str] = set()
            for p in fn.params:
                self.check_local_name(p.name, p.line)
                if p.name in seen_p:
                    raise AirError("E_DUPLICATE_PARAM", f"Duplicate parameter '{p.name}' in '{fname}'", p.line)
                seen_p.add(p.name)
                self.check_type_ref(p.type)
            seen_e: set[str] = set()
            for e in fn.effects:
                if e not in m.caps:
                    raise AirError("E_UNKNOWN_EFFECT", f"Function '{fname}' declares unknown capability '{e}'", fn.line)
                if e in seen_e:
                    raise AirError("E_DUPLICATE_EFFECT", f"Duplicate effect '{e}' in '{fname}'", fn.line)
                seen_e.add(e)

    def check_const(self, kname: str, k, reserved: set[str]) -> None:
        """v0.4.1 `const NAME: Type = literal`: an UPPER_CASE name, a type built from Int32, Bool, String and
        List, and an initializer made only of literals of that type. A constant is data, never code."""
        m = self.m
        if not _is_const_name(kname):
            raise AirError("E_BAD_CONST", f"Constant '{kname}' must be UPPER_CASE (A-Z, 0-9, _)", k.line)
        if kname in reserved or kname in self.cap_ns or kname in self.ctors or kname in m.types or kname in m.functions:
            raise AirError("E_NAME_SHADOWING", f"Constant '{kname}' shadows a reserved, type, constructor, function or capability name", k.line)
        self.check_type_ref(k.type)
        if not _const_fits(k.value, k.type):
            raise AirError("E_BAD_CONST", f"Constant '{kname}' must be a literal of type {k.type} (numbers, text, "
                           f"true/false, or a list of them, at most {MAX_LIST_LEN} items per list)", k.line)

    def check_type_ref(self, t: TypeRef) -> None:
        if t.name in PRIMS or t.name in BUILTIN_TYPES:
            if t.args:
                raise AirError("E_MALFORMED_TYPE", f"'{t.name}' takes no type arguments", t.line)
            return
        if t.name in GENERICS:
            if len(t.args) != GENERICS[t.name]:
                raise AirError("E_MALFORMED_TYPE", f"'{t.name}' takes {GENERICS[t.name]} type arguments", t.line)
            for a in t.args:
                self.check_type_ref(a)
            return
        if t.name in self.m.types and not t.args:
            return
        raise AirError("E_UNKNOWN_TYPE", f"Unknown type '{t}'", t.line)

    def check_local_name(self, name: str, line: int) -> None:
        if name in self.cap_ns:
            raise AirError("E_CAP_NAMESPACE_SHADOWING", f"'{name}' shadows capability namespace", line)
        if name in self.m.functions:
            raise AirError("E_FN_NAME_SHADOWING", f"'{name}' shadows a function", line)
        if name in BUILTINS or name in LIST_OPS or name in {"self", "result", "_"} or _is_upper(name):
            raise AirError("E_NAME_SHADOWING", f"'{name}' is reserved", line)

    # ------------------------------------------------------------ function bodies
    def check_fn(self, fn: FnDecl) -> None:
        params = {p.name for p in fn.params}
        for r in fn.requires:
            self.check_pure(r, params, f"requires of '{fn.name}'")
        for e in fn.ensures:
            self.check_pure(e, params | {"result"}, f"ensures of '{fn.name}'")
        scope = set(params)
        if not self.block(fn.body, scope, fn):
            raise AirError("E_MISSING_RETURN", f"Not every path through '{fn.name}' ends in `return`", fn.line)

    def check_pure(self, e, scope: set[str], where: str) -> None:
        self.expr(e, set(scope), None, where)

    def block(self, b: Block, scope: set[str], fn: FnDecl) -> bool:
        """Checks a block in a fresh child scope. Returns True if every path returns."""
        local = set(scope)
        for idx, s in enumerate(b.stmts):
            if self.stmt(s, local, fn):
                if idx != len(b.stmts) - 1:
                    raise AirError("E_UNREACHABLE_CODE", f"Statement after `return` in '{fn.name}'", b.stmts[idx + 1].line)
                return True
        return False

    def stmt(self, s, scope: set[str], fn: FnDecl) -> bool:
        if isinstance(s, Let):
            self.expr(s.value, scope, fn, None)
            self.check_local_name(s.name, s.line)
            if s.name in scope:
                raise AirError("E_DUPLICATE_BINDING", f"'{s.name}' is already bound in '{fn.name}'", s.line)
            scope.add(s.name)
            return False
        if isinstance(s, Return):
            self.expr(s.value, scope, fn, None)
            return True
        if isinstance(s, If):
            self.expr(s.cond, scope, fn, None)
            t = self.block(s.then, scope, fn)
            o = self.block(s.orelse, scope, fn) if s.orelse is not None else False
            return t and o
        if isinstance(s, MatchExpr):
            self.expr(s.scrutinee, scope, fn, None)
            self.check_exhaustive(s)
            all_return = True
            for arm in s.arms:
                arm_scope = set(scope) | self.pattern(arm.pattern, scope)
                if isinstance(arm.body, Block):
                    all_return = self.block(arm.body, arm_scope, fn) and all_return
                else:
                    self.expr(arm.body, arm_scope, fn, None)
                    self.check_not_discarded(arm.body, fn)
                    all_return = False
            return all_return
        assert isinstance(s, ExprStmt)
        self.expr(s.expr, scope, fn, None)
        self.check_not_discarded(s.expr, fn)
        return False

    @staticmethod
    def check_not_discarded(e, fn: FnDecl) -> None:
        """A statement whose value is thrown away must end in `?`.

        Otherwise `audit.log(event)` on its own line would drop a failed audit silently and the
        step would carry on, which breaks fail-closed auditing.
        """
        if not isinstance(e, Try):
            raise AirError(
                "E_DISCARDED_RESULT",
                f"Statement in '{fn.name}' discards its value; end it with `?` or bind it with `let`", e.line,
            )

    def pattern(self, p: Pattern, scope: set[str]) -> set[str]:
        if p.kind in ("wild", "lit"):
            return set()
        if p.kind == "bind":
            self.check_local_name(p.name, p.line)
            if p.name in scope:
                raise AirError("E_DUPLICATE_BINDING", f"Pattern rebinds '{p.name}'", p.line)
            return {p.name}
        arity = BUILTIN_CTORS.get(p.name, self.ctors.get(p.name, (None, None))[1])
        if arity is None:
            raise AirError("E_UNKNOWN_CTOR", f"Unknown constructor '{p.name}' in pattern", p.line)
        if len(p.args) != arity:
            raise AirError("E_ARITY_MISMATCH", f"'{p.name}' takes {arity} arguments in a pattern", p.line)
        out: set[str] = set()
        for a in p.args:
            bound = self.pattern(a, scope | out)
            out |= bound
        return out

    def check_exhaustive(self, m: MatchExpr) -> None:
        heads = [a.pattern for a in m.arms]
        if any(p.kind in ("wild", "bind") for p in heads):
            return
        names = {p.name for p in heads if p.kind == "ctor" and all(x.kind in ("wild", "bind") for x in p.args)}
        if {"Ok", "Err"} <= names or {"Some", "None"} <= names or set(JSON_CTORS) <= names:
            return
        unions = {self.ctors[p.name][0] for p in heads if p.kind == "ctor" and p.name in self.ctors}
        if len(unions) == 1:
            (u,) = unions
            d = self.m.types[u].definition
            assert isinstance(d, UnionDef)
            if {v for v, _ in d.variants} <= names:
                return
        raise AirError("E_NON_EXHAUSTIVE_MATCH", "match must cover every variant or end with `_`", m.line)

    def expr(self, e, scope: set[str], fn: Optional[FnDecl], contract: Optional[str]) -> None:
        """fn is None inside contracts/refinements (pure context named by `contract`)."""
        if isinstance(e, Lit):
            return
        if isinstance(e, Name):
            self.value_name(e, scope)
            return
        if isinstance(e, Field):
            path = _dotted(e)
            if path is not None and path.split(".", 1)[0] in self.cap_ns:
                raise AirError("E_HIGHER_ORDER_ALIAS_FORBIDDEN", f"Capability path '{path}' used as a value", e.line)
            self.expr(e.obj, scope, fn, contract)
            return
        if isinstance(e, Call):
            self.call(e, scope, fn, contract)
            return
        if isinstance(e, Try):
            if fn is None:
                raise AirError("E_TRY_IN_CONTRACT", f"`?` is not allowed in {contract}", e.line)
            if self.list_op_depth:
                raise AirError("E_TRY_IN_LIST_OP", "`?` is not allowed inside map/filter/all/any", e.line)
            self.expr(e.expr, scope, fn, contract)
            return
        if isinstance(e, With):
            self.expr(e.obj, scope, fn, contract)
            seen: set[str] = set()
            for fname, v in e.updates:
                if fname in seen:
                    raise AirError("E_DUPLICATE_FIELD", f"Field '{fname}' updated twice", e.line)
                seen.add(fname)
                self.expr(v, scope, fn, contract)
            return
        if isinstance(e, Unary):
            self.expr(e.operand, scope, fn, contract)
            return
        if isinstance(e, Binary):
            self.expr(e.left, scope, fn, contract)
            self.expr(e.right, scope, fn, contract)
            return
        if isinstance(e, ListLit):
            for it in e.items:
                self.expr(it, scope, fn, contract)
            return
        if isinstance(e, MatchExpr):
            self.expr(e.scrutinee, scope, fn, contract)
            self.check_exhaustive(e)
            for arm in e.arms:
                arm_scope = scope | self.pattern(arm.pattern, scope)
                assert not isinstance(arm.body, Block)
                self.expr(arm.body, arm_scope, fn, contract)
            return
        if isinstance(e, ListOp):
            # Bounded iteration: the list has at most MAX_LIST_LEN items and the body cannot call a
            # capability, an effectful fn, or `?`, so the call graph and effect analysis still hold.
            self.expr(e.seq, scope, fn, contract)
            self.check_local_name(e.var, e.line)
            if e.var in scope:
                raise AirError("E_DUPLICATE_BINDING", f"'{e.var}' is already bound", e.line)
            self.list_op_depth += 1
            self.expr(e.body, scope | {e.var}, fn, contract)
            self.list_op_depth -= 1
            return
        if isinstance(e, RecordLit):
            td = self.m.types.get(e.type_name)
            if td is None:
                raise AirError("E_UNKNOWN_TYPE", f"Unknown type '{e.type_name}' in record literal", e.line)
            if not isinstance(td.definition, RecordDef):
                raise AirError("E_NOT_A_RECORD", f"'{e.type_name}' is not a Record type", e.line)
            declared = [f for f, _ in td.definition.fields]
            seen_f: set[str] = set()
            for fname, v in e.fields:
                if fname in seen_f:
                    raise AirError("E_DUPLICATE_FIELD", f"Field '{fname}' given twice", e.line)
                seen_f.add(fname)
                if fname not in declared:
                    raise AirError("E_UNKNOWN_FIELD", f"Record '{e.type_name}' has no field '{fname}'", e.line)
                self.expr(v, scope, fn, contract)
            for f in declared:
                if f not in seen_f:
                    raise AirError("E_MISSING_FIELD", f"Record literal '{e.type_name}' is missing field '{f}'", e.line)
            return
        raise AirError("E_INTERNAL", f"Unhandled expression {type(e).__name__}", 0)

    def value_name(self, e: Name, scope: set[str]) -> None:
        n = e.ident
        if n in scope:
            return
        if n in self.m.consts:
            return
        if n in self.m.functions or n in BUILTINS or n in LIST_OPS:
            raise AirError("E_HIGHER_ORDER_ALIAS_FORBIDDEN", f"Function '{n}' used as a value", e.line)
        if n in self.cap_ns:
            raise AirError("E_HIGHER_ORDER_ALIAS_FORBIDDEN", f"Capability namespace '{n}' used as a value", e.line)
        if n in BUILTIN_CTORS or n in self.ctors:
            arity = BUILTIN_CTORS.get(n, self.ctors.get(n, (None, 0))[1])
            if arity != 0:
                raise AirError("E_ARITY_MISMATCH", f"Constructor '{n}' needs {arity} arguments", e.line)
            return
        raise AirError("E_UNBOUND_NAME", f"Unknown name '{n}'", e.line)

    def call(self, e: Call, scope: set[str], fn: Optional[FnDecl], contract: Optional[str]) -> None:
        for a in e.args:
            self.expr(a, scope, fn, contract)
        c = e.callee
        if isinstance(c, Name):
            n = c.ident
            if n in scope:
                raise AirError("E_INVALID_CALLEE", f"Local '{n}' is not callable", e.line)
            if n in self.m.functions:
                if fn is None:
                    raise AirError("E_EFFECT_IN_CONTRACT", f"{contract} calls function '{n}'", e.line)
                if n == fn.name:
                    raise AirError("E_DIRECT_RECURSION_FORBIDDEN", f"'{n}' calls itself", e.line)
                if self.list_op_depth and self.m.functions[n].effects:
                    raise AirError("E_EFFECT_IN_LIST_OP", f"map/filter/all/any body calls '{n}', which has effects", e.line)
                self._arity(n, len(self.m.functions[n].params), len(e.args), e.line)
                self.info[fn.name].called_fns.append(n)
                self.info[fn.name].weights.append(MAX_LIST_LEN ** self.list_op_depth)
                return
            if n in BUILTINS:
                self._arity(n, BUILTINS[n], len(e.args), e.line)
                return
            if n in BUILTIN_CTORS or n in self.ctors:
                arity = BUILTIN_CTORS.get(n, self.ctors.get(n, (None, 0))[1])
                self._arity(n, arity, len(e.args), e.line)
                return
            raise AirError("E_UNKNOWN_CALLEE", f"Call to unknown function '{n}'", e.line)
        path = _dotted(c)
        # A dotted callee is a capability path unless its root is a local value. `shell.run(x)`
        # with no `shell` capability is an undeclared capability; `state.helper()` is a method
        # call, which the language does not have.
        if path is not None and path.split(".", 1)[0] not in scope:
            if path not in self.m.caps:
                raise AirError("E_UNDECLARED_CAP_CALL", f"Call to undeclared capability '{path}'", e.line)
            if fn is None:
                raise AirError("E_EFFECT_IN_CONTRACT", f"{contract} calls capability '{path}'", e.line)
            if self.list_op_depth:
                raise AirError("E_EFFECT_IN_LIST_OP", f"map/filter/all/any body calls capability '{path}'", e.line)
            if path not in fn.effects:
                raise AirError(
                    "E_AMBIENT_AUTHORITY_VIOLATION",
                    f"'{fn.name}' calls '{path}' without declaring it in effects {fn.effects}", e.line,
                )
            self._arity(path, len(self.m.caps[path].params), len(e.args), e.line)
            self.info[fn.name].called_caps.append(path)
            return
        raise AirError("E_INVALID_CALLEE", "Only functions, capabilities, builtins and constructors are callable", e.line)

    @staticmethod
    def _arity(name: str, want: int, got: int, line: int) -> None:
        if want != got:
            raise AirError("E_ARITY_MISMATCH", f"'{name}' takes {want} arguments, got {got}", line)

    # ------------------------------------------------------------ call graph
    def check_graph(self) -> list[str]:
        fns = self.m.functions
        color = {f: 0 for f in fns}
        order: list[str] = []

        def dfs(u: str, stack: list[str]) -> None:
            color[u] = 1
            for v in sorted(set(self.info[u].called_fns)):
                if color[v] == 1:
                    raise AirError("E_MUTUAL_RECURSION_FORBIDDEN", f"Cycle {' -> '.join(stack + [u, v])}", fns[u].line)
                if color[v] == 0:
                    dfs(v, stack + [u])
                missing = set(fns[v].effects) - set(fns[u].effects)
                if missing:
                    raise AirError(
                        "E_TRANSITIVE_EFFECT_ESCALATION",
                        f"'{u}' calls '{v}' without declaring transitive effects {sorted(missing)}", fns[u].line,
                    )
            color[u] = 2
            order.append(u)

        for f in sorted(fns):
            if color[f] == 0:
                dfs(f, [])
        # Worst-case call tree per function (topological order guarantees callees first).
        for f in order:
            inf = self.info[f]
            inf.call_tree = 1 + len(inf.called_caps) + sum(
                min(w * self.info[g].call_tree, MAX_CALL_TREE + 1) for g, w in zip(inf.called_fns, inf.weights))
            if inf.call_tree > MAX_CALL_TREE:
                raise AirError(
                    "E_CALL_TREE_TOO_LARGE",
                    f"'{f}' can make {inf.call_tree} calls in one evaluation (limit {MAX_CALL_TREE})", fns[f].line,
                )
        return order


def _is_upper(name: str) -> bool:
    return "A" <= name[0] <= "Z"


def _is_const_name(name: str) -> bool:
    return "A" <= name[0] <= "Z" and all("A" <= c <= "Z" or "0" <= c <= "9" or c == "_" for c in name)


def _const_fits(e, t: TypeRef) -> bool:
    """True when `e` is a literal of type `t`. Recursion depth is bounded by the parser's nesting budget."""
    if t.name == "Int32" and not t.args:
        if isinstance(e, Unary) and e.op == "-":
            e = e.operand
        return isinstance(e, Lit) and type(e.value) is int
    if t.name == "String" and not t.args:
        return isinstance(e, Lit) and type(e.value) is str
    if t.name == "Bool" and not t.args:
        return isinstance(e, Lit) and type(e.value) is bool
    if t.name == "List" and len(t.args) == 1:
        return isinstance(e, ListLit) and len(e.items) <= MAX_LIST_LEN and all(_const_fits(x, t.args[0]) for x in e.items)
    return False


def _dotted(e) -> Optional[str]:
    parts: list[str] = []
    while isinstance(e, Field):
        parts.append(e.name)
        e = e.obj
    if isinstance(e, Name):
        parts.append(e.ident)
        return ".".join(reversed(parts))
    return None


def check_module(mod: Module) -> CheckedModule:
    c = _Checker(mod)
    c.check_decls()
    for name in mod.order:
        c.check_fn(mod.functions[name])
    order = c.check_graph()
    return CheckedModule(mod, c.ctors, c.info, tuple(order))


def load_air(src: str) -> CheckedModule:
    """Parse + check. Raises AirError on the first violation."""
    return check_module(parse_module(src))
