"""Static checker for VectoCheck v0.6.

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
  * static expression type checking (`check_types`, `E_TYPE_MISMATCH`, `.field`/`with` record checks,
    `MAX_TY_DEPTH = 64`), with refinement types erased to their underlying primitives while runtime
    boundaries still enforce refinements and types dynamically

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
MAX_TY_DEPTH = 64            # maximum resolved Ty nesting depth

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


# ---------------------------------------------------------------------- static types (`Ty`)
@dataclass(frozen=True)
class Ty:
    kind: str  # "Int32" | "Bool" | "String" | "Unit" | "Json" | "Named" | "List" | "Option" | "Map" | "Result" | "Any"
    name: str = ""
    args: tuple["Ty", ...] = ()

    def __str__(self) -> str:
        if self.kind == "Named":
            return self.name
        if not self.args:
            return self.kind
        return f"{self.kind}[{', '.join(str(a) for a in self.args)}]"


TY_INT32 = Ty("Int32")
TY_BOOL = Ty("Bool")
TY_STRING = Ty("String")
TY_UNIT = Ty("Unit")
TY_JSON = Ty("Json")
TY_ANY = Ty("Any")


def ty_named(name: str) -> Ty:
    return Ty("Named", name=name)


def ty_list(elem: Ty) -> Ty:
    return Ty("List", args=(elem,))


def ty_option(elem: Ty) -> Ty:
    return Ty("Option", args=(elem,))


def ty_map(k: Ty, v: Ty) -> Ty:
    return Ty("Map", args=(k, v))


def ty_result(ok: Ty, err: Ty) -> Ty:
    return Ty("Result", args=(ok, err))


def _ty_depth(t: Ty) -> int:
    if not t.args:
        return 0
    return 1 + max(_ty_depth(a) for a in t.args)


def _check_ty_depth(t: Ty, line: int) -> Ty:
    if _ty_depth(t) > MAX_TY_DEPTH:
        raise AirError("E_NESTING_TOO_DEEP", f"Type depth exceeds {MAX_TY_DEPTH}", line)
    return t


def _join(a: Ty, b: Ty, line: int) -> Optional[Ty]:
    if a == TY_ANY:
        return _check_ty_depth(b, line)
    if b == TY_ANY:
        return _check_ty_depth(a, line)
    if a.kind != b.kind:
        return None
    if a.kind in ("Int32", "Bool", "String", "Unit", "Json"):
        return a
    if a.kind == "Named":
        return a if a.name == b.name else None
    if a.kind == "List":
        inner = _join(a.args[0], b.args[0], line)
        return _check_ty_depth(ty_list(inner), line) if inner is not None else None
    if a.kind == "Option":
        inner = _join(a.args[0], b.args[0], line)
        return _check_ty_depth(ty_option(inner), line) if inner is not None else None
    if a.kind in ("Map", "Result"):
        left = _join(a.args[0], b.args[0], line)
        if left is None:
            return None
        right = _join(a.args[1], b.args[1], line)
        if right is None:
            return None
        joined = ty_map(left, right) if a.kind == "Map" else ty_result(left, right)
        return _check_ty_depth(joined, line)
    return None


def _fits(a: Ty, b: Ty, line: int) -> bool:
    return _join(a, b, line) is not None


MONO_BUILTINS: dict[str, tuple[tuple[Ty, ...], Ty]] = {
    "int_to_string": ((TY_INT32,), TY_STRING),
    "clip": ((TY_STRING, TY_INT32), TY_STRING),
    "sha256": ((TY_STRING,), TY_STRING),
    "lower": ((TY_STRING,), TY_STRING),
    "upper": ((TY_STRING,), TY_STRING),
    "trim": ((TY_STRING,), TY_STRING),
    "starts_with": ((TY_STRING, TY_STRING), TY_BOOL),
    "ends_with": ((TY_STRING, TY_STRING), TY_BOOL),
    "parse_int": ((TY_STRING,), ty_result(TY_INT32, TY_STRING)),
    "div": ((TY_INT32, TY_INT32), ty_result(TY_INT32, TY_STRING)),
    "mod": ((TY_INT32, TY_INT32), ty_result(TY_INT32, TY_STRING)),
    "split": ((TY_STRING, TY_STRING), ty_list(TY_STRING)),
    "words": ((TY_STRING,), ty_list(TY_STRING)),
    "index_of": ((TY_STRING, TY_STRING), TY_INT32),
    "replace": ((TY_STRING, TY_STRING, TY_STRING), TY_STRING),
    "words_plain": ((TY_STRING,), ty_list(TY_STRING)),
    "json_parse": ((TY_STRING,), ty_result(TY_JSON, TY_STRING)),
    "json_get": ((TY_JSON, TY_STRING), TY_JSON),
    "json_at": ((TY_JSON, TY_INT32), TY_JSON),
    "json_path": ((TY_JSON, TY_STRING), TY_JSON),
    "json_str": ((TY_JSON,), ty_option(TY_STRING)),
    "json_int": ((TY_JSON,), ty_option(TY_INT32)),
    "json_bool": ((TY_JSON,), ty_option(TY_BOOL)),
    "json_list": ((TY_JSON,), ty_list(TY_JSON)),
    "json_keys": ((TY_JSON,), ty_list(TY_STRING)),
}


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
                    | {"self", "result", "_", "Record", "Union"})
        for cname, cap in m.caps.items():
            if "." not in cname:
                raise AirError("E_INVALID_CAP_NAME", f"Capability '{cname}' must be namespaced", cap.line)
            ns = cname.split(".", 1)[0]
            if ns in reserved:
                raise AirError("E_NAME_SHADOWING", f"Capability namespace '{ns}' shadows a reserved name", cap.line)
            if cap.ret.name != "Result":
                raise AirError("E_UNSAFE_CAP_RETURN", f"Capability '{cname}' must return Result[T, E]", cap.line)
            for t in cap.params + (cap.ret,):
                self.check_type_ref(t)
        # Pass 1: validate type names, record/union definitions, and refinement bases before predicates.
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
                    if vname in reserved or vname in self.cap_ns:
                        raise AirError(
                            "E_NAME_SHADOWING",
                            f"Constructor '{vname}' shadows a reserved or capability name",
                            td.line,
                        )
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
        for kname, k in m.consts.items():
            self.check_const(kname, k, reserved)
        # Pass 2: validate refinement predicates after all constructors and constants are registered.
        for tname, td in m.types.items():
            d = td.definition
            if isinstance(d, RefinementDef):
                self.check_pure(d.predicate, {"self"}, f"refinement '{tname}'")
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

    # ------------------------------------------------------------ static expression types
    def resolve(self, t: TypeRef) -> Ty:
        n = t.name
        if n == "Int32":
            return TY_INT32
        if n == "Bool":
            return TY_BOOL
        if n == "String":
            return TY_STRING
        if n == "Unit":
            return TY_UNIT
        if n == "Json":
            return TY_JSON
        if n == "List":
            return _check_ty_depth(ty_list(self.resolve(t.args[0])), t.line)
        if n == "Option":
            return _check_ty_depth(ty_option(self.resolve(t.args[0])), t.line)
        if n == "Map":
            return _check_ty_depth(ty_map(self.resolve(t.args[0]), self.resolve(t.args[1])), t.line)
        if n == "Result":
            return _check_ty_depth(ty_result(self.resolve(t.args[0]), self.resolve(t.args[1])), t.line)
        td = self.m.types[n]
        if isinstance(td.definition, RefinementDef):
            return self.resolve(td.definition.base)
        return ty_named(n)

    def check_types(self) -> None:
        m = self.m
        for tname, td in m.types.items():
            d = td.definition
            if isinstance(d, RefinementDef):
                pt = self.ty_expr(d.predicate, {"self": self.resolve(d.base)}, None)
                if not _fits(pt, TY_BOOL, d.predicate.line):
                    raise AirError(
                        "E_TYPE_MISMATCH",
                        f"Refinement predicate for '{tname}' must be Bool, got {pt}",
                        d.predicate.line,
                    )
        for fname in m.order:
            fn = m.functions[fname]
            ret_ty = self.resolve(fn.ret)
            fn_err = ret_ty.args[1]
            params_env = {p.name: self.resolve(p.type) for p in fn.params}
            for r in fn.requires:
                rt = self.ty_expr(r, params_env, None)
                if not _fits(rt, TY_BOOL, r.line):
                    raise AirError("E_TYPE_MISMATCH", f"requires of '{fname}' must be Bool, got {rt}", r.line)
            post_env = dict(params_env)
            post_env["result"] = ret_ty
            for e in fn.ensures:
                et = self.ty_expr(e, post_env, None)
                if not _fits(et, TY_BOOL, e.line):
                    raise AirError("E_TYPE_MISMATCH", f"ensures of '{fname}' must be Bool, got {et}", e.line)
            self.ty_block(fn.body, params_env, ret_ty, fn_err)

    def ty_block(self, b: Block, env: dict[str, Ty], ret_ty: Ty, fn_err: Ty) -> None:
        local = dict(env)
        for s in b.stmts:
            self.ty_stmt(s, local, ret_ty, fn_err)

    def ty_stmt(self, s, env: dict[str, Ty], ret_ty: Ty, fn_err: Ty) -> None:
        if isinstance(s, Let):
            env[s.name] = self.ty_expr(s.value, env, fn_err)
            return
        if isinstance(s, Return):
            vt = self.ty_expr(s.value, env, fn_err)
            if not _fits(vt, ret_ty, s.line):
                raise AirError("E_TYPE_MISMATCH", f"Return value has type {vt}, expected {ret_ty}", s.line)
            return
        if isinstance(s, If):
            ct = self.ty_expr(s.cond, env, fn_err)
            if not _fits(ct, TY_BOOL, s.cond.line):
                raise AirError("E_TYPE_MISMATCH", f"`if` condition must be Bool, got {ct}", s.cond.line)
            self.ty_block(s.then, env, ret_ty, fn_err)
            if s.orelse is not None:
                self.ty_block(s.orelse, env, ret_ty, fn_err)
            return
        if isinstance(s, MatchExpr):
            scrut_t = self.ty_expr(s.scrutinee, env, fn_err)
            for arm in s.arms:
                arm_env = dict(env)
                self.ty_pattern(arm.pattern, scrut_t, arm_env)
                if isinstance(arm.body, Block):
                    self.ty_block(arm.body, arm_env, ret_ty, fn_err)
                else:
                    self.ty_expr(arm.body, arm_env, fn_err)
            return
        assert isinstance(s, ExprStmt)
        self.ty_expr(s.expr, env, fn_err)

    def ty_pattern(self, p: Pattern, expected: Ty, bindings: dict[str, Ty]) -> None:
        if p.kind == "wild":
            return
        if p.kind == "bind":
            bindings[p.name] = expected
            return
        if p.kind == "lit":
            lit_t = TY_BOOL if type(p.value) is bool else (TY_INT32 if type(p.value) is int else TY_STRING)
            if not _fits(lit_t, expected, p.line):
                raise AirError(
                    "E_TYPE_MISMATCH",
                    f"Literal pattern of type {lit_t} does not match {expected}",
                    p.line,
                )
            return
        n = p.name
        if n == "Ok":
            if expected.kind == "Result":
                ok_t = expected.args[0]
            elif expected == TY_ANY:
                ok_t = TY_ANY
            else:
                raise AirError("E_TYPE_MISMATCH", f"Pattern 'Ok' does not match {expected}", p.line)
            self.ty_pattern(p.args[0], ok_t, bindings)
            return
        if n == "Err":
            if expected.kind == "Result":
                err_t = expected.args[1]
            elif expected == TY_ANY:
                err_t = TY_ANY
            else:
                raise AirError("E_TYPE_MISMATCH", f"Pattern 'Err' does not match {expected}", p.line)
            self.ty_pattern(p.args[0], err_t, bindings)
            return
        if n == "Some":
            if expected.kind == "Option":
                el_t = expected.args[0]
            elif expected == TY_ANY:
                el_t = TY_ANY
            else:
                raise AirError("E_TYPE_MISMATCH", f"Pattern 'Some' does not match {expected}", p.line)
            self.ty_pattern(p.args[0], el_t, bindings)
            return
        if n == "None":
            if expected.kind not in ("Option", "Any"):
                raise AirError("E_TYPE_MISMATCH", f"Pattern 'None' does not match {expected}", p.line)
            return
        if n in JSON_CTORS:
            if expected.kind not in ("Json", "Any"):
                raise AirError("E_TYPE_MISMATCH", f"Pattern '{n}' does not match {expected}", p.line)
            if n == "JNull":
                return
            payload_t = {
                "JBool": TY_BOOL,
                "JInt": TY_INT32,
                "JNum": TY_STRING,
                "JStr": TY_STRING,
                "JList": ty_list(TY_JSON),
                "JObj": ty_map(TY_STRING, TY_JSON),
            }[n]
            self.ty_pattern(p.args[0], payload_t, bindings)
            return
        union_name, _ = self.ctors[n]
        if not _fits(ty_named(union_name), expected, p.line):
            raise AirError(
                "E_TYPE_MISMATCH",
                f"Pattern '{n}' of union '{union_name}' does not match {expected}",
                p.line,
            )
        d = self.m.types[union_name].definition
        assert isinstance(d, UnionDef)
        vargs = next(va for vn, va in d.variants if vn == n)
        for arg_pat, arg_tref in zip(p.args, vargs):
            self.ty_pattern(arg_pat, self.resolve(arg_tref), bindings)

    def _record_fields(self, t: Ty, ctx: str, line: int) -> dict[str, Ty]:
        if t.kind != "Named":
            raise AirError("E_NOT_A_RECORD", f"{ctx} requires a Record type, got {t}", line)
        td = self.m.types.get(t.name)
        if td is None or not isinstance(td.definition, RecordDef):
            raise AirError("E_NOT_A_RECORD", f"'{t.name}' is not a Record type", line)
        return {fn: self.resolve(ft) for fn, ft in td.definition.fields}

    def ty_expr(self, e, env: dict[str, Ty], fn_err: Optional[Ty]) -> Ty:
        if isinstance(e, Lit):
            if type(e.value) is bool:
                return TY_BOOL
            if type(e.value) is int:
                return TY_INT32
            if type(e.value) is str:
                return TY_STRING
            return TY_UNIT
        if isinstance(e, Name):
            n = e.ident
            if n in env:
                return env[n]
            if n in self.m.consts:
                return self.resolve(self.m.consts[n].type)
            if n == "None":
                return ty_option(TY_ANY)
            if n == "JNull":
                return TY_JSON
            return ty_named(self.ctors[n][0])
        if isinstance(e, Field):
            path = _dotted(e)
            if path is not None and path.split(".", 1)[0] in self.cap_ns:
                raise AirError("E_HIGHER_ORDER_ALIAS_FORBIDDEN", f"Capability path '{path}' used as a value", e.line)
            obj_t = self.ty_expr(e.obj, env, fn_err)
            fields = self._record_fields(obj_t, f"Field access '.{e.name}'", e.line)
            if e.name not in fields:
                raise AirError("E_UNKNOWN_FIELD", f"Record '{obj_t}' has no field '{e.name}'", e.line)
            return fields[e.name]
        if isinstance(e, With):
            obj_t = self.ty_expr(e.obj, env, fn_err)
            fields = self._record_fields(obj_t, "`with`", e.line)
            seen: set[str] = set()
            for fname, v in e.updates:
                if fname in seen:
                    raise AirError("E_DUPLICATE_FIELD", f"Field '{fname}' updated twice", e.line)
                seen.add(fname)
                if fname not in fields:
                    raise AirError("E_UNKNOWN_FIELD", f"Record '{obj_t}' has no field '{fname}'", e.line)
                vt = self.ty_expr(v, env, fn_err)
                if not _fits(vt, fields[fname], v.line):
                    raise AirError(
                        "E_TYPE_MISMATCH",
                        f"Field '{fname}' of '{obj_t}' expects {fields[fname]}, got {vt}",
                        v.line,
                    )
            return obj_t
        if isinstance(e, RecordLit):
            td = self.m.types[e.type_name]
            assert isinstance(td.definition, RecordDef)
            fields = {fn: self.resolve(ft) for fn, ft in td.definition.fields}
            for fname, v in e.fields:
                vt = self.ty_expr(v, env, fn_err)
                if not _fits(vt, fields[fname], v.line):
                    raise AirError(
                        "E_TYPE_MISMATCH",
                        f"Field '{fname}' of '{e.type_name}' expects {fields[fname]}, got {vt}",
                        v.line,
                    )
            return ty_named(e.type_name)
        if isinstance(e, Try):
            inner_t = self.ty_expr(e.expr, env, fn_err)
            if inner_t.kind == "Result":
                ok_t, err_t = inner_t.args
                if fn_err is not None and not _fits(err_t, fn_err, e.line):
                    raise AirError(
                        "E_TYPE_MISMATCH",
                        f"`?` error type {err_t} does not match enclosing error type {fn_err}",
                        e.line,
                    )
                return ok_t
            if inner_t == TY_ANY:
                return TY_ANY
            raise AirError("E_TYPE_MISMATCH", f"`?` requires Result[T, E], got {inner_t}", e.line)
        if isinstance(e, Unary):
            ot = self.ty_expr(e.operand, env, fn_err)
            if e.op == "not":
                if not _fits(ot, TY_BOOL, e.line):
                    raise AirError("E_TYPE_MISMATCH", f"`not` requires Bool, got {ot}", e.line)
                return TY_BOOL
            if not _fits(ot, TY_INT32, e.line):
                raise AirError("E_TYPE_MISMATCH", f"Unary `-` requires Int32, got {ot}", e.line)
            return TY_INT32
        if isinstance(e, Binary):
            lt = self.ty_expr(e.left, env, fn_err)
            rt = self.ty_expr(e.right, env, fn_err)
            if e.op in ("and", "or"):
                if not _fits(lt, TY_BOOL, e.line) or not _fits(rt, TY_BOOL, e.line):
                    raise AirError("E_TYPE_MISMATCH", f"Operator '{e.op}' requires Bool operands, got {lt} and {rt}", e.line)
                return TY_BOOL
            if e.op in ("+", "-", "*"):
                if not _fits(lt, TY_INT32, e.line) or not _fits(rt, TY_INT32, e.line):
                    raise AirError("E_TYPE_MISMATCH", f"Operator '{e.op}' requires Int32 operands, got {lt} and {rt}", e.line)
                return TY_INT32
            if e.op in ("<", "<=", ">", ">="):
                if not _fits(lt, TY_INT32, e.line) or not _fits(rt, TY_INT32, e.line):
                    raise AirError("E_TYPE_MISMATCH", f"Operator '{e.op}' requires Int32 operands, got {lt} and {rt}", e.line)
                return TY_BOOL
            if not _fits(lt, rt, e.line):
                raise AirError("E_TYPE_MISMATCH", f"Operator '{e.op}' cannot compare {lt} and {rt}", e.line)
            return TY_BOOL
        if isinstance(e, ListLit):
            elem_t = TY_ANY
            for it in e.items:
                it_t = self.ty_expr(it, env, fn_err)
                joined = _join(elem_t, it_t, it.line)
                if joined is None:
                    raise AirError(
                        "E_TYPE_MISMATCH",
                        f"List element has type {it_t}, incompatible with {elem_t}",
                        it.line,
                    )
                elem_t = joined
            return _check_ty_depth(ty_list(elem_t), e.line)
        if isinstance(e, ListOp):
            seq_t = self.ty_expr(e.seq, env, fn_err)
            if seq_t.kind == "List":
                el_t = seq_t.args[0]
            elif seq_t == TY_ANY:
                el_t = TY_ANY
            else:
                raise AirError("E_TYPE_MISMATCH", f"'{e.op}' requires a List, got {seq_t}", e.line)
            body_env = dict(env)
            body_env[e.var] = el_t
            bt = self.ty_expr(e.body, body_env, fn_err)
            if e.op == "map":
                return _check_ty_depth(ty_list(bt), e.line)
            if not _fits(bt, TY_BOOL, e.line):
                raise AirError("E_TYPE_MISMATCH", f"'{e.op}' predicate must return Bool, got {bt}", e.line)
            if e.op == "filter":
                return _check_ty_depth(ty_list(el_t), e.line)
            return TY_BOOL
        if isinstance(e, MatchExpr):
            scrut_t = self.ty_expr(e.scrutinee, env, fn_err)
            out_t = TY_ANY
            for arm in e.arms:
                arm_env = dict(env)
                self.ty_pattern(arm.pattern, scrut_t, arm_env)
                assert not isinstance(arm.body, Block)
                bt = self.ty_expr(arm.body, arm_env, fn_err)
                joined = _join(out_t, bt, arm.body.line)
                if joined is None:
                    raise AirError(
                        "E_TYPE_MISMATCH",
                        f"Match arm has type {bt}, incompatible with {out_t}",
                        arm.body.line,
                    )
                out_t = joined
            return out_t
        if isinstance(e, Call):
            return self.ty_call(e, env, fn_err)
        raise AirError("E_INTERNAL", f"Unhandled expression {type(e).__name__}", 0)

    def ty_call(self, e: Call, env: dict[str, Ty], fn_err: Optional[Ty]) -> Ty:
        arg_ts = [self.ty_expr(a, env, fn_err) for a in e.args]
        c = e.callee
        if isinstance(c, Name):
            n = c.ident
            if n in self.m.functions:
                fn_decl = self.m.functions[n]
                for idx, (at, p) in enumerate(zip(arg_ts, fn_decl.params)):
                    pt = self.resolve(p.type)
                    if not _fits(at, pt, e.args[idx].line):
                        raise AirError(
                            "E_TYPE_MISMATCH",
                            f"Argument {idx + 1} of '{n}' expects {pt}, got {at}",
                            e.args[idx].line,
                        )
                return self.resolve(fn_decl.ret)
            if n in BUILTINS:
                return self.ty_builtin(n, arg_ts, e)
            return self.ty_ctor_call(n, arg_ts, e)
        path = _dotted(c)
        assert path is not None
        cap_decl = self.m.caps[path]
        for idx, (at, pt_ref) in enumerate(zip(arg_ts, cap_decl.params)):
            pt = self.resolve(pt_ref)
            if not _fits(at, pt, e.args[idx].line):
                raise AirError(
                    "E_TYPE_MISMATCH",
                    f"Argument {idx + 1} of capability '{path}' expects {pt}, got {at}",
                    e.args[idx].line,
                )
        return self.resolve(cap_decl.ret)

    def ty_builtin(self, n: str, arg_ts: list[Ty], e: Call) -> Ty:
        if n in MONO_BUILTINS:
            param_tys, ret_ty = MONO_BUILTINS[n]
            for idx, (at, pt) in enumerate(zip(arg_ts, param_tys)):
                if not _fits(at, pt, e.args[idx].line):
                    raise AirError(
                        "E_TYPE_MISMATCH",
                        f"Argument {idx + 1} of '{n}' expects {pt}, got {at}",
                        e.args[idx].line,
                    )
            return ret_ty
        if n == "contains":
            seq, x = arg_ts[0], arg_ts[1]
            if seq == TY_STRING:
                if not _fits(x, TY_STRING, e.args[1].line):
                    raise AirError("E_TYPE_MISMATCH", f"contains(String, ...) expects String, got {x}", e.args[1].line)
                return TY_BOOL
            if seq.kind == "List":
                if not _fits(x, seq.args[0], e.args[1].line):
                    raise AirError("E_TYPE_MISMATCH", f"contains({seq}, ...) expects {seq.args[0]}, got {x}", e.args[1].line)
                return TY_BOOL
            if seq == TY_ANY:
                return TY_BOOL
            raise AirError("E_TYPE_MISMATCH", f"contains() expects String or List, got {seq}", e.args[0].line)
        if n == "len":
            v = arg_ts[0]
            if v.kind in ("String", "List", "Map", "Any"):
                return TY_INT32
            raise AirError("E_TYPE_MISMATCH", f"len() expects String, List or Map, got {v}", e.args[0].line)
        if n == "append":
            seq, x = arg_ts[0], arg_ts[1]
            if seq.kind == "List":
                joined = _join(seq.args[0], x, e.line)
                if joined is None:
                    raise AirError("E_TYPE_MISMATCH", f"append({seq}, ...) expects {seq.args[0]}, got {x}", e.args[1].line)
                return _check_ty_depth(ty_list(joined), e.line)
            if seq == TY_ANY:
                return _check_ty_depth(ty_list(x), e.line)
            raise AirError("E_TYPE_MISMATCH", f"append() expects List, got {seq}", e.args[0].line)
        if n == "concat":
            a, b = arg_ts[0], arg_ts[1]
            if a == TY_STRING:
                if not _fits(b, TY_STRING, e.args[1].line):
                    raise AirError("E_TYPE_MISMATCH", f"concat(String, ...) expects String, got {b}", e.args[1].line)
                return TY_STRING
            if a.kind == "List":
                if b.kind == "List":
                    joined = _join(a.args[0], b.args[0], e.line)
                    if joined is None:
                        raise AirError("E_TYPE_MISMATCH", f"concat({a}, {b}) element types differ", e.args[1].line)
                    return _check_ty_depth(ty_list(joined), e.line)
                if b == TY_ANY:
                    return a
                raise AirError("E_TYPE_MISMATCH", f"concat({a}, ...) expects List, got {b}", e.args[1].line)
            if a == TY_ANY:
                if b == TY_STRING or b.kind == "List" or b == TY_ANY:
                    return b
                raise AirError("E_TYPE_MISMATCH", f"concat() expects String or List, got {b}", e.args[1].line)
            raise AirError("E_TYPE_MISMATCH", f"concat() expects String or List, got {a}", e.args[0].line)
        if n == "take_last":
            seq, k = arg_ts[0], arg_ts[1]
            if seq.kind not in ("List", "Any"):
                raise AirError("E_TYPE_MISMATCH", f"take_last() expects List, got {seq}", e.args[0].line)
            if not _fits(k, TY_INT32, e.args[1].line):
                raise AirError("E_TYPE_MISMATCH", f"take_last() count expects Int32, got {k}", e.args[1].line)
            return seq if seq.kind == "List" else ty_list(TY_ANY)
        if n == "get_or":
            mp, key, default = arg_ts[0], arg_ts[1], arg_ts[2]
            if mp.kind == "Map":
                if not _fits(key, mp.args[0], e.args[1].line):
                    raise AirError("E_TYPE_MISMATCH", f"get_or() key expects {mp.args[0]}, got {key}", e.args[1].line)
                joined = _join(mp.args[1], default, e.args[2].line)
                if joined is None:
                    raise AirError("E_TYPE_MISMATCH", f"get_or() default expects {mp.args[1]}, got {default}", e.args[2].line)
                return joined
            if mp == TY_ANY:
                return default
            raise AirError("E_TYPE_MISMATCH", f"get_or() expects Map, got {mp}", e.args[0].line)
        assert n == "join"
        seq, sep = arg_ts[0], arg_ts[1]
        if not _fits(seq, ty_list(TY_STRING), e.args[0].line):
            raise AirError("E_TYPE_MISMATCH", f"join() expects List[String], got {seq}", e.args[0].line)
        if not _fits(sep, TY_STRING, e.args[1].line):
            raise AirError("E_TYPE_MISMATCH", f"join() separator expects String, got {sep}", e.args[1].line)
        return TY_STRING

    def ty_ctor_call(self, n: str, arg_ts: list[Ty], e: Call) -> Ty:
        if n == "Ok":
            return _check_ty_depth(ty_result(arg_ts[0], TY_ANY), e.line)
        if n == "Err":
            return _check_ty_depth(ty_result(TY_ANY, arg_ts[0]), e.line)
        if n == "Some":
            return _check_ty_depth(ty_option(arg_ts[0]), e.line)
        if n == "None":
            return ty_option(TY_ANY)
        if n == "JNull":
            return TY_JSON
        if n in JSON_CTORS:
            want = {
                "JBool": TY_BOOL,
                "JInt": TY_INT32,
                "JNum": TY_STRING,
                "JStr": TY_STRING,
                "JList": ty_list(TY_JSON),
                "JObj": ty_map(TY_STRING, TY_JSON),
            }[n]
            if not _fits(arg_ts[0], want, e.args[0].line):
                raise AirError("E_TYPE_MISMATCH", f"Constructor '{n}' expects {want}, got {arg_ts[0]}", e.args[0].line)
            return TY_JSON
        union_name, _ = self.ctors[n]
        d = self.m.types[union_name].definition
        assert isinstance(d, UnionDef)
        vargs = next(va for vn, va in d.variants if vn == n)
        for idx, (at, vt_ref) in enumerate(zip(arg_ts, vargs)):
            vt = self.resolve(vt_ref)
            if not _fits(at, vt, e.args[idx].line):
                raise AirError(
                    "E_TYPE_MISMATCH",
                    f"Argument {idx + 1} of constructor '{n}' expects {vt}, got {at}",
                    e.args[idx].line,
                )
        return ty_named(union_name)


def _is_upper(name: str) -> bool:
    return "A" <= name[0] <= "Z"


def _is_const_name(name: str) -> bool:
    return "A" <= name[0] <= "Z" and all("A" <= c <= "Z" or "0" <= c <= "9" or c == "_" for c in name)


def _is_const_type(t: TypeRef) -> bool:
    if t.name in ("Int32", "Bool", "String") and not t.args:
        return True
    if t.name == "List" and len(t.args) == 1:
        return _is_const_type(t.args[0])
    return False


def _const_fits(e, t: TypeRef) -> bool:
    """True when `e` is a literal of type `t`. Recursion depth is bounded by the parser's nesting budget."""
    if not _is_const_type(t):
        return False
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
    c.check_types()
    return CheckedModule(mod, c.ctors, c.info, tuple(order))


def load_air(src: str) -> CheckedModule:
    """Parse + check. Raises AirError on the first violation."""
    return check_module(parse_module(src))
