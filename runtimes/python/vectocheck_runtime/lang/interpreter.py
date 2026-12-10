"""Total, capability-gated interpreter for checked VectoCheck v0.3 modules.

`Interpreter.call(fn, args)` never raises: every fault (contract violation, type violation,
Int32 overflow, fuel exhaustion, misbehaving host capability) becomes `Variant("Err", (msg,))`.
Defense in depth on top of the static checker:
  * a capability is callable only if it is in the *current* frame's `effects`
  * every argument, return value and host result is checked against its declared type,
    including refinement predicates (e.g. StepBudget = Int32 where self >= 1 and self <= 20)
  * `requires` are evaluated before the body, `ensures` after, on every return path
  * a fuel counter bounds total evaluation work per top-level call, including every node
    visited by structural equality and by type conformance checks (values are DAGs that
    share subtrees, so an unmetered walk could take exponential time)
  * an explicit depth counter (MAX_EVAL_DEPTH) bounds recursion, so the limit is part of the
    language's semantics and identical in the Rust/WebAssembly engine
    (verifiers/rust/src/runtime.rs), instead of depending on Python's own stack
"""
from __future__ import annotations
from dataclasses import dataclass
import hashlib
from typing import Any, Callable, Mapping

from vectocheck_py.checker import BUILTIN_CTORS, JSON_CTORS, CheckedModule
from vectocheck_py.parser import (
    Binary, Block, Call, ExprStmt, Field, FnDecl, If, Let, ListLit, ListOp, Lit, MatchExpr, Name, Pattern,
    RecordDef, RecordLit, RefinementDef, Return, Try, TypeRef, Unary, UnionDef, With,
)

INT32_MIN, INT32_MAX = -(2**31), 2**31 - 1
DEFAULT_FUEL = 100_000
# Nested function calls, blocks, statements, expressions, type checks and equality steps that
# may be open at once. Each counts one unit; Python spends at most three stack frames per
# unit, so the bound is reached well before Python's default recursion limit of 1,000.
MAX_EVAL_DEPTH = 256
MAX_LIST_LEN = 1_024
MAX_MAP_LEN = 1_024
MAX_STRING_CHARS = 262_144
MAX_JSON_DEPTH = 16          # nested arrays/objects in one Json value
MAX_JSON_ITEMS = 1_024       # items in one array or members in one object
_ASCII_SPACE = " \t\n\r\x0b\x0c"
_ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")
_ASCII_UPPER = str.maketrans("abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ")


class _Unit:
    _inst = None

    def __new__(cls):
        if cls._inst is None:
            cls._inst = super().__new__(cls)
        return cls._inst

    def __repr__(self) -> str:
        return "()"


UNIT = _Unit()


@dataclass(frozen=True)
class Variant:
    name: str
    args: tuple = ()


@dataclass(frozen=True)
class Record:
    type_name: str
    fields: tuple[tuple[str, Any], ...]      # sorted, hashable, immutable

    @staticmethod
    def make(type_name: str, fields: Mapping[str, Any]) -> "Record":
        return Record(type_name, tuple(sorted(fields.items())))

    def get(self, name: str) -> Any:
        for k, v in self.fields:
            if k == name:
                return v
        raise KeyError(name)

    def as_dict(self) -> dict[str, Any]:
        return dict(self.fields)


def _value_key(v: Any, depth: int = 0) -> tuple:
    """Total deterministic sort/dedup key matching Rust's `cmp_value` (Bool never equals Int)."""
    if depth > MAX_EVAL_DEPTH:
        raise ValueError("value nested too deeply")
    if v is UNIT:
        return (0,)
    if type(v) is bool:
        return (1, v)
    if type(v) is int:
        return (2, v)
    if type(v) is str:
        return (3, v)
    if isinstance(v, tuple):
        return (4, tuple(_value_key(x, depth + 1) for x in v))
    if isinstance(v, FrozenMap):
        return (5, tuple((_value_key(k, depth + 1), _value_key(val, depth + 1)) for k, val in v.items))
    if isinstance(v, Variant):
        return (6, v.name, tuple(_value_key(a, depth + 1) for a in v.args))
    if isinstance(v, Record):
        return (7, v.type_name, tuple((fn, _value_key(fv, depth + 1)) for fn, fv in v.fields))
    raise TypeError(f"unsupported map key type {type(v).__name__}")


@dataclass(frozen=True)
class FrozenMap:
    items: tuple[tuple[Any, Any], ...]

    @staticmethod
    def make(d: Any) -> "FrozenMap":
        raw = d.items() if isinstance(d, Mapping) else d
        dedup: dict[tuple, tuple[Any, Any]] = {}
        for k, v in raw:
            dedup[_value_key(k)] = (k, v)
            if len(dedup) > MAX_MAP_LEN:
                raise ValueError(f"map exceeds {MAX_MAP_LEN} entries")
        ordered = tuple(kv for _, kv in sorted(dedup.items(), key=lambda item: item[0]))
        return FrozenMap(ordered)


def Ok(v: Any) -> Variant:
    return Variant("Ok", (v,))


def Err(e: Any) -> Variant:
    return Variant("Err", (e,))


class Fault(Exception):
    """Internal: aborts evaluation; converted to Err at the top-level boundary."""


class _TooDeep(Exception):
    """Internal: MAX_EVAL_DEPTH exceeded. Not a Fault, so nothing on the way can absorb it."""


class _FuelExhausted(Exception):
    """Internal: fuel exhausted. Not a Fault, so nothing on the way can absorb it."""


class _ReturnSignal(Exception):
    def __init__(self, value: Any):
        self.value = value


HostCap = Callable[..., Variant]


class Interpreter:
    def __init__(self, checked: CheckedModule, bindings: Mapping[str, HostCap], fuel: int = DEFAULT_FUEL):
        self.c = checked
        self.m = checked.module
        missing = set(self.m.caps) - set(bindings)
        extra = set(bindings) - set(self.m.caps)
        if missing or extra:
            raise ValueError(f"Host bindings must match declared caps exactly (missing={sorted(missing)}, extra={sorted(extra)})")
        self.bindings = dict(bindings)
        self.max_fuel = fuel
        self.fuel = fuel
        self.depth = 0

    # ------------------------------------------------------------ public entry
    def call(self, fn_name: str, args: list[Any]) -> Variant:
        self.fuel = self.max_fuel
        self.depth = 0
        try:
            if fn_name not in self.m.functions:
                return Err(f"UnknownEntry: {fn_name}")
            return self._call_fn(self.m.functions[fn_name], list(args))
        except Fault as f:
            return Err(f"RuntimeFault: {f}")
        except _FuelExhausted:
            return Err("RuntimeFault: evaluation fuel exhausted")
        except (_TooDeep, RecursionError):
            return Err("RuntimeFault: evaluation too deep")
        except Exception as exc:  # fail closed: nothing may escape the harness boundary
            return Err(f"RuntimeFault: internal error {type(exc).__name__}")

    # ------------------------------------------------------------ functions
    def _call_fn(self, fn: FnDecl, args: list[Any]) -> Variant:
        self._enter()
        try:
            return self._call_fn_inner(fn, args)
        finally:
            self.depth -= 1

    def _call_fn_inner(self, fn: FnDecl, args: list[Any]) -> Variant:
        self._burn()
        if len(args) != len(fn.params):
            raise Fault(f"'{fn.name}' takes {len(fn.params)} arguments")
        env: dict[str, Any] = {}
        for p, a in zip(fn.params, args):
            self.check_type(a, p.type, f"argument '{p.name}' of '{fn.name}'")
            env[p.name] = a
        for idx, r in enumerate(fn.requires):
            if self._bool(self._eval(r, env, None), "requires") is not True:
                err_val = Err(f"RequiresViolated: {fn.name} clause {idx + 1}")
                if self._conforms(err_val, fn.ret, 0):
                    return err_val
                raise Fault(err_val.args[0])
        try:
            self._block(fn.body, env, fn)
            raise Fault(f"'{fn.name}' finished without return")  # unreachable after checking
        except _ReturnSignal as rs:
            result = rs.value
        self.check_type(result, fn.ret, f"return value of '{fn.name}'")
        post_env = dict(env)
        post_env["result"] = result
        for idx, e in enumerate(fn.ensures):
            if self._bool(self._eval(e, post_env, None), "ensures") is not True:
                self._observe_false_postcondition(fn, idx + 1)
                err_val = Err(f"EnsuresViolated: {fn.name} clause {idx + 1}")
                if self._conforms(err_val, fn.ret, 0):
                    return err_val
                raise Fault(err_val.args[0])
        return result

    def _observe_false_postcondition(self, fn: FnDecl, clause: int) -> None:
        """Internal observer for offline replay; ordinary execution has no observer."""

    def _block(self, b: Block, env: dict[str, Any], fn: FnDecl) -> None:
        self._enter()
        try:
            self._block_inner(b, env, fn)
        finally:
            self.depth -= 1

    def _block_inner(self, b: Block, env: dict[str, Any], fn: FnDecl) -> None:
        local = dict(env)
        for s in b.stmts:
            self._stmt(s, local, fn)

    def _stmt(self, s, env: dict[str, Any], fn: FnDecl) -> None:
        self._enter()
        try:
            self._stmt_inner(s, env, fn)
        finally:
            self.depth -= 1

    def _stmt_inner(self, s, env: dict[str, Any], fn: FnDecl) -> None:
        self._burn()
        if isinstance(s, Let):
            env[s.name] = self._eval(s.value, env, fn)
        elif isinstance(s, Return):
            raise _ReturnSignal(self._eval(s.value, env, fn))
        elif isinstance(s, If):
            if self._bool(self._eval(s.cond, env, fn), "if"):
                self._block(s.then, env, fn)
            elif s.orelse is not None:
                self._block(s.orelse, env, fn)
        elif isinstance(s, MatchExpr):
            val = self._eval(s.scrutinee, env, fn)
            arm, binds = self._select_arm(s, val)
            arm_env = dict(env)
            arm_env.update(binds)
            if isinstance(arm.body, Block):
                self._block(arm.body, arm_env, fn)
            else:
                self._eval(arm.body, arm_env, fn)
        else:
            assert isinstance(s, ExprStmt)
            self._eval(s.expr, env, fn)

    # ------------------------------------------------------------ expressions
    def _eval(self, e, env: dict[str, Any], fn: FnDecl | None) -> Any:
        self._enter()
        try:
            return self._eval_inner(e, env, fn)
        finally:
            self.depth -= 1

    def _eval_inner(self, e, env: dict[str, Any], fn: FnDecl | None) -> Any:
        self._burn()
        if isinstance(e, Lit):
            return UNIT if e.value is None else e.value
        if isinstance(e, Name):
            if e.ident in env:
                return env[e.ident]
            if e.ident in self.m.consts:     # v0.4.1: a constant is its literal, evaluated where it is used
                return self._eval(self.m.consts[e.ident].value, {}, fn)
            if e.ident in ("None", "JNull"):
                return Variant(e.ident)
            if e.ident in self.c.ctors:
                return Variant(e.ident)
            raise Fault(f"unbound name '{e.ident}'")
        if isinstance(e, Field):
            obj = self._eval(e.obj, env, fn)
            if not isinstance(obj, Record):
                raise Fault(f"field '.{e.name}' on non-record")
            try:
                return obj.get(e.name)
            except KeyError:
                raise Fault(f"record '{obj.type_name}' has no field '{e.name}'") from None
        if isinstance(e, Call):
            return self._call(e, env, fn)
        if isinstance(e, Try):
            v = self._eval(e.expr, env, fn)
            if not isinstance(v, Variant) or v.name not in ("Ok", "Err"):
                raise Fault("`?` applied to a non-Result value")
            if v.name == "Err":
                raise _ReturnSignal(v)
            return v.args[0]
        if isinstance(e, With):
            obj = self._eval(e.obj, env, fn)
            if not isinstance(obj, Record):
                raise Fault("`with` on non-record")
            d = obj.as_dict()
            for fname, ve in e.updates:
                if fname not in d:
                    raise Fault(f"record '{obj.type_name}' has no field '{fname}'")
                d[fname] = self._eval(ve, env, fn)
            new = Record.make(obj.type_name, d)
            self.check_type(new, TypeRef(obj.type_name), "`with` result")
            return new
        if isinstance(e, Unary):
            v = self._eval(e.operand, env, fn)
            if e.op == "not":
                return not self._bool(v, "not")
            return self._int(-self._int_arg(v, "-"))
        if isinstance(e, Binary):
            return self._binary(e, env, fn)
        if isinstance(e, ListLit):
            items = tuple(self._eval(x, env, fn) for x in e.items)
            return self._list(items)
        if isinstance(e, MatchExpr):
            val = self._eval(e.scrutinee, env, fn)
            arm, binds = self._select_arm(e, val)
            arm_env = dict(env)
            arm_env.update(binds)
            return self._eval(arm.body, arm_env, fn)
        if isinstance(e, ListOp):
            return self._list_op(e, env, fn)
        if isinstance(e, RecordLit):
            new = Record.make(e.type_name, {f: self._eval(v, env, fn) for f, v in e.fields})
            self.check_type(new, TypeRef(e.type_name), "record literal")
            return new
        raise Fault(f"cannot evaluate {type(e).__name__}")

    def _list_op(self, e: ListOp, env, fn) -> Any:
        """map / filter / all / any. One fuel per item on top of the body's own cost; all/any stop early."""
        seq = self._eval(e.seq, env, fn)
        if not isinstance(seq, tuple):
            raise Fault(f"{e.op}() needs a List")
        out = []
        for item in seq:
            self._burn()
            item_env = dict(env)
            item_env[e.var] = item
            v = self._eval(e.body, item_env, fn)
            if e.op == "map":
                out.append(v)
                continue
            b = self._bool(v, e.op)
            if e.op == "filter":
                if b:
                    out.append(item)
            elif e.op == "all" and not b:
                return False
            elif e.op == "any" and b:
                return True
        if e.op == "all":
            return True
        if e.op == "any":
            return False
        return self._list(tuple(out))

    def _binary(self, e: Binary, env, fn) -> Any:
        if e.op == "and":
            return self._bool(self._eval(e.left, env, fn), "and") and self._bool(self._eval(e.right, env, fn), "and")
        if e.op == "or":
            return self._bool(self._eval(e.left, env, fn), "or") or self._bool(self._eval(e.right, env, fn), "or")
        a, b = self._eval(e.left, env, fn), self._eval(e.right, env, fn)
        if e.op == "==":
            return self._equal(a, b)
        if e.op == "!=":
            return not self._equal(a, b)
        if e.op in ("<", "<=", ">", ">="):
            x, y = self._int_arg(a, e.op), self._int_arg(b, e.op)
            return {"<": x < y, "<=": x <= y, ">": x > y, ">=": x >= y}[e.op]
        x, y = self._int_arg(a, e.op), self._int_arg(b, e.op)
        return self._int({"+": x + y, "-": x - y, "*": x * y}[e.op])

    def _call(self, e: Call, env, fn: FnDecl | None) -> Any:
        args = [self._eval(a, env, fn) for a in e.args]
        c = e.callee
        if isinstance(c, Name):
            n = c.ident
            if n in self.m.functions:
                return self._call_fn(self.m.functions[n], args)
            if n in BUILTIN_CTORS or n in self.c.ctors:
                return Variant(n, tuple(args))
            return self._builtin(n, args)
        path = _dotted(c)
        if path is None or path not in self.m.caps:
            raise Fault("invalid callee")
        if fn is None or path not in fn.effects:
            raise Fault(f"capability '{path}' not granted to this frame")  # unreachable after checking
        return self._call_cap(path, args)

    def _call_cap(self, path: str, args: list[Any]) -> Variant:
        decl = self.m.caps[path]
        for i, (a, t) in enumerate(zip(args, decl.params)):
            self.check_type(a, t, f"argument {i + 1} of capability '{path}'")
        try:
            res = self.bindings[path](*args)
        except Exception as exc:  # host faults never escape the harness boundary
            err_val = Err(f"HostCapabilityFault({path}): {type(exc).__name__}: {str(exc)[:256]}")
            if self._conforms(err_val, decl.ret, 0):
                return err_val
            raise Fault(err_val.args[0]) from None
        try:
            self.check_type(res, decl.ret, f"result of capability '{path}'")
        except Fault as f:
            err_val = Err(f"HostContractViolation({path}): {f}")
            if self._conforms(err_val, decl.ret, 0):
                return err_val
            raise Fault(err_val.args[0]) from None
        return res

    def _builtin(self, n: str, args: list[Any]) -> Any:
        if n == "contains":
            seq, x = args
            if type(seq) is str:
                if type(x) is not str:
                    raise Fault("contains() on a String needs a String to look for")
                return x in seq
            if not isinstance(seq, tuple):
                raise Fault("contains() needs a List or a String")
            return any(self._equal(i, x) for i in seq)
        if n == "len":
            (v,) = args
            if isinstance(v, (str, tuple)):
                return self._int(len(v))
            if isinstance(v, FrozenMap):
                return self._int(len(v.items))
            raise Fault("len() needs a String, List or Map")
        if n == "append":
            seq, x = args
            if not isinstance(seq, tuple):
                raise Fault("append() needs a List")
            return self._list(seq + (x,))
        if n == "concat":
            a, b = args
            if isinstance(a, tuple) and isinstance(b, tuple):
                return self._list(a + b)
            if isinstance(a, str) and isinstance(b, str):
                if len(a) + len(b) > MAX_STRING_CHARS:
                    raise Fault("string too long")
                return a + b
            raise Fault("concat() needs two Lists or two Strings")
        if n == "take_last":
            seq, k = args
            if not isinstance(seq, tuple):
                raise Fault("take_last() needs a List")
            k = self._int_arg(k, "take_last")
            return seq[-k:] if k > 0 else ()
        if n == "join":
            seq, sep = args
            if not isinstance(seq, tuple) or not all(type(x) is str for x in seq) or type(sep) is not str:
                raise Fault("join() needs a List[String] and a String")
            if seq:
                total = sum(len(x) for x in seq) + (len(seq) - 1) * len(sep)
                if total > MAX_STRING_CHARS:
                    raise Fault("string too long")
            return sep.join(seq)
        if n == "get_or":
            mp, key, default = args
            if not isinstance(mp, FrozenMap):
                raise Fault("get_or() needs a Map")
            for k, v in mp.items:
                if self._equal(k, key):
                    return v
            return default
        if n == "int_to_string":
            return str(self._int_arg(args[0], "int_to_string"))
        if n == "clip":
            text, k = args
            if type(text) is not str:
                raise Fault("clip() needs a String")
            k = self._int_arg(k, "clip")
            return text[:k] if k > 0 else ""
        if n == "sha256":
            (text,) = args
            if type(text) is not str:
                raise Fault("sha256() needs a String")
            return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()
        if n in ("lower", "upper", "trim"):
            (text,) = args
            if type(text) is not str:
                raise Fault(f"{n}() needs a String")
            if n == "trim":
                return text.strip(_ASCII_SPACE)
            # ASCII only, so the result never depends on the Python version's Unicode tables.
            return text.translate(_ASCII_LOWER if n == "lower" else _ASCII_UPPER)
        if n in ("starts_with", "ends_with"):
            text, part = args
            if type(text) is not str or type(part) is not str:
                raise Fault(f"{n}() needs two Strings")
            return text.startswith(part) if n == "starts_with" else text.endswith(part)
        if n == "parse_int":
            (text,) = args
            if type(text) is not str:
                raise Fault("parse_int() needs a String")
            digits = text[1:] if text.startswith("-") else text
            if not (1 <= len(digits) <= 10) or any(c not in "0123456789" for c in digits):
                return Err("NotANumber")
            v = int(text)
            if not (INT32_MIN <= v <= INT32_MAX):
                return Err("OutOfRange")
            return Ok(v)
        if n in ("div", "mod"):
            a = self._int_arg(args[0], n)
            b = self._int_arg(args[1], n)
            if b == 0:
                return Err("DivideByZero")
            q = abs(a) // abs(b) * (1 if (a < 0) == (b < 0) else -1)   # truncate toward zero
            if n == "div":
                return Err("Overflow") if not (INT32_MIN <= q <= INT32_MAX) else Ok(q)
            return Ok(a - q * b)
        if n == "split":
            text, sep = args
            if type(text) is not str or type(sep) is not str:
                raise Fault("split() needs two Strings")
            parts = tuple(text.split(sep, MAX_LIST_LEN)) if sep else (text,)
            self._list(parts)
            self._burn(len(parts))
            return parts
        if n == "words":
            (text,) = args
            if type(text) is not str:
                raise Fault("words() needs a String")
            ws = tuple(_words(text, MAX_LIST_LEN + 1))
            self._list(ws)
            self._burn(len(ws))
            return ws
        if n == "words_plain":
            (text,) = args
            if type(text) is not str:
                raise Fault("words_plain() needs a String")
            ws = tuple(_words_plain(text, MAX_LIST_LEN + 1))
            self._list(ws)
            self._burn(len(ws))
            return ws
        if n == "index_of":
            text, part = args
            if type(text) is not str or type(part) is not str:
                raise Fault("index_of() needs two Strings")
            return text.find(part)
        if n == "replace":
            text, old, new = args
            if type(text) is not str or type(old) is not str or type(new) is not str:
                raise Fault("replace() needs three Strings")
            if not old:
                return text
            # Bound the size before building it: len(text) + count * (len(new) - len(old)).
            if len(text) + text.count(old) * (len(new) - len(old)) > MAX_STRING_CHARS:
                raise Fault("string too long")
            return text.replace(old, new)
        if n == "json_parse":
            (text,) = args
            if type(text) is not str:
                raise Fault("json_parse() needs a String")
            parser = _JsonParser(text)
            try:
                value = parser.parse()
            except _JsonError as je:
                self._burn(parser.nodes)
                return Err(str(je))
            self._burn(parser.nodes)
            return Ok(value)
        if n in ("json_get", "json_at", "json_path"):
            j, key = args
            self._need_json(j, n)
            if n == "json_get":
                if type(key) is not str:
                    raise Fault("json_get() needs a String key")
                return _json_field(j, key)
            if n == "json_at":
                return _json_index(j, self._int_arg(key, n))
            if type(key) is not str:
                raise Fault("json_path() needs a String path")
            cur = j
            for seg in (key.split(".") if key else []):
                self._burn()
                self._need_json(cur, n)
                if cur.name == "JObj":
                    cur = _json_field(cur, seg)
                elif cur.name == "JList" and 1 <= len(seg) <= 10 and all(c in "0123456789" for c in seg):
                    cur = _json_index(cur, int(seg))
                else:
                    cur = JNULL
            return cur
        if n in ("json_str", "json_int", "json_bool", "json_list", "json_keys"):
            (j,) = args
            self._need_json(j, n)
            if n == "json_list":
                return j.args[0] if j.name == "JList" else ()
            if n == "json_keys":
                return self._list(tuple(k for k, _ in j.args[0].items)) if j.name == "JObj" else ()
            want = {"json_str": "JStr", "json_int": "JInt", "json_bool": "JBool"}[n]
            return Variant("Some", (j.args[0],)) if j.name == want else Variant("None")
        raise Fault(f"unknown builtin '{n}'")

    @staticmethod
    def _need_json(v: Any, ctx: str) -> None:
        """A Json-shaped value at the top level. Deeper nodes are checked when a reader reaches them,
        since a contract can wrap any value, e.g. `JObj(m)` for a Map[String, Int32] m."""
        if not _json_shaped(v):
            raise Fault(f"{ctx}() needs a Json value")

    # ------------------------------------------------------------ patterns
    def _select_arm(self, m: MatchExpr, val: Any):
        for arm in m.arms:
            binds: dict[str, Any] = {}
            if self._match(arm.pattern, val, binds):
                return arm, binds
        raise Fault("no match arm applies")  # unreachable for exhaustive union matches

    def _match(self, p: Pattern, v: Any, binds: dict[str, Any]) -> bool:
        if p.kind == "wild":
            return True
        if p.kind == "bind":
            binds[p.name] = v
            return True
        if p.kind == "lit":
            return type(p.value) is type(v) and p.value == v      # literals are Int32/String/Bool only
        if not isinstance(v, Variant) or v.name != p.name or len(v.args) != len(p.args):
            return False
        return all(self._match(sp, sv, binds) for sp, sv in zip(p.args, v.args))

    # ------------------------------------------------------------ dynamic types
    def check_type(self, v: Any, t: TypeRef, what: str) -> None:
        if not self._conforms(v, t, 0):
            raise Fault(f"{what} does not conform to {t}")

    def _conforms(self, v: Any, t: TypeRef, depth: int) -> bool:
        self._enter()
        try:
            return self._conforms_inner(v, t, depth)
        finally:
            self.depth -= 1

    def _conforms_inner(self, v: Any, t: TypeRef, depth: int) -> bool:
        self._burn()
        if depth > 32:
            return False
        n = t.name
        if n == "Int32":
            return type(v) is int and INT32_MIN <= v <= INT32_MAX
        if n == "Bool":
            return type(v) is bool
        if n == "String":
            return type(v) is str and len(v) <= MAX_STRING_CHARS
        if n == "Unit":
            return v is UNIT
        if n == "List":
            return isinstance(v, tuple) and len(v) <= MAX_LIST_LEN and all(self._conforms(x, t.args[0], depth + 1) for x in v)
        if n == "Map":
            return isinstance(v, FrozenMap) and len(v.items) <= MAX_MAP_LEN and all(
                self._conforms(k, t.args[0], depth + 1) and self._conforms(x, t.args[1], depth + 1) for k, x in v.items
            )
        if n == "Option":
            return isinstance(v, Variant) and (
                (v.name == "None" and not v.args) or (v.name == "Some" and len(v.args) == 1 and self._conforms(v.args[0], t.args[0], depth + 1))
            )
        if n == "Json":
            return self._json_ok(v, 0)
        if n == "Result":
            return isinstance(v, Variant) and len(v.args) == 1 and (
                (v.name == "Ok" and self._conforms(v.args[0], t.args[0], depth + 1))
                or (v.name == "Err" and self._conforms(v.args[0], t.args[1], depth + 1))
            )
        td = self.m.types.get(n)
        if td is None:
            return False
        d = td.definition
        if isinstance(d, RefinementDef):
            if not self._conforms(v, d.base, depth + 1):
                return False
            try:
                return self._bool(self._eval(d.predicate, {"self": v}, None), "refinement") is True
            except Fault:
                return False
        if isinstance(d, RecordDef):
            if not isinstance(v, Record) or v.type_name != n:
                return False
            vals = v.as_dict()
            if set(vals) != {f for f, _ in d.fields}:
                return False
            return all(self._conforms(vals[f], ft, depth + 1) for f, ft in d.fields)
        assert isinstance(d, UnionDef)
        if not isinstance(v, Variant):
            return False
        for vname, vargs in d.variants:
            if vname == v.name:
                return len(vargs) == len(v.args) and all(self._conforms(a, at, depth + 1) for a, at in zip(v.args, vargs))
        return False

    def _json_ok(self, v: Any, containers: int) -> bool:
        """Json conformance. `containers` counts the arrays/objects enclosing v (at most MAX_JSON_DEPTH)."""
        self._burn()
        if not isinstance(v, Variant) or v.name not in JSON_CTORS or len(v.args) != JSON_CTORS[v.name]:
            return False
        if v.name == "JNull":
            return True
        a = v.args[0]
        if v.name == "JBool":
            return type(a) is bool
        if v.name == "JInt":
            return type(a) is int and INT32_MIN <= a <= INT32_MAX
        if v.name in ("JNum", "JStr"):
            return type(a) is str and len(a) <= MAX_STRING_CHARS
        if containers >= MAX_JSON_DEPTH:
            return False
        if v.name == "JList":
            return isinstance(a, tuple) and len(a) <= MAX_JSON_ITEMS and all(self._json_ok(x, containers + 1) for x in a)
        return (isinstance(a, FrozenMap) and len(a.items) <= MAX_JSON_ITEMS
                and all(type(k) is str and len(k) <= MAX_STRING_CHARS and self._json_ok(x, containers + 1)
                        for k, x in a.items))

    # ------------------------------------------------------------ helpers
    def _equal(self, a: Any, b: Any) -> bool:
        self._enter()
        try:
            return self._equal_inner(a, b)
        finally:
            self.depth -= 1

    def _equal_inner(self, a: Any, b: Any) -> bool:
        """Structural equality that never treats True as 1 and pays fuel for every node."""
        self._burn()
        if type(a) is not type(b):
            return False
        if isinstance(a, tuple):
            return len(a) == len(b) and all(self._equal(x, y) for x, y in zip(a, b))
        if isinstance(a, Variant):
            return a.name == b.name and self._equal(a.args, b.args)
        if isinstance(a, Record):
            return a.type_name == b.type_name and self._equal(a.fields, b.fields)
        if isinstance(a, FrozenMap):
            return self._equal(a.items, b.items)
        return a == b

    def _enter(self) -> None:
        self.depth += 1
        if self.depth > MAX_EVAL_DEPTH:
            raise _TooDeep()

    def _burn(self, k: int = 1) -> None:
        self.fuel -= k
        if self.fuel < 0:
            raise _FuelExhausted()

    @staticmethod
    def _bool(v: Any, ctx: str) -> bool:
        if type(v) is not bool:
            raise Fault(f"{ctx} needs a Bool")
        return v

    @staticmethod
    def _int_arg(v: Any, ctx: str) -> int:
        if type(v) is not int:
            raise Fault(f"'{ctx}' needs Int32 operands")
        return v

    @staticmethod
    def _int(v: int) -> int:
        if not (INT32_MIN <= v <= INT32_MAX):
            raise Fault("Int32 overflow")
        return v

    @staticmethod
    def _list(items: tuple) -> tuple:
        if len(items) > MAX_LIST_LEN:
            raise Fault(f"list exceeds {MAX_LIST_LEN} items")
        return items


def _dotted(e) -> str | None:
    parts: list[str] = []
    while isinstance(e, Field):
        parts.append(e.name)
        e = e.obj
    if isinstance(e, Name):
        parts.append(e.ident)
        return ".".join(reversed(parts))
    return None


# ---------------------------------------------------------------- v0.4 text helpers
def _ascii_alnum(c: str) -> bool:
    return ("a" <= c <= "z") or ("A" <= c <= "Z") or ("0" <= c <= "9")


def _words(text: str, limit: int = MAX_LIST_LEN + 1) -> list[str]:
    """Split a name into lowercase ASCII words: `get_and_send_all`, `getAndSendAll`, `HTTPServer2`.

    Any character that is not an ASCII letter or digit separates words. Inside a run, a new word
    starts at an uppercase letter that follows a lowercase letter or a digit, or that follows an
    uppercase letter and is followed by a lowercase one (`HTTPServer` -> `http`, `server`).
    """
    out: list[str] = []
    cur: list[str] = []
    for i, c in enumerate(text):
        if not _ascii_alnum(c):
            if cur:
                out.append("".join(cur).translate(_ASCII_LOWER))
                cur = []
                if len(out) >= limit:
                    return out
            continue
        if cur and "A" <= c <= "Z":
            prev = text[i - 1]
            nxt = text[i + 1] if i + 1 < len(text) else ""
            if ("a" <= prev <= "z") or ("0" <= prev <= "9") or ("A" <= prev <= "Z" and "a" <= nxt <= "z"):
                out.append("".join(cur).translate(_ASCII_LOWER))
                cur = []
                if len(out) >= limit:
                    return out
        cur.append(c)
    if cur:
        out.append("".join(cur).translate(_ASCII_LOWER))
    return out


def _words_plain(text: str, limit: int = MAX_LIST_LEN + 1) -> list[str]:
    """Split only at characters that are not ASCII letters or digits, then lowercase:
    `get_and_send` -> get, and, send; `getAndSend` -> getandsend (no camelCase split)."""
    out: list[str] = []
    cur: list[str] = []
    for c in text:
        if _ascii_alnum(c):
            cur.append(c)
        elif cur:
            out.append("".join(cur).translate(_ASCII_LOWER))
            cur = []
            if len(out) >= limit:
                return out
    if cur:
        out.append("".join(cur).translate(_ASCII_LOWER))
    return out


# ---------------------------------------------------------------- v0.4 JSON
JNULL = Variant("JNull")


def _json_shaped(v: Any) -> bool:
    if not isinstance(v, Variant) or JSON_CTORS.get(v.name) != len(v.args):
        return False
    if v.name == "JNull":
        return True
    a = v.args[0]
    if v.name == "JBool":
        return type(a) is bool
    if v.name == "JInt":
        return type(a) is int and INT32_MIN <= a <= INT32_MAX
    if v.name in ("JNum", "JStr"):
        return type(a) is str and len(a) <= MAX_STRING_CHARS
    if v.name == "JObj":
        return isinstance(a, FrozenMap)
    return isinstance(a, tuple)


def _json_field(j: Variant, key: str) -> Variant:
    if j.name != "JObj":
        return JNULL
    for k, v in j.args[0].items:
        if k == key:
            return v
    return JNULL


def _json_index(j: Variant, i: int) -> Variant:
    if j.name != "JList" or not (0 <= i < len(j.args[0])):
        return JNULL
    return j.args[0][i]


class _JsonError(Exception):
    pass


class _JsonParser:
    """Strict RFC 8259 parser into Json values. Recursion is bounded by MAX_JSON_DEPTH.

    Errors (the Err text): InvalidJson, JsonTooDeep (more than 16 nested arrays/objects),
    JsonTooLarge (more than 1,024 items in one array or object, checked after each item is
    parsed), DuplicateKey. Lone UTF-16 surrogates are InvalidJson. An integer without fraction or
    exponent that fits Int32 is JInt; every other number is JNum with its exact source text.
    """

    _ESC = {'"': '"', "\\": "\\", "/": "/", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}

    def __init__(self, text: str):
        self.s = text
        self.i = 0
        self.depth = 0
        self.nodes = 0

    def parse(self) -> Variant:
        self._ws()
        v = self._value()
        self._ws()
        if self.i != len(self.s):
            raise _JsonError("InvalidJson")
        return v

    def _ws(self) -> None:
        while self.i < len(self.s) and self.s[self.i] in " \t\n\r":
            self.i += 1

    def _peek(self) -> str:
        return self.s[self.i] if self.i < len(self.s) else ""

    def _lit(self, word: str) -> None:
        if not self.s.startswith(word, self.i):
            raise _JsonError("InvalidJson")
        self.i += len(word)

    def _value(self) -> Variant:
        self.nodes += 1
        c = self._peek()
        if c == "{":
            return self._container("}")
        if c == "[":
            return self._container("]")
        if c == '"':
            return Variant("JStr", (self._string(),))
        if c == "t":
            self._lit("true")
            return Variant("JBool", (True,))
        if c == "f":
            self._lit("false")
            return Variant("JBool", (False,))
        if c == "n":
            self._lit("null")
            return JNULL
        if c == "-" or "0" <= c <= "9":
            return self._number()
        raise _JsonError("InvalidJson")

    def _container(self, close: str) -> Variant:
        self.depth += 1
        if self.depth > MAX_JSON_DEPTH:
            raise _JsonError("JsonTooDeep")
        self.i += 1
        items: list = []
        members: dict[str, Variant] = {}
        self._ws()
        if self._peek() == close:
            self.i += 1
        else:
            while True:
                self._ws()
                if close == "}":
                    if self._peek() != '"':
                        raise _JsonError("InvalidJson")
                    key = self._string()
                    self._ws()
                    if self._peek() != ":":
                        raise _JsonError("InvalidJson")
                    self.i += 1
                    self._ws()
                    val = self._value()
                    if key in members:
                        raise _JsonError("DuplicateKey")
                    members[key] = val
                    count = len(members)
                else:
                    items.append(self._value())
                    count = len(items)
                if count > MAX_JSON_ITEMS:
                    raise _JsonError("JsonTooLarge")
                self._ws()
                c = self._peek()
                if c == ",":
                    self.i += 1
                    continue
                if c == close:
                    self.i += 1
                    break
                raise _JsonError("InvalidJson")
        self.depth -= 1
        if close == "}":
            return Variant("JObj", (FrozenMap.make(members),))
        return Variant("JList", (tuple(items),))

    def _hex4(self) -> int:
        h = self.s[self.i:self.i + 4]
        if len(h) != 4 or any(c not in "0123456789abcdefABCDEF" for c in h):
            raise _JsonError("InvalidJson")
        self.i += 4
        return int(h, 16)

    def _string(self) -> str:
        self.i += 1
        buf: list[str] = []
        while True:
            if self.i >= len(self.s):
                raise _JsonError("InvalidJson")
            c = self.s[self.i]
            if c == '"':
                self.i += 1
                break
            if c < " " or "\ud800" <= c <= "\udfff":
                raise _JsonError("InvalidJson")
            if c != "\\":
                buf.append(c)
                self.i += 1
                continue
            esc = self.s[self.i + 1] if self.i + 1 < len(self.s) else ""
            self.i += 2
            if esc in self._ESC:
                buf.append(self._ESC[esc])
                continue
            if esc != "u":
                raise _JsonError("InvalidJson")
            u = self._hex4()
            if 0xDC00 <= u <= 0xDFFF:
                raise _JsonError("InvalidJson")
            if 0xD800 <= u <= 0xDBFF:
                if not self.s.startswith("\\u", self.i):
                    raise _JsonError("InvalidJson")
                self.i += 2
                lo = self._hex4()
                if not (0xDC00 <= lo <= 0xDFFF):
                    raise _JsonError("InvalidJson")
                u = 0x10000 + ((u - 0xD800) << 10) + (lo - 0xDC00)
            buf.append(chr(u))
        out = "".join(buf)
        if len(out) > MAX_STRING_CHARS:
            raise _JsonError("JsonTooLarge")
        return out

    def _number(self) -> Variant:
        start = self.i
        if self._peek() == "-":
            self.i += 1
        if self._peek() == "0":
            self.i += 1
        elif "1" <= self._peek() <= "9":
            while "0" <= self._peek() <= "9":
                self.i += 1
        else:
            raise _JsonError("InvalidJson")
        integral = True
        if self._peek() == ".":
            integral = False
            self.i += 1
            if not ("0" <= self._peek() <= "9"):
                raise _JsonError("InvalidJson")
            while "0" <= self._peek() <= "9":
                self.i += 1
        if self._peek() in ("e", "E"):
            integral = False
            self.i += 1
            if self._peek() in ("+", "-"):
                self.i += 1
            if not ("0" <= self._peek() <= "9"):
                raise _JsonError("InvalidJson")
            while "0" <= self._peek() <= "9":
                self.i += 1
        text = self.s[start:self.i]
        if integral and len(text) <= 11 and INT32_MIN <= int(text) <= INT32_MAX:
            return Variant("JInt", (int(text),))
        return Variant("JNum", (text,))
