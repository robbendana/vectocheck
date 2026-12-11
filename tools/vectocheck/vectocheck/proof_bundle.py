"""Independent proof-bundle checker and AST obligation extractor for VectoCheck AIR.

This module is the trusted checking boundary for `vectocheck-proof/1` certificates.
It imports only the Python standard library and VectoCheck's parser/checker/interpreter.
It NEVER imports `solver.py` or `policy_verifier.py`, and NEVER trusts route lists,
atom definitions, or success labels supplied inside a proof bundle: every obligation,
linear constraint, domain bound, and replay check is re-derived fresh from exact bytes.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import stat
from typing import Any

from ._literal_text import PREDICATES, STRING_ATOMS, contradicts, holds
from .air import (
    INT32_MAX,
    INT32_MIN,
    UNIT,
    Err,
    FrozenMap,
    Interpreter,
    Record,
    Variant,
    check_contract,
)
from vectocheck_py.parser import (
    Binary,
    Block,
    Call,
    Field,
    If,
    Let,
    Lit,
    MatchExpr,
    Name,
    RecordDef,
    RecordLit,
    RefinementDef,
    Return,
    Try,
    Unary,
    UnionDef,
    With,
)
from vectocheck_runtime.lang.interpreter import MAX_MAP_LEN, MAX_STRING_CHARS

PROOF_SCHEMA = "vectocheck-proof/1"
PROOF_ENGINE_VERSION = "0.7.0"
PROOF_SCOPE = "bounded-air-v0.7"

# Explicit published limits enforced identically by extraction, bounded file reads, and checking.
MAX_SOURCE_BYTES = 65_536
MAX_PROOF_BYTES = 524_288        # canonical compact UTF-8 JSON logical proof limit
MAX_PROOF_FILE_BYTES = 1_048_576 # raw on-disk UTF-8 .proof.json read cap before decoding/parsing
MAX_ENTRY_BYTES = 256
MAX_PARAMS = 16
MAX_SLOTS = 32
MAX_RECORD_FIELDS = 8
MAX_ENUM_VARIANTS = 8
MAX_NESTING_DEPTH = 48
MAX_ROUTE_DECISIONS = 48
MAX_CONDITION_ROUTES = 64
MAX_TOTAL_PATHS = 256
MAX_OBLIGATIONS = 512
MAX_HELPER_DEPTH = 4
DEFAULT_BUDGET = 100_000
MAX_BUDGET = 1_000_000


class ExtractionError(Exception):
    """Source exceeds supported fragment or work/size limits during AST extraction."""

    def __init__(self, reason_code: str, reason: str):
        super().__init__(reason)
        self.reason_code = reason_code
        self.reason = reason


class BoundedReadError(Exception):
    """File exceeds published read caps, is non-regular, or is not valid UTF-8."""

    def __init__(self, reason_code: str, reason: str):
        super().__init__(reason)
        self.reason_code = reason_code
        self.reason = reason


def read_bounded_utf8_file(
    path: Path | str,
    *,
    max_bytes: int,
    label: str = "file",
    missing_code: str = "MISSING_TARGET",
    unreadable_code: str = "UNREADABLE",
    oversize_code: str = "BUDGET_EXHAUSTED",
) -> tuple[str, str]:
    """Read a regular file as raw bytes (preserving exact line endings), bound-check before UTF-8 decode, and return (text, sha256)."""
    p = Path(path)
    try:
        st = p.stat()
    except FileNotFoundError:
        raise BoundedReadError(missing_code, f"{label} not found: {p}") from None
    except OSError as e:
        raise BoundedReadError(unreadable_code, f"{label} unreadable ({p}): {e}") from None

    if not stat.S_ISREG(st.st_mode):
        raise BoundedReadError(unreadable_code, f"{label} path must be a regular file ({p})")
    if st.st_size > max_bytes:
        raise BoundedReadError(oversize_code, f"{label} exceeds {max_bytes} bytes ({p})")

    try:
        with p.open("rb") as fh:
            raw = fh.read(max_bytes + 1)
    except OSError as e:
        raise BoundedReadError(unreadable_code, f"{label} unreadable ({p}): {e}") from None

    if len(raw) > max_bytes:
        raise BoundedReadError(oversize_code, f"{label} exceeds {max_bytes} bytes ({p})")

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as e:
        raise BoundedReadError(unreadable_code, f"{label} is not valid UTF-8 ({p}): {e}") from None

    return text, hashlib.sha256(raw).hexdigest()


@dataclass(frozen=True)
class SlotSpec:
    slot_id: int
    path: tuple[str, ...]
    kind: str  # "Int32" | "Bool" | "Enum" | "String"
    lo: int = INT32_MIN
    hi: int = INT32_MAX
    type_name: str = ""
    variants: tuple[str, ...] = ()


@dataclass(frozen=True)
class LinTerm:
    slot: int  # 0 means constant 0
    offset: int


@dataclass(frozen=True)
class AtomDef:
    atom_id: str
    kind: str  # "le" | "str"
    left: int = 0       # for "le": slot_id (0=const); for "str": str slot_id
    right: int = 0      # for "le": slot_id (0=const)
    limit: int = 0      # for "le": left - right <= limit
    str_op: str = ""    # for "str": equal | contains | starts_with | ends_with
    literal: str = ""   # for "str": literal argument


@dataclass(frozen=True)
class AtomRef:
    atom_id: str


@dataclass(frozen=True)
class BoolExpr:
    op: str  # "not" | "and" | "or"
    args: tuple[Any, ...]


@dataclass(frozen=True)
class EnumVal:
    slot: int
    type_name: str
    variants: tuple[str, ...]


@dataclass(frozen=True)
class OptVal:
    is_some: int          # Bool slot_id or literal 0/1 when constant
    is_some_const: bool | None
    payload: Any          # symbolic/concrete inner value, or None if const None
    inner_type_desc: tuple


@dataclass(frozen=True)
class ResultIntVal:
    is_ok: int            # Bool slot_id
    value_slot: int       # Int32 slot_id


@dataclass(frozen=True)
class StrSlot:
    slot: int
    path: tuple[str, ...]


@dataclass(frozen=True)
class MapProbe:
    map_slot: int
    key: str
    default: str
    mode: str             # "parse_int" | "str"
    val: Any              # ResultIntVal | StrSlot


@dataclass(frozen=True)
class OpaqueMap:
    slot: int
    path: tuple[str, ...]


@dataclass(frozen=True)
class OpaqueVal:
    kind: str
    path: tuple[str, ...]


@dataclass(frozen=True)
class RecordVal:
    type_name: str
    fields: tuple[tuple[str, Any], ...]

    def get(self, name: str) -> Any:
        for k, v in self.fields:
            if k == name:
                return v
        raise KeyError(name)


@dataclass(frozen=True)
class CtorVal:
    name: str
    args: tuple[Any, ...] = ()


@dataclass(frozen=True)
class ObligationSpec:
    key: str
    kind: str            # "ensures" | "range" | "requires_call" | "unsupported"
    clause: int | None   # 1-based ensures index when kind == "ensures"
    assumptions: tuple[Any, ...]
    claim: Any
    route_tag: str
    detail: str | None = None


@dataclass(frozen=True)
class ExtractedModel:
    source: str
    entry: str
    source_sha256: str
    module_name: str
    module_version: str
    checked: Any
    fn: Any
    slots: dict[int, SlotSpec]
    atoms: dict[str, AtomDef]
    param_shapes: tuple[tuple[str, Any], ...]
    map_probes: tuple[MapProbe, ...]
    entry_assumptions: tuple[Any, ...]
    obligations: tuple[ObligationSpec, ...]
    ok_return_witness_paths: tuple[tuple[Any, ...], ...]
    budget_remaining: int


@dataclass(frozen=True)
class CheckedProofSnapshot:
    source: str
    entry: str
    source_sha256: str
    module_name: str
    module_version: str
    schema: str
    engine_version: str
    scope: str
    eligibility: str
    activation_eligible: bool
    obligation_count: int
    admitted_witness: list[Any] | None


@dataclass(frozen=True)
class ProofCheckResult:
    ok: bool
    reason_code: str
    reason: str
    snapshot: CheckedProofSnapshot | None = None


class _Replay(Interpreter):
    """Interpreter wrapper observing root-frame postcondition failures."""

    def __init__(self, checked: Any):
        super().__init__(checked, {})
        self.clause: int | None = None

    def _observe_false_postcondition(self, fn: Any, clause: int) -> None:
        if self.depth == 1 and self.clause is None:
            self.clause = clause


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def parse_int_text(text: str) -> int | None:
    """Exact match for AIR's parse_int(String) -> Result[Int32, String]."""
    if type(text) is not str:
        return None
    digits = text[1:] if text.startswith("-") else text
    if not (1 <= len(digits) <= 10) or any(c not in "0123456789" for c in digits):
        return None
    val = int(text)
    return val if INT32_MIN <= val <= INT32_MAX else None


def _bnot(a: Any) -> Any:
    if type(a) is bool:
        return not a
    if isinstance(a, BoolExpr) and a.op == "not":
        return a.args[0]
    return BoolExpr("not", (a,))


def _conj_literals(formula: Any) -> tuple[set[Any], set[Any]]:
    pos: set[Any] = set()
    neg: set[Any] = set()
    stack = [formula]
    while stack:
        cur = stack.pop()
        if isinstance(cur, BoolExpr) and cur.op == "and":
            stack.extend(cur.args)
        elif isinstance(cur, BoolExpr) and cur.op == "not" and len(cur.args) == 1:
            neg.add(cur.args[0])
        elif isinstance(cur, (AtomRef, BoolExpr)):
            pos.add(cur)
    return pos, neg


def _band(a: Any, b: Any) -> Any:
    if a is False or b is False:
        return False
    if a is True:
        return b
    if b is True:
        return a
    if a == b:
        return a
    ap, an = _conj_literals(a)
    bp, bn = _conj_literals(b)
    if (ap | bp) & (an | bn):
        return False
    return BoolExpr("and", (a, b))


def _bor(a: Any, b: Any) -> Any:
    if a is True or b is True:
        return True
    if a is False:
        return b
    if b is False:
        return a
    if a == b:
        return a
    return BoolExpr("or", (a, b))


def _dnf_route_count(expr: Any, depth: int = 0) -> int:
    """Upper-bound count of DNF branches induced by a condition (integer `!=` counts 2)."""
    if depth > MAX_NESTING_DEPTH:
        return MAX_CONDITION_ROUTES + 1
    if isinstance(expr, Binary):
        if expr.op == "and":
            return min(MAX_CONDITION_ROUTES + 1, _dnf_route_count(expr.left, depth + 1) * _dnf_route_count(expr.right, depth + 1))
        if expr.op == "or":
            return min(MAX_CONDITION_ROUTES + 1, _dnf_route_count(expr.left, depth + 1) + _dnf_route_count(expr.right, depth + 1))
        if expr.op == "!=":
            return 2
        if expr.op == "==":
            return 1
        return 1
    if isinstance(expr, Unary) and expr.op == "not":
        return _dnf_route_count(expr.operand, depth + 1)
    return 1


def _is_numeric(v: Any) -> bool:
    return type(v) is int or isinstance(v, LinTerm)


def _as_lin(v: Any) -> LinTerm:
    if type(v) is int:
        return LinTerm(0, v)
    assert isinstance(v, LinTerm)
    return v


class _Extractor:
    """Derives canonical slots, atoms, entry constraints, and obligations from AST."""

    def __init__(self, source: str, checked: Any, fn: Any, budget: int):
        self.source = source
        self.checked = checked
        self.module = checked.module
        self.fn = fn
        self.budget = budget
        self.slots: dict[int, SlotSpec] = {}
        self.next_slot_id = 1
        self.atoms: dict[str, AtomDef] = {}
        self.atom_lookup: dict[tuple, str] = {}
        self.next_atom_idx = 0
        self.map_probes: dict[tuple[int, str], MapProbe] = {}
        self.obligations: list[ObligationSpec] = []
        self.seen_ob_keys: set[str] = set()
        self.total_paths = 0
        self.ok_return_paths: list[tuple[Any, ...]] = []
        self.union_tag_type: dict[str, str] = {}
        for tname, tdecl in self.module.types.items():
            if isinstance(tdecl.definition, UnionDef):
                for vname, _ in tdecl.definition.variants:
                    self.union_tag_type[vname] = tname

    def step(self, count: int = 1) -> None:
        self.budget -= count
        if self.budget < 0:
            raise ExtractionError("BUDGET_EXHAUSTED", "verifier work budget exhausted")

    def alloc_slot(
        self,
        path: tuple[str, ...],
        kind: str,
        *,
        lo: int = INT32_MIN,
        hi: int = INT32_MAX,
        type_name: str = "",
        variants: tuple[str, ...] = (),
    ) -> int:
        self.step()
        if len(self.slots) >= MAX_SLOTS:
            raise ExtractionError("BUDGET_EXHAUSTED", f"input/probe slot count exceeds limit ({MAX_SLOTS})")
        sid = self.next_slot_id
        self.next_slot_id += 1
        self.slots[sid] = SlotSpec(sid, path, kind, lo=lo, hi=hi, type_name=type_name, variants=variants)
        return sid

    def le_atom(self, left_slot: int, right_slot: int, limit: int) -> Any:
        self.step()
        if left_slot == right_slot:
            return 0 <= limit
        key = ("le", left_slot, right_slot, limit)
        aid = self.atom_lookup.get(key)
        if aid is None:
            aid = f"a{self.next_atom_idx}"
            self.next_atom_idx += 1
            self.atom_lookup[key] = aid
            self.atoms[aid] = AtomDef(aid, "le", left=left_slot, right=right_slot, limit=limit)
        return AtomRef(aid)

    def str_atom(self, op: str, slot: int, literal: str) -> Any:
        self.step()
        if op in ("contains", "starts_with", "ends_with") and literal == "":
            return True
        key = ("str", op, slot, literal)
        aid = self.atom_lookup.get(key)
        if aid is None:
            aid = f"a{self.next_atom_idx}"
            self.next_atom_idx += 1
            self.atom_lookup[key] = aid
            self.atoms[aid] = AtomDef(aid, "str", left=slot, str_op=op, literal=literal)
        return AtomRef(aid)

    def bool_atom(self, slot: int) -> Any:
        # Bool slot has canonical domain [0, 1]. `1 <= slot` means True; `not (1 <= slot)` means slot <= 0 (False).
        return self.le_atom(0, slot, -1)

    def _emit_obligation(
        self,
        key: str,
        kind: str,
        clause: int | None,
        assumptions: tuple[Any, ...],
        claim: Any,
        route_tag: str,
        *,
        detail: str | None = None,
    ) -> None:
        self.step()
        if len(self.obligations) >= MAX_OBLIGATIONS:
            raise ExtractionError("BUDGET_EXHAUSTED", f"proof obligation count exceeds limit ({MAX_OBLIGATIONS})")
        if key in self.seen_ob_keys:
            # Disambiguate identically positioned obligations across distinct branch expansions cleanly.
            idx = 1
            while f"{key}#{idx}" in self.seen_ob_keys:
                idx += 1
            key = f"{key}#{idx}"
        self.seen_ob_keys.add(key)
        self.obligations.append(ObligationSpec(key, kind, clause, assumptions, claim, route_tag, detail=detail))

    def _walk_branch_stmts(
        self,
        stmts: tuple[Any, ...],
        env: dict[str, Any],
        stack: list[tuple[tuple[Any, ...], dict[str, Any]]],
        assump: tuple[Any, ...],
        route_tag: str,
        decisions: int,
        helper_depth: int,
        on_return: Any,
    ) -> None:
        """Walk one branch body, keeping unsupported-construct and route-cap limits scoped to that branch."""
        try:
            self._walk_stmts(stmts, env, stack, assump, route_tag, decisions, helper_depth, on_return)
        except ExtractionError as exc:
            if exc.reason_code == "UNSUPPORTED_CONSTRUCT":
                kind = "unsupported"
            elif exc.reason_code == "BUDGET_EXHAUSTED" and self.budget >= 0:
                kind = "budget"
            else:
                raise
            self._emit_obligation(
                f"{kind}:{route_tag}",
                kind,
                None,
                assump,
                False,
                route_tag,
                detail=exc.reason,
            )

    def _check_type_supported_ret(self, ty: Any, depth: int = 0) -> None:
        self.step()
        if depth > 8:
            raise ExtractionError("UNSUPPORTED_CONSTRUCT", "return type nesting exceeds proof scope")
        if ty.name != "Result" or len(ty.args) != 2:
            raise ExtractionError("UNSUPPORTED_CONSTRUCT", f"unsupported function return type {ty.name}")
        ok_t, err_t = ty.args
        if err_t.name != "String" or err_t.args:
            raise ExtractionError("UNSUPPORTED_CONSTRUCT", f"unsupported Result error type {err_t.name}")
        self._check_return_payload_type(ok_t, depth + 1)

    def _check_return_payload_type(self, ty: Any, depth: int) -> None:
        self.step()
        if depth > 8:
            raise ExtractionError("UNSUPPORTED_CONSTRUCT", "return payload type nesting exceeds proof scope")
        if ty.name in ("Int32", "Bool", "String", "Unit") and not ty.args:
            return
        if ty.name == "Option" and len(ty.args) == 1:
            self._check_return_payload_type(ty.args[0], depth + 1)
            return
        decl = self.module.types.get(ty.name)
        if decl is None:
            raise ExtractionError("UNSUPPORTED_CONSTRUCT", f"unsupported return type {ty.name}")
        defn = decl.definition
        if isinstance(defn, RefinementDef):
            raise ExtractionError("UNSUPPORTED_CONSTRUCT", f"refinement type '{ty.name}' is outside bounded-air-v0.7")
        if isinstance(defn, UnionDef):
            if not (1 <= len(defn.variants) <= MAX_ENUM_VARIANTS):
                raise ExtractionError("UNSUPPORTED_CONSTRUCT", f"union '{ty.name}' exceeds {MAX_ENUM_VARIANTS} variants")
            for _, vargs in defn.variants:
                if len(vargs) > 1:
                    raise ExtractionError("UNSUPPORTED_CONSTRUCT", f"multi-argument union variant in '{ty.name}' is unsupported")
                for va in vargs:
                    if va.name not in ("Int32", "Bool", "String") or va.args:
                        raise ExtractionError("UNSUPPORTED_CONSTRUCT", f"union payload type '{va.name}' in '{ty.name}' is unsupported")
            return
        raise ExtractionError("UNSUPPORTED_CONSTRUCT", f"return type '{ty.name}' is outside bounded-air-v0.7")

    def _type_desc_scalar_or_enum(self, ty: Any) -> tuple:
        if ty.name in ("Int32", "Bool") and not ty.args:
            return (ty.name,)
        decl = self.module.types.get(ty.name)
        if decl is not None and isinstance(decl.definition, UnionDef):
            if 1 <= len(decl.definition.variants) <= MAX_ENUM_VARIANTS and all(not va for _, va in decl.definition.variants):
                return ("Enum", decl.name, tuple(vn for vn, _ in decl.definition.variants))
        raise ExtractionError("UNSUPPORTED_CONSTRUCT", f"unsupported Option inner type '{ty.name}'")

    def build_param(self, ty: Any, path: tuple[str, ...], depth: int = 0) -> Any:
        self.step()
        if depth > 2:
            raise ExtractionError("UNSUPPORTED_CONSTRUCT", f"nested record depth exceeds 1-level bound at {'.'.join(path)}")
        if ty.name == "Int32" and not ty.args:
            sid = self.alloc_slot(path, "Int32", lo=INT32_MIN, hi=INT32_MAX)
            return LinTerm(sid, 0)
        if ty.name == "Bool" and not ty.args:
            sid = self.alloc_slot(path, "Bool", lo=0, hi=1)
            return self.bool_atom(sid)
        if ty.name == "String" and not ty.args:
            sid = self.alloc_slot(path, "String")
            return StrSlot(sid, path)
        if ty.name == "Unit" and not ty.args:
            return UNIT
        if ty.name == "Map" and len(ty.args) == 2 and ty.args[0].name == "String" and ty.args[1].name == "String":
            sid = self.alloc_slot(path, "Map")
            return OpaqueMap(sid, path)
        if ty.name == "List" and len(ty.args) == 1:
            return OpaqueVal("List", path)
        if ty.name == "Option" and len(ty.args) == 1:
            inner = ty.args[0]
            if inner.name == "String" and not inner.args:
                return OpaqueVal("Option", path)
            desc = self._type_desc_scalar_or_enum(inner)
            some_sid = self.alloc_slot((*path, "$some"), "Bool", lo=0, hi=1)
            if desc[0] == "Int32":
                val_sid = self.alloc_slot((*path, "$val"), "Int32", lo=INT32_MIN, hi=INT32_MAX)
                payload: Any = LinTerm(val_sid, 0)
            elif desc[0] == "Bool":
                val_sid = self.alloc_slot((*path, "$val"), "Bool", lo=0, hi=1)
                payload = self.bool_atom(val_sid)
            else:
                _, tname, vnames = desc
                val_sid = self.alloc_slot((*path, "$val"), "Enum", lo=0, hi=len(vnames) - 1, type_name=tname, variants=vnames)
                payload = EnumVal(val_sid, tname, vnames)
            return OptVal(some_sid, None, payload, desc)
        decl = self.module.types.get(ty.name)
        if decl is None:
            raise ExtractionError("UNSUPPORTED_CONSTRUCT", f"unsupported parameter type '{ty.name}'")
        defn = decl.definition
        if isinstance(defn, RefinementDef):
            raise ExtractionError("UNSUPPORTED_CONSTRUCT", f"refinement type '{ty.name}' is outside bounded-air-v0.7")
        if isinstance(defn, UnionDef):
            if not (1 <= len(defn.variants) <= MAX_ENUM_VARIANTS) or any(va for _, va in defn.variants):
                raise ExtractionError("UNSUPPORTED_CONSTRUCT", f"union '{ty.name}' requires 1..{MAX_ENUM_VARIANTS} nullary variants")
            vnames = tuple(vn for vn, _ in defn.variants)
            sid = self.alloc_slot(path, "Enum", lo=0, hi=len(vnames) - 1, type_name=decl.name, variants=vnames)
            return EnumVal(sid, decl.name, vnames)
        if isinstance(defn, RecordDef):
            if depth >= 1:
                raise ExtractionError("UNSUPPORTED_CONSTRUCT", f"nested record '{ty.name}' exceeds 1-level bound")
            if not (1 <= len(defn.fields) <= MAX_RECORD_FIELDS):
                raise ExtractionError("UNSUPPORTED_CONSTRUCT", f"record '{ty.name}' exceeds {MAX_RECORD_FIELDS} fields")
            fields = tuple((fname, self.build_param(fty, (*path, fname), depth + 1)) for fname, fty in defn.fields)
            return RecordVal(decl.name, fields)
        raise ExtractionError("UNSUPPORTED_CONSTRUCT", f"unsupported parameter type '{ty.name}'")

    def _const_value(self, name: str) -> Any:
        cdecl = self.module.consts.get(name)
        if cdecl is None:
            return None
        v = cdecl.value
        if isinstance(v, Lit) and type(v.value) in (int, bool, str):
            if type(v.value) is str and len(v.value) > MAX_STRING_CHARS:
                raise ExtractionError("UNSUPPORTED_CONSTRUCT", f"constant '{name}' exceeds string limit")
            return v.value
        if isinstance(v, Unary) and v.op == "-" and isinstance(v.operand, Lit) and type(v.operand.value) is int:
            nv = -v.operand.value
            if INT32_MIN <= nv <= INT32_MAX:
                return nv
        raise ExtractionError("UNSUPPORTED_CONSTRUCT", f"non-scalar constant '{name}' is outside bounded-air-v0.7")

    def _as_bool_formula(self, v: Any) -> Any:
        if type(v) is bool or isinstance(v, (AtomRef, BoolExpr)):
            return v
        raise ExtractionError("UNSUPPORTED_CONSTRUCT", "expected boolean expression")

    def _cmp_le(self, a: Any, b: Any, delta: int) -> Any:
        la, lb = _as_lin(a), _as_lin(b)
        if la.slot == lb.slot:
            return (la.offset - lb.offset) <= delta
        return self.le_atom(la.slot, lb.slot, delta + lb.offset - la.offset)

    def _eq(self, a: Any, b: Any) -> Any:
        self.step()
        if a is UNIT and b is UNIT:
            return True
        if isinstance(a, CtorVal) and isinstance(b, CtorVal):
            if (a.name, len(a.args)) != (b.name, len(b.args)):
                return False
            out: Any = True
            for x, y in zip(a.args, b.args):
                out = _band(out, self._eq(x, y))
            return out
        if isinstance(a, CtorVal) and isinstance(b, EnumVal):
            a, b = b, a
        if isinstance(a, EnumVal) and isinstance(b, CtorVal):
            if b.args or b.name not in a.variants:
                return False
            idx = a.variants.index(b.name)
            return _band(self.le_atom(a.slot, 0, idx), self.le_atom(0, a.slot, -idx))
        if isinstance(a, EnumVal) and isinstance(b, EnumVal):
            if a.type_name != b.type_name:
                return False
            return _band(self.le_atom(a.slot, b.slot, 0), self.le_atom(b.slot, a.slot, 0))
        if isinstance(a, OptVal) and isinstance(b, CtorVal):
            a, b = b, a
        if isinstance(a, CtorVal) and isinstance(b, OptVal):
            if a.name == "None" and not a.args:
                return _bnot(self.bool_atom(b.is_some)) if b.is_some_const is None else (not b.is_some_const)
            if a.name == "Some" and len(a.args) == 1:
                some_cond = self.bool_atom(b.is_some) if b.is_some_const is None else b.is_some_const
                return _band(some_cond, self._eq(b.payload, a.args[0]))
            return False
        if isinstance(a, OptVal) and isinstance(b, OptVal):
            s1 = self.bool_atom(a.is_some) if a.is_some_const is None else a.is_some_const
            s2 = self.bool_atom(b.is_some) if b.is_some_const is None else b.is_some_const
            both_none = _band(_bnot(s1), _bnot(s2))
            both_some = _band(_band(s1, s2), self._eq(a.payload, b.payload))
            return _bor(both_none, both_some)
        if _is_numeric(a) and _is_numeric(b):
            return _band(self._cmp_le(a, b, 0), self._cmp_le(b, a, 0))
        if type(a) is str and type(b) is str:
            return a == b
        if isinstance(b, StrSlot) and type(a) is str:
            a, b = b, a
        if isinstance(a, StrSlot) and type(b) is str:
            return self.str_atom("equal", a.slot, b)
        if isinstance(a, StrSlot) and isinstance(b, StrSlot):
            if a.slot == b.slot:
                return True
            raise ExtractionError("UNSUPPORTED_CONSTRUCT", "symbolic string-to-string equality is outside bounded-air-v0.7")
        if (type(a) is bool or isinstance(a, (AtomRef, BoolExpr))) and (type(b) is bool or isinstance(b, (AtomRef, BoolExpr))):
            if type(a) is bool:
                return b if a else _bnot(b)
            if type(b) is bool:
                return a if b else _bnot(a)
            return _bor(_band(a, b), _band(_bnot(a), _bnot(b)))
        raise ExtractionError("UNSUPPORTED_CONSTRUCT", "unsupported equality operands")

    def _arith(self, op: str, a: Any, b: Any, assumptions: tuple[Any, ...], route_tag: str, addr: str) -> Any:
        if not _is_numeric(a) or not _is_numeric(b):
            raise ExtractionError("UNSUPPORTED_CONSTRUCT", f"operator '{op}' requires Int32 operands")
        la, lb = _as_lin(a), _as_lin(b)
        if la.slot == 0 and lb.slot == 0:
            val = la.offset + lb.offset if op == "+" else la.offset - lb.offset
            if not (INT32_MIN <= val <= INT32_MAX):
                self._emit_obligation(f"range:{route_tag}:{addr}:const", "range", None, assumptions, False, route_tag)
                return 0
            return val
        if op == "+" and la.slot == 0 and lb.slot != 0:
            la, lb = lb, la
        if lb.slot != 0:
            raise ExtractionError("UNSUPPORTED_CONSTRUCT", f"non-literal arithmetic '{op}' between two variables is outside bounded-air-v0.7")
        new_off = la.offset + lb.offset if op == "+" else la.offset - lb.offset
        res = LinTerm(la.slot, new_off)
        if new_off < 0:
            claim = self.le_atom(0, la.slot, new_off - INT32_MIN)
            self._emit_obligation(f"range:{route_tag}:{addr}:lo", "range", None, assumptions, claim, route_tag)
        if new_off > 0:
            claim = self.le_atom(la.slot, 0, INT32_MAX - new_off)
            self._emit_obligation(f"range:{route_tag}:{addr}:hi", "range", None, assumptions, claim, route_tag)
        return res

    def _get_or_map_probe(self, map_val: OpaqueMap, key: str, default: str, mode: str) -> MapProbe:
        mkey = (map_val.slot, key)
        existing = self.map_probes.get(mkey)
        if existing is not None:
            if existing.mode != mode or existing.default != default:
                raise ExtractionError(
                    "UNSUPPORTED_CONSTRUCT",
                    f"inconsistent map access for key '{key}' (mixed modes or defaults)",
                )
            return existing
        if mode == "parse_int":
            ok_sid = self.alloc_slot((*map_val.path, key, "$ok"), "Bool", lo=0, hi=1)
            val_sid = self.alloc_slot((*map_val.path, key, "$int"), "Int32", lo=INT32_MIN, hi=INT32_MAX)
            probe = MapProbe(map_val.slot, key, default, "parse_int", ResultIntVal(ok_sid, val_sid))
        else:
            str_sid = self.alloc_slot((*map_val.path, key, "$str"), "String")
            probe = MapProbe(map_val.slot, key, default, "str", StrSlot(str_sid, (*map_val.path, key)))
        self.map_probes[mkey] = probe
        return probe

    def _match_pattern(self, pat: Any, scrutinee: Any) -> tuple[bool, Any, dict[str, Any]]:
        """Return (can_match, guard_formula, bindings) for one pattern against scrutinee."""
        if pat.kind == "wild":
            return True, True, {}
        if pat.kind == "bind":
            return True, True, {pat.name: scrutinee}
        if pat.kind == "lit":
            if isinstance(scrutinee, (RecordVal, OpaqueMap, OpaqueVal)):
                raise ExtractionError("UNSUPPORTED_CONSTRUCT", "literal pattern on aggregate value")
            return True, self._eq(scrutinee, pat.value), {}
        # Constructor pattern
        if isinstance(scrutinee, CtorVal):
            if scrutinee.name != pat.name or len(scrutinee.args) != len(pat.args):
                return False, False, {}
            guard: Any = True
            binds: dict[str, Any] = {}
            for sub_p, sub_v in zip(pat.args, scrutinee.args):
                can, sg, sb = self._match_pattern(sub_p, sub_v)
                if not can:
                    return False, False, {}
                guard = _band(guard, sg)
                binds.update(sb)
            return True, guard, binds
        if isinstance(scrutinee, EnumVal):
            if pat.args or pat.name not in scrutinee.variants:
                return False, False, {}
            idx = scrutinee.variants.index(pat.name)
            return True, _band(self.le_atom(scrutinee.slot, 0, idx), self.le_atom(0, scrutinee.slot, -idx)), {}
        if isinstance(scrutinee, OptVal):
            if pat.name == "None" and not pat.args:
                g = _bnot(self.bool_atom(scrutinee.is_some)) if scrutinee.is_some_const is None else (not scrutinee.is_some_const)
                return g is not False, g, {}
            if pat.name == "Some" and len(pat.args) == 1:
                g0 = self.bool_atom(scrutinee.is_some) if scrutinee.is_some_const is None else scrutinee.is_some_const
                if g0 is False:
                    return False, False, {}
                can, sg, sb = self._match_pattern(pat.args[0], scrutinee.payload)
                if not can:
                    return False, False, {}
                return True, _band(g0, sg), sb
            return False, False, {}
        if isinstance(scrutinee, ResultIntVal):
            if pat.name == "Ok" and len(pat.args) == 1:
                g0 = self.bool_atom(scrutinee.is_ok)
                can, sg, sb = self._match_pattern(pat.args[0], LinTerm(scrutinee.value_slot, 0))
                return can, _band(g0, sg), sb
            if pat.name == "Err" and len(pat.args) == 1:
                g0 = _bnot(self.bool_atom(scrutinee.is_ok))
                can, sg, sb = self._match_pattern(pat.args[0], OpaqueVal("String", ("$err",)))
                return can, _band(g0, sg), sb
            return False, False, {}
        raise ExtractionError("UNSUPPORTED_CONSTRUCT", f"unsupported match scrutinee for pattern '{pat.name}'")

    def _eval_expr_branches(
        self,
        e: Any,
        env: dict[str, Any],
        assumptions: tuple[Any, ...],
        route_tag: str,
        addr: str,
        depth: int = 0,
        helper_depth: int = 0,
    ) -> list[tuple[str, tuple[Any, ...], Any]]:
        """Evaluate an expression, returning a list of (branch_suffix, extra_assumptions, value)."""
        self.step()
        if depth > MAX_NESTING_DEPTH:
            raise ExtractionError("UNSUPPORTED_CONSTRUCT", "expression nesting exceeds limit")

        if isinstance(e, MatchExpr):
            scrut_branches = self._eval_expr_branches(
                e.scrutinee, env, assumptions, route_tag, f"{addr}.scrut", depth + 1, helper_depth
            )
            out: list[tuple[str, tuple[Any, ...], Any]] = []
            for s_suf, s_extra, scrut in scrut_branches:
                cur_assump = assumptions + s_extra
                prior_miss: Any = True
                for arm_idx, arm in enumerate(e.arms):
                    if isinstance(arm.body, Block):
                        raise ExtractionError("UNSUPPORTED_CONSTRUCT", "block arm inside match expression")
                    can, arm_guard, arm_binds = self._match_pattern(arm.pattern, scrut)
                    if not can:
                        continue
                    taken = _band(prior_miss, arm_guard)
                    if taken is False:
                        continue
                    arm_env = {**env, **arm_binds}
                    arm_extra = s_extra if taken is True else (*s_extra, taken)
                    arm_assump = cur_assump if taken is True else (*cur_assump, taken)
                    val_branches = self._eval_expr_branches(
                        arm.body,
                        arm_env,
                        arm_assump,
                        route_tag,
                        f"{addr}.a{arm_idx}",
                        depth + 1,
                        helper_depth,
                    )
                    for v_suf, v_extra, val in val_branches:
                        out.append((f"{s_suf}m{arm_idx}{v_suf}", (*arm_extra, *v_extra), val))
                    prior_miss = _band(prior_miss, _bnot(arm_guard))
                    if prior_miss is False:
                        break
            if not out:
                raise ExtractionError("UNSUPPORTED_CONSTRUCT", "match expression produced no reachable arm")
            return out

        # Single-value or Boolean-combining expressions:
        if isinstance(e, Lit):
            v = e.value
            if v is None:
                return [("", (), UNIT)]
            if type(v) is bool:
                return [("", (), v)]
            if type(v) is int and INT32_MIN <= v <= INT32_MAX:
                return [("", (), v)]
            if type(v) is str and len(v) <= MAX_STRING_CHARS:
                return [("", (), v)]
            raise ExtractionError("UNSUPPORTED_CONSTRUCT", "literal outside proof scope")

        if isinstance(e, Name):
            if e.ident in env:
                return [("", (), env[e.ident])]
            if e.ident in self.module.consts:
                return [("", (), self._const_value(e.ident))]
            if e.ident == "None":
                return [("", (), CtorVal("None", ()))]
            if e.ident in self.checked.ctors:
                return [("", (), CtorVal(e.ident, ()))]
            raise ExtractionError("UNSUPPORTED_CONSTRUCT", f"unbound identifier '{e.ident}'")

        if isinstance(e, Field):
            obj_branches = self._eval_expr_branches(e.obj, env, assumptions, route_tag, f"{addr}.obj", depth + 1, helper_depth)
            out = []
            for suf, extra, obj in obj_branches:
                if not isinstance(obj, RecordVal):
                    raise ExtractionError("UNSUPPORTED_CONSTRUCT", f"field access '.{e.name}' on non-record value")
                out.append((suf, extra, obj.get(e.name)))
            return out

        if isinstance(e, RecordLit):
            if len(e.fields) > MAX_RECORD_FIELDS:
                raise ExtractionError("UNSUPPORTED_CONSTRUCT", f"record literal '{e.type_name}' exceeds field cap")
            acc: list[tuple[str, tuple[Any, ...], list[tuple[str, Any]]]] = [("", (), [])]
            for fname, fexpr in e.fields:
                next_acc = []
                for suf, extra, pairs in acc:
                    bs = self._eval_expr_branches(
                        fexpr, env, assumptions + extra, route_tag, f"{addr}.{fname}", depth + 1, helper_depth
                    )
                    for bsuf, bextra, bval in bs:
                        next_acc.append((suf + bsuf, extra + bextra, [*pairs, (fname, bval)]))
                    if len(next_acc) > MAX_TOTAL_PATHS:
                        raise ExtractionError("BUDGET_EXHAUSTED", "record literal branch count exceeds path limit")
                acc = next_acc
            return [(suf, extra, RecordVal(e.type_name, tuple(pairs))) for suf, extra, pairs in acc]

        if isinstance(e, With):
            obj_bs = self._eval_expr_branches(e.obj, env, assumptions, route_tag, f"{addr}.obj", depth + 1, helper_depth)
            acc = []
            for osuf, oextra, obj in obj_bs:
                if not isinstance(obj, RecordVal):
                    raise ExtractionError("UNSUPPORTED_CONSTRUCT", "`with` update on non-record value")
                acc.append((osuf, oextra, dict(obj.fields)))
            for fname, uexpr in e.updates:
                next_acc = []
                for suf, extra, fdict in acc:
                    bs = self._eval_expr_branches(
                        uexpr, env, assumptions + extra, route_tag, f"{addr}.{fname}", depth + 1, helper_depth
                    )
                    for bsuf, bextra, bval in bs:
                        nd = dict(fdict)
                        nd[fname] = bval
                        next_acc.append((suf + bsuf, extra + bextra, nd))
                    if len(next_acc) > MAX_TOTAL_PATHS:
                        raise ExtractionError("BUDGET_EXHAUSTED", "`with` update branch count exceeds path limit")
                acc = next_acc
            rtype = obj_bs[0][2].type_name
            return [(suf, extra, RecordVal(rtype, tuple(sorted(fdict.items())))) for suf, extra, fdict in acc]

        if isinstance(e, Unary):
            if e.op == "not":
                bs = self._eval_expr_branches(e.operand, env, assumptions, route_tag, f"{addr}.not", depth + 1, helper_depth)
                return [(suf, extra, _bnot(self._as_bool_formula(val))) for suf, extra, val in bs]
            if e.op == "-" and isinstance(e.operand, Lit) and type(e.operand.value) is int and 0 <= e.operand.value <= INT32_MAX:
                return [("", (), -e.operand.value)]
            raise ExtractionError("UNSUPPORTED_CONSTRUCT", f"unary operator '{e.op}' on non-literal operand")

        if isinstance(e, Binary):
            if e.op in ("and", "or"):
                lhs_bs = self._eval_expr_branches(e.left, env, assumptions, route_tag, f"{addr}.l", depth + 1, helper_depth)
                out = []
                for lsuf, lextra, lval in lhs_bs:
                    lb = self._as_bool_formula(lval)
                    if (e.op == "and" and lb is False) or (e.op == "or" and lb is True):
                        out.append((lsuf, lextra, lb))
                        continue
                    guard = lb if e.op == "and" else _bnot(lb)
                    rhs_assump = (*assumptions, *lextra, guard)
                    rhs_bs = self._eval_expr_branches(e.right, env, rhs_assump, route_tag, f"{addr}.r", depth + 1, helper_depth)
                    for rsuf, rextra, rval in rhs_bs:
                        rb = self._as_bool_formula(rval)
                        combined = _band(lb, rb) if e.op == "and" else _bor(lb, rb)
                        # Any extra match/branch guard inside RHS applies only when RHS runs (`guard`).
                        if rextra:
                            out.append((lsuf + rsuf, lextra + tuple(_bor(_bnot(guard), x) for x in rextra), combined))
                        else:
                            out.append((lsuf + rsuf, lextra, combined))
                return out

            lhs_bs = self._eval_expr_branches(e.left, env, assumptions, route_tag, f"{addr}.l", depth + 1, helper_depth)
            out = []
            for lsuf, lextra, lval in lhs_bs:
                rhs_bs = self._eval_expr_branches(e.right, env, assumptions + lextra, route_tag, f"{addr}.r", depth + 1, helper_depth)
                for rsuf, rextra, rval in rhs_bs:
                    both_assump = (*assumptions, *lextra, *rextra)
                    if e.op in ("+", "-"):
                        val = self._arith(e.op, lval, rval, both_assump, route_tag, addr)
                    elif e.op in ("==", "!="):
                        eq = self._eq(lval, rval)
                        val = eq if e.op == "==" else _bnot(eq)
                    elif e.op in ("<", "<=", ">", ">="):
                        if not _is_numeric(lval) or not _is_numeric(rval):
                            raise ExtractionError("UNSUPPORTED_CONSTRUCT", f"comparison '{e.op}' requires Int32 operands")
                        a, b = (rval, lval) if e.op in (">", ">=") else (lval, rval)
                        val = self._cmp_le(a, b, -1 if e.op in ("<", ">") else 0)
                    else:
                        raise ExtractionError("UNSUPPORTED_CONSTRUCT", f"operator '{e.op}' is outside bounded-air-v0.7")
                    out.append((lsuf + rsuf, (*lextra, *rextra), val))
            return out

        if isinstance(e, Call) and isinstance(e.callee, Name):
            cname = e.callee.ident
            # Map probe: parse_int(get_or(map, "key", "default"))
            if cname == "parse_int" and len(e.args) == 1 and cname not in env and cname not in self.module.functions:
                inner = e.args[0]
                if (
                    isinstance(inner, Call)
                    and isinstance(inner.callee, Name)
                    and inner.callee.ident == "get_or"
                    and len(inner.args) == 3
                ):
                    m_bs = self._eval_expr_branches(inner.args[0], env, assumptions, route_tag, f"{addr}.m", depth + 1, helper_depth)
                    k_bs = self._eval_expr_branches(inner.args[1], env, assumptions, route_tag, f"{addr}.k", depth + 1, helper_depth)
                    d_bs = self._eval_expr_branches(inner.args[2], env, assumptions, route_tag, f"{addr}.d", depth + 1, helper_depth)
                    if len(m_bs) == len(k_bs) == len(d_bs) == 1:
                        mval, kval, dval = m_bs[0][2], k_bs[0][2], d_bs[0][2]
                        if isinstance(mval, OpaqueMap) and type(kval) is str and type(dval) is str:
                            probe = self._get_or_map_probe(mval, kval, dval, "parse_int")
                            return [("", (*m_bs[0][1], *k_bs[0][1], *d_bs[0][1]), probe.val)]
                raise ExtractionError("UNSUPPORTED_CONSTRUCT", "parse_int outside Map get_or literal probe scope")

            if cname == "get_or" and len(e.args) == 3 and cname not in env and cname not in self.module.functions:
                m_bs = self._eval_expr_branches(e.args[0], env, assumptions, route_tag, f"{addr}.m", depth + 1, helper_depth)
                k_bs = self._eval_expr_branches(e.args[1], env, assumptions, route_tag, f"{addr}.k", depth + 1, helper_depth)
                d_bs = self._eval_expr_branches(e.args[2], env, assumptions, route_tag, f"{addr}.d", depth + 1, helper_depth)
                if len(m_bs) == len(k_bs) == len(d_bs) == 1:
                    mval, kval, dval = m_bs[0][2], k_bs[0][2], d_bs[0][2]
                    if isinstance(mval, OpaqueMap) and type(kval) is str and type(dval) is str:
                        probe = self._get_or_map_probe(mval, kval, dval, "str")
                        return [("", (*m_bs[0][1], *k_bs[0][1], *d_bs[0][1]), probe.val)]
                raise ExtractionError("UNSUPPORTED_CONSTRUCT", "get_or outside Map literal probe scope")

            if cname in ("Ok", "Err", "Some") or cname in self.checked.ctors:
                acc: list[tuple[str, tuple[Any, ...], list[Any]]] = [("", (), [])]
                for i, arg in enumerate(e.args):
                    next_acc = []
                    for suf, extra, vals in acc:
                        bs = self._eval_expr_branches(
                            arg, env, assumptions + extra, route_tag, f"{addr}.a{i}", depth + 1, helper_depth
                        )
                        for bsuf, bextra, bval in bs:
                            next_acc.append((suf + bsuf, extra + bextra, [*vals, bval]))
                    acc = next_acc
                return [(suf, extra, CtorVal(cname, tuple(vals))) for suf, extra, vals in acc]

            if cname in PREDICATES and len(e.args) == 2 and cname not in env and cname not in self.module.functions:
                a_bs = self._eval_expr_branches(e.args[0], env, assumptions, route_tag, f"{addr}.a0", depth + 1, helper_depth)
                b_bs = self._eval_expr_branches(e.args[1], env, assumptions, route_tag, f"{addr}.a1", depth + 1, helper_depth)
                out = []
                for asuf, aextra, aval in a_bs:
                    for bsuf, bextra, bval in b_bs:
                        if type(bval) is not str:
                            raise ExtractionError("UNSUPPORTED_CONSTRUCT", f"{cname}() requires a literal string needle")
                        if type(aval) is str:
                            res = holds(cname, aval, bval)
                        elif isinstance(aval, StrSlot):
                            res = self.str_atom(cname, aval.slot, bval)
                        else:
                            raise ExtractionError("UNSUPPORTED_CONSTRUCT", f"{cname}() requires String target")
                        out.append((asuf + bsuf, (*aextra, *bextra), res))
                return out

            if cname in self.module.functions:
                callee = self.module.functions[cname]
                if helper_depth >= MAX_HELPER_DEPTH:
                    raise ExtractionError("BUDGET_EXHAUSTED", f"helper call depth exceeds {MAX_HELPER_DEPTH}")
                if callee.effects:
                    raise ExtractionError("UNSUPPORTED_CONSTRUCT", f"effectful helper '{cname}'")
                acc = [("", (), [])]
                for i, arg in enumerate(e.args):
                    next_acc = []
                    for suf, extra, vals in acc:
                        bs = self._eval_expr_branches(
                            arg, env, assumptions + extra, route_tag, f"{addr}.h{i}", depth + 1, helper_depth
                        )
                        for bsuf, bextra, bval in bs:
                            next_acc.append((suf + bsuf, extra + bextra, [*vals, bval]))
                    acc = next_acc
                out = []
                for suf, extra, arg_vals in acc:
                    out.extend(
                        self._inline_call_returns(
                            callee,
                            arg_vals,
                            assumptions + extra,
                            f"{route_tag}/{addr}.{cname}{suf}",
                            helper_depth + 1,
                        )
                    )
                return out

            raise ExtractionError("UNSUPPORTED_CONSTRUCT", f"unsupported call '{cname}'")

        raise ExtractionError("UNSUPPORTED_CONSTRUCT", f"unsupported expression '{getattr(e, 'op', type(e).__name__)}'")

    def _inline_call_returns(
        self,
        callee: Any,
        arg_vals: list[Any],
        assumptions: tuple[Any, ...],
        route_tag: str,
        helper_depth: int,
    ) -> list[tuple[str, tuple[Any, ...], Any]]:
        callee_env = {p.name: v for p, v in zip(callee.params, arg_vals)}
        cur_assump = assumptions
        for ri, req in enumerate(callee.requires):
            if _dnf_route_count(req) > MAX_CONDITION_ROUTES:
                raise ExtractionError("BUDGET_EXHAUSTED", "callee requires exceeds condition route cap")
            r_bs = self._eval_expr_branches(req, callee_env, cur_assump, route_tag, f"req{ri}", helper_depth=helper_depth)
            if len(r_bs) != 1:
                raise ExtractionError("UNSUPPORTED_CONSTRUCT", "branching requires in helper")
            claim = self._as_bool_formula(r_bs[0][2])
            self._emit_obligation(f"reqcall:{route_tag}:{ri}", "requires_call", None, cur_assump, claim, route_tag)
            cur_assump = (*cur_assump, claim)

        collected: list[tuple[str, tuple[Any, ...], Any]] = []

        def on_return(ret_val: Any, r_assump: tuple[Any, ...], r_tag: str) -> None:
            # Ensure clauses of the helper hold when it returns normally.
            post_env = {**callee_env, "result": ret_val}
            prev: tuple[Any, ...] = ()
            for ei, ens in enumerate(callee.ensures):
                e_bs = self._eval_expr_branches(ens, post_env, r_assump + prev, r_tag, f"cens{ei}", helper_depth=helper_depth)
                if len(e_bs) == 1:
                    esuf, eextra, eclaim = e_bs[0]
                    cb = self._as_bool_formula(eclaim)
                    self._emit_obligation(f"cens:{r_tag}:{ei}{esuf}", "requires_call", None, r_assump + prev + eextra, cb, r_tag)
                    prev = (*prev, *eextra, cb)
                else:
                    conj_claim: Any = True
                    for esuf, eextra, eclaim in e_bs:
                        cb = self._as_bool_formula(eclaim)
                        self._emit_obligation(f"cens:{r_tag}:{ei}{esuf}", "requires_call", None, r_assump + prev + eextra, cb, r_tag)
                        impl = cb
                        for ex in eextra:
                            impl = _bor(_bnot(ex), impl)
                        conj_claim = _band(conj_claim, impl)
                    prev = (*prev, conj_claim)
            extra = r_assump[len(assumptions):]
            collected.append((f"h{len(collected)}", extra, ret_val))

        self._walk_stmts(callee.body.stmts, callee_env, [], cur_assump, route_tag, 0, helper_depth, on_return)
        return collected

    def _walk_stmts(
        self,
        stmts: Any,
        env: dict[str, Any],
        stack: list[tuple[Any, dict[str, Any]]],
        assumptions: tuple[Any, ...],
        route_tag: str,
        decisions: int,
        helper_depth: int,
        on_return: Any,
    ) -> None:
        idx = 0
        cur_env = dict(env)
        cur_stmts = stmts
        cur_stack = list(stack)
        cur_assump = assumptions
        cur_tag = route_tag

        while True:
            self.step()
            while idx >= len(cur_stmts):
                if not cur_stack:
                    raise ExtractionError("UNSUPPORTED_CONSTRUCT", "control path exited without return")
                cur_stmts, cur_env = cur_stack.pop()
                idx = 0

            stmt = cur_stmts[idx]
            tail = cur_stmts[idx + 1:]

            if isinstance(stmt, Let):
                if isinstance(stmt.value, Try):
                    branches = self._eval_expr_branches(
                        stmt.value.expr, cur_env, cur_assump, cur_tag, f"try{idx}", helper_depth=helper_depth
                    )
                    if decisions + (len(branches) - 1) > MAX_ROUTE_DECISIONS:
                        raise ExtractionError("BUDGET_EXHAUSTED", f"route decisions exceed limit ({MAX_ROUTE_DECISIONS})")
                    for b_idx, (suf, extra, val) in enumerate(branches):
                        b_assump = (*cur_assump, *extra)
                        b_tag = f"{cur_tag}.{idx}{suf or b_idx}"
                        if isinstance(val, CtorVal) and val.name == "Ok" and len(val.args) == 1:
                            self._walk_stmts(
                                tail, {**cur_env, stmt.name: val.args[0]}, cur_stack,
                                b_assump, b_tag, decisions + 1, helper_depth, on_return,
                            )
                        elif isinstance(val, CtorVal) and val.name == "Err" and len(val.args) == 1:
                            self.total_paths += 1
                            if self.total_paths > MAX_TOTAL_PATHS:
                                raise ExtractionError("BUDGET_EXHAUSTED", f"execution paths exceed limit ({MAX_TOTAL_PATHS})")
                            on_return(val, b_assump, f"{b_tag}.err")
                        elif isinstance(val, ResultIntVal):
                            ok_g = self.bool_atom(val.is_ok)
                            self._walk_stmts(
                                tail, {**cur_env, stmt.name: LinTerm(val.value_slot, 0)}, cur_stack,
                                (*b_assump, ok_g), f"{b_tag}.ok", decisions + 1, helper_depth, on_return,
                            )
                            self.total_paths += 1
                            if self.total_paths > MAX_TOTAL_PATHS:
                                raise ExtractionError("BUDGET_EXHAUSTED", f"execution paths exceed limit ({MAX_TOTAL_PATHS})")
                            on_return(CtorVal("Err", (OpaqueVal("String", ("$err",)),)), (*b_assump, _bnot(ok_g)), f"{b_tag}.err")
                        else:
                            raise ExtractionError("UNSUPPORTED_CONSTRUCT", "unsupported `?` target in `let`")
                    return
                branches = self._eval_expr_branches(stmt.value, cur_env, cur_assump, cur_tag, f"let{idx}", helper_depth=helper_depth)
                if len(branches) == 1:
                    _, extra, val = branches[0]
                    cur_env = {**cur_env, stmt.name: val}
                    if extra:
                        cur_assump = (*cur_assump, *extra)
                    idx += 1
                    continue
                if decisions + 1 > MAX_ROUTE_DECISIONS:
                    raise ExtractionError("BUDGET_EXHAUSTED", f"route decisions exceed limit ({MAX_ROUTE_DECISIONS})")
                for b_idx, (suf, extra, val) in enumerate(branches):
                    next_env = {**cur_env, stmt.name: val}
                    self._walk_stmts(
                        tail,
                        next_env,
                        cur_stack,
                        (*cur_assump, *extra),
                        f"{cur_tag}.{idx}{suf or b_idx}",
                        decisions + 1,
                        helper_depth,
                        on_return,
                    )
                return

            if isinstance(stmt, Return):
                branches = self._eval_expr_branches(stmt.value, cur_env, cur_assump, cur_tag, f"ret{idx}", helper_depth=helper_depth)
                for b_idx, (suf, extra, val) in enumerate(branches):
                    self.total_paths += 1
                    if self.total_paths > MAX_TOTAL_PATHS:
                        raise ExtractionError("BUDGET_EXHAUSTED", f"execution paths exceed limit ({MAX_TOTAL_PATHS})")
                    on_return(val, (*cur_assump, *extra), f"{cur_tag}.r{idx}{suf}")
                return

            if isinstance(stmt, If):
                if decisions >= MAX_ROUTE_DECISIONS:
                    raise ExtractionError("BUDGET_EXHAUSTED", f"route decisions exceed limit ({MAX_ROUTE_DECISIONS})")
                if _dnf_route_count(stmt.cond) > MAX_CONDITION_ROUTES:
                    raise ExtractionError("BUDGET_EXHAUSTED", f"condition alternatives exceed limit ({MAX_CONDITION_ROUTES})")
                cond_branches = self._eval_expr_branches(stmt.cond, cur_env, cur_assump, cur_tag, f"if{idx}", helper_depth=helper_depth)
                next_stack = [*cur_stack, (tail, dict(cur_env))]
                for b_idx, (suf, extra, cond_val) in enumerate(cond_branches):
                    cb = self._as_bool_formula(cond_val)
                    base_assump = (*cur_assump, *extra)
                    then_stmts = stmt.then.stmts
                    else_stmts = stmt.orelse.stmts if stmt.orelse is not None else ()
                    self._walk_branch_stmts(
                        then_stmts,
                        dict(cur_env),
                        next_stack,
                        (*base_assump, cb),
                        f"{cur_tag}.i{idx}{suf}T",
                        decisions + 1,
                        helper_depth,
                        on_return,
                    )
                    self._walk_branch_stmts(
                        else_stmts,
                        dict(cur_env),
                        next_stack,
                        (*base_assump, _bnot(cb)),
                        f"{cur_tag}.i{idx}{suf}F",
                        decisions + 1,
                        helper_depth,
                        on_return,
                    )
                return

            if isinstance(stmt, MatchExpr):
                if decisions >= MAX_ROUTE_DECISIONS:
                    raise ExtractionError("BUDGET_EXHAUSTED", f"route decisions exceed limit ({MAX_ROUTE_DECISIONS})")
                scrut_bs = self._eval_expr_branches(stmt.scrutinee, cur_env, cur_assump, cur_tag, f"m{idx}", helper_depth=helper_depth)
                next_stack = [*cur_stack, (tail, dict(cur_env))]
                for s_suf, s_extra, scrut in scrut_bs:
                    base_assump = (*cur_assump, *s_extra)
                    prior_miss: Any = True
                    for arm_idx, arm in enumerate(stmt.arms):
                        if not isinstance(arm.body, Block):
                            raise ExtractionError("UNSUPPORTED_CONSTRUCT", "expression arm in statement-level match")
                        can, arm_guard, arm_binds = self._match_pattern(arm.pattern, scrut)
                        if not can:
                            continue
                        taken = _band(prior_miss, arm_guard)
                        if taken is False:
                            continue
                        arm_env = {**cur_env, **arm_binds}
                        arm_assump = base_assump if taken is True else (*base_assump, taken)
                        self._walk_branch_stmts(
                            arm.body.stmts,
                            arm_env,
                            next_stack,
                            arm_assump,
                            f"{cur_tag}.m{idx}{s_suf}a{arm_idx}",
                            decisions + 1,
                            helper_depth,
                            on_return,
                        )
                        prior_miss = _band(prior_miss, _bnot(arm_guard))
                        if prior_miss is False:
                            break
                return

            raise ExtractionError("UNSUPPORTED_CONSTRUCT", f"unsupported statement '{type(stmt).__name__}'")

    def extract(self) -> ExtractedModel:
        self._check_type_supported_ret(self.fn.ret)
        param_shapes = []
        entry_env: dict[str, Any] = {}
        for p in self.fn.params:
            val = self.build_param(p.type, (p.name,))
            param_shapes.append((p.name, val))
            entry_env[p.name] = val

        entry_assumptions: list[Any] = []
        for i, req in enumerate(self.fn.requires):
            if _dnf_route_count(req) > MAX_CONDITION_ROUTES:
                raise ExtractionError("BUDGET_EXHAUSTED", f"requires clause {i + 1} exceeds condition route cap ({MAX_CONDITION_ROUTES})")
            branches = self._eval_expr_branches(req, entry_env, tuple(entry_assumptions), f"entry{i}", f"req{i}")
            if len(branches) != 1:
                # Finite match expression inside requires -> encode as disjunction over branches.
                disj: Any = False
                for _, extra, val in branches:
                    b = self._as_bool_formula(val)
                    part: Any = b
                    for ex in extra:
                        part = _band(ex, part)
                    disj = _bor(disj, part)
                entry_assumptions.append(disj)
            else:
                _, extra, val = branches[0]
                for ex in extra:
                    entry_assumptions.append(ex)
                entry_assumptions.append(self._as_bool_formula(val))

        entry_tuple = tuple(entry_assumptions)

        def on_root_return(ret_val: Any, r_assump: tuple[Any, ...], r_tag: str) -> None:
            if isinstance(ret_val, CtorVal) and ret_val.name == "Ok":
                self.ok_return_paths.append(r_assump)
            post_env = {**entry_env, "result": ret_val}
            prev: tuple[Any, ...] = ()
            for j, ens in enumerate(self.fn.ensures):
                if _dnf_route_count(ens) > MAX_CONDITION_ROUTES:
                    raise ExtractionError("BUDGET_EXHAUSTED", f"ensures clause {j + 1} exceeds condition route cap ({MAX_CONDITION_ROUTES})")
                e_bs = self._eval_expr_branches(ens, post_env, r_assump + prev, r_tag, f"ens{j}")
                if len(e_bs) == 1:
                    _, extra, claim_val = e_bs[0]
                    claim = self._as_bool_formula(claim_val)
                    self._emit_obligation(f"ens:{r_tag}:{j}", "ensures", j + 1, (*r_assump, *prev, *extra), claim, r_tag)
                    prev = (*prev, *extra, claim)
                else:
                    conj_claim: Any = True
                    for _, extra, claim_val in e_bs:
                        cb = self._as_bool_formula(claim_val)
                        impl = cb
                        for ex in extra:
                            impl = _bor(_bnot(ex), impl)
                        conj_claim = _band(conj_claim, impl)
                    self._emit_obligation(f"ens:{r_tag}:{j}", "ensures", j + 1, (*r_assump, *prev), conj_claim, r_tag)
                    prev = (*prev, conj_claim)

        self._walk_branch_stmts(self.fn.body.stmts, entry_env, [], entry_tuple, "root", 0, 0, on_root_return)

        if not self.obligations:
            raise ExtractionError("UNSUPPORTED_CONSTRUCT", "no checkable proof obligations derived")

        return ExtractedModel(
            source=self.source,
            entry=self.fn.name,
            source_sha256=_sha256_text(self.source),
            module_name=self.module.name,
            module_version=self.module.version,
            checked=self.checked,
            fn=self.fn,
            slots=dict(self.slots),
            atoms=dict(self.atoms),
            param_shapes=tuple(param_shapes),
            map_probes=tuple(self.map_probes.values()),
            entry_assumptions=entry_tuple,
            obligations=tuple(self.obligations),
            ok_return_witness_paths=tuple(self.ok_return_paths),
            budget_remaining=self.budget,
        )


def extract_obligations(source: str, entry: str, *, budget: int = DEFAULT_BUDGET) -> ExtractedModel:
    """Parse, statically verify, and extract source-owned obligations for `entry`."""
    if type(budget) is not int or not (0 < budget <= MAX_BUDGET):
        raise ExtractionError("BUDGET_EXHAUSTED", f"invalid proof work budget: {budget!r}")
    if type(source) is not str or type(entry) is not str:
        raise ExtractionError("BAD_AIR", "source and entry must be strings")
    if len(source.encode("utf-8")) > MAX_SOURCE_BYTES:
        raise ExtractionError("BUDGET_EXHAUSTED", f"AIR source exceeds {MAX_SOURCE_BYTES} bytes")
    if not entry or len(entry.encode("utf-8")) > MAX_ENTRY_BYTES:
        raise ExtractionError("ENTRY_NOT_FOUND", "invalid entry function name")

    checked, problem = check_contract(source)
    if problem is not None or checked is None:
        msg = problem.render(with_hint=False) if problem else "AIR contract failed static verification"
        raise ExtractionError("BAD_AIR", msg)

    module = checked.module
    fn = module.functions.get(entry)
    if fn is None:
        raise ExtractionError("ENTRY_NOT_FOUND", f"function '{entry}' not found in module '{module.name}'")
    if module.caps or fn.effects or not fn.ensures:
        raise ExtractionError(
            "NOT_PURE_OR_NO_ENSURES",
            f"function '{entry}' must be capability-free (`effects []`) and declare at least one `ensures` clause",
        )
    if len(fn.params) > MAX_PARAMS:
        raise ExtractionError("BUDGET_EXHAUSTED", f"parameter count exceeds limit ({MAX_PARAMS})")

    return _Extractor(source, checked, fn, budget).extract()


# ------------------------------------------------------------------ Witness decoding (strictly typed)
def encode_witness_args(model: ExtractedModel, args: tuple[Any, ...] | list[Any]) -> list[Any]:
    """Encode concrete runtime AIR values into strictly tagged JSON."""
    def enc(val: Any) -> Any:
        if val is UNIT:
            return {"unit": True}
        if type(val) is bool:
            return val
        if type(val) is int:
            return val
        if type(val) is str:
            return val
        if isinstance(val, tuple):
            return {"list": [enc(x) for x in val]}
        if isinstance(val, FrozenMap):
            return {"map": [[enc(k), enc(v)] for k, v in val.items]}
        if isinstance(val, Variant):
            if not val.args:
                return {"variant": val.name}
            return {"variant": val.name, "args": [enc(a) for a in val.args]}
        if isinstance(val, Record):
            return {"record": val.type_name, "fields": {k: enc(v) for k, v in val.fields}}
        raise TypeError(f"unsupported witness value {val!r}")

    return [enc(a) for a in args]


def decode_witness_args(checked: Any, fn: Any, raw: Any) -> list[Any] | None:
    """Decode tagged JSON witness strictly against declared AIR parameter types."""
    module = checked.module
    if not isinstance(raw, list) or len(raw) != len(fn.params):
        return None

    def dec(item: Any, ty: Any, depth: int = 0) -> Any:
        if depth > 8:
            return ...
        tname = ty.name
        if tname == "Int32" and not ty.args:
            return item if type(item) is int and INT32_MIN <= item <= INT32_MAX else ...
        if tname == "Bool" and not ty.args:
            return item if type(item) is bool else ...
        if tname == "String" and not ty.args:
            return item if type(item) is str and len(item) <= MAX_STRING_CHARS else ...
        if tname == "Unit" and not ty.args:
            return UNIT if isinstance(item, dict) and item == {"unit": True} else ...
        if tname == "Map" and len(ty.args) == 2:
            if not isinstance(item, dict) or set(item.keys()) != {"map"} or not isinstance(item["map"], list):
                return ...
            if len(item["map"]) > MAX_MAP_LEN:
                return ...
            pairs = {}
            for pair in item["map"]:
                if not isinstance(pair, list) or len(pair) != 2:
                    return ...
                k = dec(pair[0], ty.args[0], depth + 1)
                v = dec(pair[1], ty.args[1], depth + 1)
                if k is ... or v is ...:
                    return ...
                pairs[k] = v
            try:
                return FrozenMap.make(pairs)
            except ValueError:
                return ...
        if tname == "List" and len(ty.args) == 1:
            if not isinstance(item, dict) or set(item.keys()) != {"list"} or not isinstance(item["list"], list):
                return ...
            out = []
            for el in item["list"]:
                dv = dec(el, ty.args[0], depth + 1)
                if dv is ...:
                    return ...
                out.append(dv)
            return tuple(out)
        if tname == "Option" and len(ty.args) == 1:
            if not isinstance(item, dict) or "variant" not in item:
                return ...
            if item == {"variant": "None"}:
                return Variant("None")
            if set(item.keys()) == {"variant", "args"} and item["variant"] == "Some" and isinstance(item["args"], list) and len(item["args"]) == 1:
                dv = dec(item["args"][0], ty.args[0], depth + 1)
                return Variant("Some", (dv,)) if dv is not ... else ...
            return ...
        decl = module.types.get(tname)
        if decl is None or isinstance(decl.definition, RefinementDef):
            return ...
        defn = decl.definition
        if isinstance(defn, UnionDef):
            if not isinstance(item, dict) or "variant" not in item or type(item["variant"]) is not str:
                return ...
            vmap = {vn: va for vn, va in defn.variants}
            if item["variant"] not in vmap:
                return ...
            vargs = vmap[item["variant"]]
            if not vargs:
                return Variant(item["variant"], ()) if set(item.keys()) == {"variant"} else ...
            if set(item.keys()) != {"variant", "args"} or not isinstance(item["args"], list) or len(item["args"]) != len(vargs):
                return ...
            dargs = []
            for raw_a, aty in zip(item["args"], vargs):
                da = dec(raw_a, aty, depth + 1)
                if da is ...:
                    return ...
                dargs.append(da)
            return Variant(item["variant"], tuple(dargs))
        if isinstance(defn, RecordDef):
            if not isinstance(item, dict) or set(item.keys()) != {"record", "fields"} or item["record"] != tname:
                return ...
            fdict = item["fields"]
            if not isinstance(fdict, dict) or set(fdict.keys()) != {fn_ for fn_, _ in defn.fields}:
                return ...
            decoded_fields = {}
            for fn_, fty in defn.fields:
                dv = dec(fdict[fn_], fty, depth + 1)
                if dv is ...:
                    return ...
                decoded_fields[fn_] = dv
            return Record.make(tname, decoded_fields)
        return ...

    out = []
    for raw_arg, p in zip(raw, fn.params):
        dv = dec(raw_arg, p.type)
        if dv is ...:
            return None
        out.append(dv)
    return out


# ------------------------------------------------------------------ Independent certificate validator
class _CertReject(Exception):
    def __init__(self, reason_code: str, reason: str):
        super().__init__(reason)
        self.reason_code = reason_code
        self.reason = reason


class _IndependentVerifier:
    """Checks proof trees strictly from re-extracted AST slots, atoms, and obligations."""

    def __init__(self, model: ExtractedModel, budget: int):
        self.model = model
        self.budget = budget

    def step(self, count: int = 1) -> None:
        self.budget -= count
        if self.budget < 0:
            raise _CertReject("BUDGET_EXHAUSTED", "certificate checker work budget exhausted")

    def eval_bool(self, expr: Any, choices: dict[str, bool], depth: int = 0) -> bool | None:
        self.step()
        if depth > MAX_NESTING_DEPTH + 16:
            raise _CertReject("BUDGET_EXHAUSTED", "formula evaluation depth exceeded")
        if type(expr) is bool:
            return expr
        if isinstance(expr, AtomRef):
            return choices.get(expr.atom_id)
        if isinstance(expr, BoolExpr):
            if expr.op == "not":
                v = self.eval_bool(expr.args[0], choices, depth + 1)
                return None if v is None else (not v)
            if expr.op == "and":
                a = self.eval_bool(expr.args[0], choices, depth + 1)
                if a is False:
                    return False
                b = self.eval_bool(expr.args[1], choices, depth + 1)
                if b is False:
                    return False
                if a is True and b is True:
                    return True
                return None
            if expr.op == "or":
                a = self.eval_bool(expr.args[0], choices, depth + 1)
                if a is True:
                    return True
                b = self.eval_bool(expr.args[1], choices, depth + 1)
                if b is True:
                    return True
                if a is False and b is False:
                    return False
                return None
        raise _CertReject("PROOF_CHECK_FAILED", "unknown formula node")

    def check_neg_cycle(self, edges: Any, choices: dict[str, bool]) -> bool:
        if not isinstance(edges, list) or not edges or len(edges) > len(self.model.slots) + 1:
            return False
        start: int | None = None
        prev_right: int | None = None
        total = 0
        for edge in edges:
            self.step()
            if not isinstance(edge, list) or len(edge) != 2:
                return False
            kind, ident = edge[0], edge[1]
            if kind == "atom":
                if type(ident) is not str or ident not in choices:
                    return False
                atom = self.model.atoms.get(ident)
                if atom is None or atom.kind != "le":
                    return False
                if choices[ident]:
                    left, right, limit = atom.left, atom.right, atom.limit
                else:
                    left, right, limit = atom.right, atom.left, -atom.limit - 1
            elif kind == "domain_lo":
                if type(ident) is not int or ident not in self.model.slots:
                    return False
                spec = self.model.slots[ident]
                if spec.kind not in ("Int32", "Bool", "Enum"):
                    return False
                left, right, limit = 0, ident, -spec.lo
            elif kind == "domain_hi":
                if type(ident) is not int or ident not in self.model.slots:
                    return False
                spec = self.model.slots[ident]
                if spec.kind not in ("Int32", "Bool", "Enum"):
                    return False
                left, right, limit = ident, 0, spec.hi
            else:
                return False

            if start is None:
                start = left
            elif prev_right != left:
                return False
            prev_right = right
            total += limit
        return start is not None and start == prev_right and total < 0

    def check_str_conflict(self, atom_ids: Any, choices: dict[str, bool]) -> bool:
        if not isinstance(atom_ids, list) or len(atom_ids) != 2:
            return False
        facts = []
        slots = []
        for aid in atom_ids:
            self.step()
            if type(aid) is not str or aid not in choices:
                return False
            atom = self.model.atoms.get(aid)
            if atom is None or atom.kind != "str" or atom.str_op not in STRING_ATOMS:
                return False
            slots.append(atom.left)
            facts.append((atom.str_op, atom.literal, choices[aid]))
        return slots[0] == slots[1] and contradicts(facts[0], facts[1])

    def check_tree(self, node: Any, assumptions: tuple[Any, ...], claim: Any, choices: dict[str, bool], depth: int = 0) -> None:
        self.step()
        if depth > MAX_NESTING_DEPTH:
            raise _CertReject("BUDGET_EXHAUSTED", "certificate split depth exceeded")
        if not isinstance(node, dict):
            raise _CertReject("PROOF_CHECK_FAILED", "proof node must be an object")
        op = node.get("op")
        if op == "split":
            aid = node.get("atom")
            if type(aid) is not str or aid not in self.model.atoms or aid in choices:
                raise _CertReject("PROOF_CHECK_FAILED", f"invalid or repeated split atom '{aid}'")
            choices[aid] = True
            self.check_tree(node.get("yes"), assumptions, claim, choices, depth + 1)
            choices[aid] = False
            self.check_tree(node.get("no"), assumptions, claim, choices, depth + 1)
            del choices[aid]
            return
        if op == "close":
            kind = node.get("kind")
            if kind == "off_spine":
                if any(self.eval_bool(a, choices) is False for a in assumptions):
                    return
                raise _CertReject("PROOF_CHECK_FAILED", "off_spine leaf did not falsify any active assumption")
            if kind == "tautology":
                if self.eval_bool(claim, choices) is True:
                    return
                raise _CertReject("PROOF_CHECK_FAILED", "tautology leaf did not prove obligation claim")
            if kind == "neg_cycle":
                if self.check_neg_cycle(node.get("edges"), choices):
                    return
                raise _CertReject("PROOF_CHECK_FAILED", "neg_cycle leaf failed cycle/sum check")
            if kind == "str_conflict":
                if self.check_str_conflict(node.get("atoms"), choices):
                    return
                raise _CertReject("PROOF_CHECK_FAILED", "str_conflict leaf failed literal string contradiction check")
            raise _CertReject("PROOF_CHECK_FAILED", f"unknown close kind '{kind}'")
        raise _CertReject("PROOF_CHECK_FAILED", f"unknown proof node op '{op}'")


def verify_proof_bundle(
    bundle: Any,
    candidate_source: str,
    candidate_entry: str,
    *,
    expected_engine_version: str = PROOF_ENGINE_VERSION,
    require_non_vacuous: bool = False,
    budget: int = DEFAULT_BUDGET,
    raw_proof_bytes: int | None = None,
) -> ProofCheckResult:
    """Independently verify a `vectocheck-proof/1` bundle against exact candidate source and entry."""
    if raw_proof_bytes is not None and (type(raw_proof_bytes) is not int or raw_proof_bytes > MAX_PROOF_FILE_BYTES):
        return ProofCheckResult(
            False, "BUDGET_EXHAUSTED",
            f"proof file exceeds raw read limit ({MAX_PROOF_FILE_BYTES} bytes)",
        )
    if not isinstance(bundle, dict):
        return ProofCheckResult(False, "MALFORMED_PROOF", "proof bundle must be a JSON object")
    if type(candidate_source) is not str or type(candidate_entry) is not str:
        return ProofCheckResult(False, "BAD_CANDIDATE", "candidate source and entry must be strings")
    if type(budget) is not int or not (0 < budget <= MAX_BUDGET):
        return ProofCheckResult(False, "BUDGET_EXHAUSTED", "invalid checker budget")

    try:
        serialized = json.dumps(bundle, separators=(",", ":"), ensure_ascii=False)
    except (TypeError, ValueError, RecursionError):
        return ProofCheckResult(False, "MALFORMED_PROOF", "proof bundle is not JSON serializable")
    if len(serialized.encode("utf-8")) > MAX_PROOF_BYTES:
        return ProofCheckResult(False, "BUDGET_EXHAUSTED", f"proof bundle exceeds {MAX_PROOF_BYTES} bytes")

    if bundle.get("schema") != PROOF_SCHEMA:
        return ProofCheckResult(
            False, "SCHEMA_MISMATCH",
            f"unsupported proof schema {bundle.get('schema')!r}; expected {PROOF_SCHEMA!r}",
        )
    if bundle.get("engine_version") != expected_engine_version:
        return ProofCheckResult(
            False, "VERSION_MISMATCH",
            f"proof engine_version {bundle.get('engine_version')!r} does not match expected {expected_engine_version!r}",
        )
    if bundle.get("scope") != PROOF_SCOPE:
        return ProofCheckResult(
            False, "SCOPE_MISMATCH",
            f"proof scope {bundle.get('scope')!r} does not match {PROOF_SCOPE!r}",
        )

    b_source = bundle.get("source")
    b_entry = bundle.get("entry")
    if type(b_source) is not str or type(b_entry) is not str:
        return ProofCheckResult(False, "MALFORMED_PROOF", "proof bundle missing source or entry string")
    if b_source != candidate_source:
        return ProofCheckResult(
            False, "SOURCE_MISMATCH",
            "proof bundle source does not match candidate AIR bytes exactly",
        )
    if b_entry != candidate_entry:
        return ProofCheckResult(
            False, "ENTRY_MISMATCH",
            f"proof bundle entry {b_entry!r} does not match candidate entry {candidate_entry!r}",
        )
    expected_sha = _sha256_text(b_source)
    if bundle.get("source_sha256") != expected_sha:
        return ProofCheckResult(
            False, "SOURCE_HASH_MISMATCH",
            "proof bundle source_sha256 does not match exact source bytes",
        )

    try:
        model = extract_obligations(b_source, b_entry, budget=budget)
    except ExtractionError as exc:
        return ProofCheckResult(False, exc.reason_code, exc.reason)

    cert = bundle.get("certificate")
    if not isinstance(cert, dict):
        return ProofCheckResult(False, "MALFORMED_PROOF", "proof bundle missing `certificate` map")

    expected_keys = {ob.key for ob in model.obligations}
    cert_keys = set(cert.keys())
    if cert_keys != expected_keys:
        missing = sorted(expected_keys - cert_keys)
        extra = sorted(cert_keys - expected_keys)
        if missing:
            return ProofCheckResult(False, "PROOF_CHECK_FAILED", f"missing proof obligation(s): {missing[0]}")
        return ProofCheckResult(False, "PROOF_CHECK_FAILED", f"unexpected proof obligation(s): {extra[0]}")

    verifier = _IndependentVerifier(model, model.budget_remaining)
    try:
        for ob in model.obligations:
            verifier.step()
            verifier.check_tree(cert[ob.key], ob.assumptions, ob.claim, {})
    except _CertReject as exc:
        return ProofCheckResult(False, exc.reason_code, exc.reason)

    elig = bundle.get("eligibility")
    activation_eligible = False
    raw_witness = None
    if elig == "witnessed":
        raw_witness = bundle.get("admitted_witness")
        decoded = decode_witness_args(model.checked, model.fn, raw_witness)
        if decoded is None:
            return ProofCheckResult(False, "INVALID_WITNESS", "admitted_witness failed strict type validation")
        replay = _Replay(model.checked)
        res = replay.call(model.entry, decoded)
        if replay.clause is not None or not isinstance(res, Variant) or res.name != "Ok":
            return ProofCheckResult(
                False,
                "WITNESS_REPLAY_FAILED",
                f"admitted_witness did not reach a normal Ok result in AIR interpreter (got {res})",
            )
        activation_eligible = True
    elif elig == "proved_empty":
        empty_tree = bundle.get("empty_entry")
        if empty_tree is None:
            return ProofCheckResult(False, "PROOF_CHECK_FAILED", "proved_empty proof missing `empty_entry` certificate")
        try:
            verifier.check_tree(empty_tree, model.entry_assumptions, False, {})
        except _CertReject as exc:
            return ProofCheckResult(False, exc.reason_code, f"empty_entry check failed: {exc.reason}")
        activation_eligible = False
        if require_non_vacuous:
            return ProofCheckResult(
                False,
                "VACUOUS_POLICY",
                "policy preconditions are contradictory (vacuous); no admitted input reaches a normal result",
            )
    else:
        return ProofCheckResult(False, "INVALID_ELIGIBILITY", f"unsupported proof eligibility {elig!r}")

    snap = CheckedProofSnapshot(
        source=b_source,
        entry=b_entry,
        source_sha256=expected_sha,
        module_name=model.module_name,
        module_version=model.module_version,
        schema=PROOF_SCHEMA,
        engine_version=expected_engine_version,
        scope=PROOF_SCOPE,
        eligibility=elig,
        activation_eligible=activation_eligible,
        obligation_count=len(model.obligations),
        admitted_witness=raw_witness,
    )
    return ProofCheckResult(True, "PROOF_ACCEPTED", "independent proof bundle verified", snap)
