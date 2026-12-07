"""Converts between JSON and VectoCheck runtime values, guided by declared types.

JSON shapes (documented for users and for the model):
  Int32 -> integer (booleans rejected)     Bool -> true/false      String -> string
  Unit -> null                             List[T] -> array
  Map[String, T] -> object (other key types: array of [key, value] pairs)
  Option[T] -> null for None, the plain value for Some
  Result[T, E] -> {"ok": value} or {"err": value}
  Record -> object with exactly the declared fields
  Union -> {"tag": "Variant", "args": [...]}; a variant without arguments may be the bare string "Variant"
  Refinement (e.g. `Int32 where ...`) -> its base type; the predicate is checked by the interpreter
  Json -> any JSON value as is (objects, arrays, strings, numbers, true/false, null); a whole number that
          fits Int32 becomes JInt, any other number JNum with its text
"""
from __future__ import annotations

from typing import Any

from .air import INT32_MAX, INT32_MIN, UNIT, FrozenMap, Record, Variant

MAX_DEPTH = 32
JSON_CTORS = ("JNull", "JBool", "JInt", "JNum", "JStr", "JList", "JObj")


class ValueError_(Exception):
    """Raised for JSON that does not fit the declared type."""


def _kind(defn: Any) -> str:
    if hasattr(defn, "variants"):
        return "union"
    if hasattr(defn, "fields"):
        return "record"
    if hasattr(defn, "base"):
        return "refinement"
    return "unknown"


def json_value(v: Any, path: str = "value", depth: int = 0) -> Variant:
    """Any decoded JSON value -> a Json runtime value (JNull ... JObj)."""
    if depth > 16:
        raise ValueError_(f"{path}: Json nests more than 16 arrays/objects")
    if v is None:
        return Variant("JNull")
    if isinstance(v, bool):
        return Variant("JBool", (v,))
    if isinstance(v, int):
        return Variant("JInt", (v,)) if INT32_MIN <= v <= INT32_MAX else Variant("JNum", (str(v),))
    if isinstance(v, float):
        return Variant("JNum", (repr(v),))
    if isinstance(v, str):
        return Variant("JStr", (v,))
    if isinstance(v, list):
        return Variant("JList", (tuple(json_value(x, f"{path}[{i}]", depth + 1) for i, x in enumerate(v)),))
    if isinstance(v, dict):
        return Variant("JObj", (FrozenMap.make({str(k): json_value(x, f"{path}.{k}", depth + 1) for k, x in v.items()}),))
    raise ValueError_(f"{path}: not a JSON value")


def json_plain(v: Variant, depth: int = 0) -> Any:
    """A Json runtime value -> plain JSON."""
    if depth > MAX_DEPTH or not isinstance(v, Variant):
        return "<too deep>"
    a = v.args[0] if v.args else None
    if v.name == "JNull":
        return None
    if v.name in ("JBool", "JInt", "JStr"):
        return a
    if v.name == "JNum":
        try:
            f = float(a)
            return int(f) if f.is_integer() and "e" not in a.lower() and "." not in a else f
        except (TypeError, ValueError):
            return a
    if v.name == "JList":
        return [json_plain(x, depth + 1) for x in a]
    if v.name == "JObj":
        return {k: json_plain(x, depth + 1) for k, x in a.items}
    return "<not json>"


def from_json(v: Any, t: Any, module: Any, path: str = "value", depth: int = 0) -> Any:
    if depth > MAX_DEPTH:
        raise ValueError_(f"{path}: nested too deeply")
    n = t.name
    if n == "Json":
        return json_value(v, path)
    if n == "Int32":
        if type(v) is not int or not (INT32_MIN <= v <= INT32_MAX):
            raise ValueError_(f"{path}: expected Int32, got {json_type(v)}")
        return v
    if n == "Bool":
        if type(v) is not bool:
            raise ValueError_(f"{path}: expected Bool, got {json_type(v)}")
        return v
    if n == "String":
        if type(v) is not str:
            raise ValueError_(f"{path}: expected String, got {json_type(v)}")
        return v
    if n == "Unit":
        if v is not None:
            raise ValueError_(f"{path}: expected null (Unit)")
        return UNIT
    if n == "List":
        if not isinstance(v, list):
            raise ValueError_(f"{path}: expected array, got {json_type(v)}")
        return tuple(from_json(x, t.args[0], module, f"{path}[{i}]", depth + 1) for i, x in enumerate(v))
    if n == "Map":
        if isinstance(v, dict):
            if t.args[0].name != "String":
                raise ValueError_(f"{path}: object keys are strings; use [[key, value], ...] for {t}")
            pairs = list(v.items())
        elif isinstance(v, list) and all(isinstance(p, list) and len(p) == 2 for p in v):
            pairs = [(p[0], p[1]) for p in v]
        else:
            raise ValueError_(f"{path}: expected object for {t}")
        out = {}
        for k, x in pairs:
            ak = from_json(k, t.args[0], module, f"{path} key", depth + 1)
            out[ak] = from_json(x, t.args[1], module, f"{path}[{k!r}]", depth + 1)
        return FrozenMap.make(out)
    if n == "Option":
        if v is None:
            return Variant("None")
        return Variant("Some", (from_json(v, t.args[0], module, path, depth + 1),))
    if n == "Result":
        if isinstance(v, dict) and set(v) == {"ok"}:
            return Variant("Ok", (from_json(v["ok"], t.args[0], module, f"{path}.ok", depth + 1),))
        if isinstance(v, dict) and set(v) == {"err"}:
            return Variant("Err", (from_json(v["err"], t.args[1], module, f"{path}.err", depth + 1),))
        raise ValueError_(f'{path}: expected {{"ok": ...}} or {{"err": ...}} for {t}')
    td = module.types.get(n)
    if td is None:
        raise ValueError_(f"{path}: unknown type '{n}'")
    d = td.definition
    k = _kind(d)
    if k == "refinement":
        return from_json(v, d.base, module, path, depth + 1)
    if k == "record":
        if not isinstance(v, dict):
            raise ValueError_(f"{path}: expected object for record {n}")
        want = [f for f, _ in d.fields]
        if set(v) != set(want):
            missing = sorted(set(want) - set(v))
            extra = sorted(set(v) - set(want))
            raise ValueError_(f"{path}: record {n} fields mismatch (missing={missing}, extra={extra})")
        return Record.make(n, {f: from_json(v[f], ft, module, f"{path}.{f}", depth + 1) for f, ft in d.fields})
    if k == "union":
        if isinstance(v, str):
            tag, args = v, []
        elif isinstance(v, dict) and "tag" in v and set(v) <= {"tag", "args"}:
            tag, args = v["tag"], v.get("args", [])
        else:
            raise ValueError_(f'{path}: expected {{"tag": ..., "args": [...]}} for union {n}')
        for vname, vargs in d.variants:
            if vname == tag:
                if not isinstance(args, list) or len(args) != len(vargs):
                    raise ValueError_(f"{path}: {n}.{tag} takes {len(vargs)} argument(s)")
                return Variant(tag, tuple(from_json(a, at, module, f"{path}.{tag}[{i}]", depth + 1)
                                          for i, (a, at) in enumerate(zip(args, vargs))))
        raise ValueError_(f"{path}: '{tag}' is not a variant of {n}")
    raise ValueError_(f"{path}: cannot convert type '{n}'")


def to_json(v: Any, t: Any, module: Any, depth: int = 0) -> Any:
    """Best-effort typed rendering; falls back to an untyped rendering if the type is unknown."""
    if depth > MAX_DEPTH:
        return "<too deep>"
    n = t.name if t is not None else None
    if isinstance(v, Variant) and v.name in JSON_CTORS:
        return json_plain(v, depth)
    if n == "Option" and isinstance(v, Variant):
        return None if v.name == "None" else to_json(v.args[0], t.args[0], module, depth + 1)
    if n == "Result" and isinstance(v, Variant) and v.name in ("Ok", "Err"):
        idx = 0 if v.name == "Ok" else 1
        return {v.name.lower(): to_json(v.args[0], t.args[idx], module, depth + 1)}
    if n == "List" and isinstance(v, tuple):
        return [to_json(x, t.args[0], module, depth + 1) for x in v]
    if n == "Map" and isinstance(v, FrozenMap):
        if t.args[0].name == "String":
            return {k: to_json(x, t.args[1], module, depth + 1) for k, x in v.items}
        return [[to_json(k, t.args[0], module, depth + 1), to_json(x, t.args[1], module, depth + 1)] for k, x in v.items]
    if n is not None and module is not None and n in module.types:
        d = module.types[n].definition
        k = _kind(d)
        if k == "refinement":
            return to_json(v, d.base, module, depth + 1)
        if k == "record" and isinstance(v, Record):
            ft = dict(d.fields)
            return {f: to_json(x, ft.get(f), module, depth + 1) for f, x in v.fields}
        if k == "union" and isinstance(v, Variant):
            vt = dict(d.variants).get(v.name, ())
            if not v.args:
                return v.name
            return {"tag": v.name, "args": [to_json(a, vt[i] if i < len(vt) else None, module, depth + 1)
                                            for i, a in enumerate(v.args)]}
    return plain(v, depth)


def plain(v: Any, depth: int = 0) -> Any:
    """Untyped rendering used for audit records and fallbacks."""
    if depth > MAX_DEPTH:
        return "<too deep>"
    if v is UNIT:
        return None
    if isinstance(v, (bool, int, str)) or v is None:
        return v
    if isinstance(v, tuple):
        return [plain(x, depth + 1) for x in v]
    if isinstance(v, FrozenMap):
        return [[plain(k, depth + 1), plain(x, depth + 1)] for k, x in v.items]
    if isinstance(v, Record):
        return {k: plain(x, depth + 1) for k, x in v.fields}
    if isinstance(v, Variant):
        if v.name in JSON_CTORS:
            return json_plain(v, depth)
        if v.name in ("Ok", "Err") and len(v.args) == 1:
            return {v.name.lower(): plain(v.args[0], depth + 1)}
        if v.name == "None" and not v.args:
            return None
        if v.name == "Some" and len(v.args) == 1:
            return plain(v.args[0], depth + 1)
        return v.name if not v.args else {"tag": v.name, "args": [plain(a, depth + 1) for a in v.args]}
    return repr(v)


def json_type(v: Any) -> str:
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "boolean"
    if isinstance(v, int):
        return "integer"
    if isinstance(v, float):
        return "number"
    if isinstance(v, str):
        return "string"
    if isinstance(v, list):
        return "array"
    if isinstance(v, dict):
        return "object"
    return type(v).__name__


def bind_args(fn: Any, args: Any, module: Any) -> list[Any]:
    """Accepts positional (array) or named (object) JSON arguments for fn."""
    params = list(fn.params)
    if isinstance(args, dict):
        names = [p.name for p in params]
        if set(args) != set(names):
            raise ValueError_(f"'{fn.name}' takes arguments {names}, got {sorted(args)}")
        vals = [args[p] for p in names]
    elif isinstance(args, list):
        if len(args) != len(params):
            raise ValueError_(f"'{fn.name}' takes {len(params)} argument(s), got {len(args)}")
        vals = args
    else:
        raise ValueError_("arguments must be a JSON array or object")
    return [from_json(v, p.type, module, p.name) for v, p in zip(vals, params)]
