"""
Python-vs-Rust *runtime* differential fuzzer (`fuzz/runtime_differential_fuzzer.py`)

The Rust interpreter (`verifiers/rust/src/runtime.rs`, also compiled to WebAssembly) must give
exactly the answer the Python interpreter (`runtimes/python/vectocheck_runtime/lang/interpreter.py`)
gives. "Exactly" means, for every sample:

  * the same result value, including the text of every Err (RequiresViolated, Int32 overflow,
    HostContractViolation, fuel exhausted, ...);
  * the same capability calls, in the same order, with the same arguments;
  * fuel exhaustion at the same point, because samples run with small random fuel budgets.

Samples come from two places:
  1. Real contracts (the canonical harness, every valid fixture, every VectoCheck example)
     called with type-directed random arguments, some deliberately out of range or ill typed,
     and scripted host answers, some deliberately wrong or faulting.
  2. Randomly generated programs (arithmetic, strings, lists, records, unions, refinements,
     match, `?`, requires/ensures, capability calls), kept when the checker accepts them. The
     checker has no static expression typing, so many of them fault at run time, which tests
     that every fault message matches.

Usage: python3 runtime_differential_fuzzer.py <engine command> [programs] [seed]

The engine command speaks vectocheck-run's JSON-lines protocol on stdin/stdout. CI runs it three
times: the native binary (`verifiers/rust/target/debug/vectocheck-run`), the WebAssembly build in
Node (`"node runtimes/engine/js/conformance.mjs runtimes/engine/dist/vectocheck_engine.wasm"`)
and the native shared library through ctypes (`"python3 -m vectocheck_engine.conformance"`).
"""
from __future__ import annotations
import json
import os
import random
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Any

from vectocheck_py.checker import load_air
from vectocheck_py.errors import AirError
from vectocheck_py.parser import RecordDef, RefinementDef, TypeRef, UnionDef
from vectocheck_runtime.lang.interpreter import DEFAULT_FUEL, UNIT, FrozenMap, Interpreter, Record, Variant

ROOT = Path(__file__).resolve().parents[3]
INT32_MIN, INT32_MAX = -(2**31), 2**31 - 1


# ------------------------------------------------------------------ value <-> JSON (vectocheck-value/1)
def to_json(v: Any) -> Any:
    if v is UNIT:
        return None
    if type(v) is bool or type(v) is int or type(v) is str:
        return v
    if isinstance(v, tuple):
        return [to_json(x) for x in v]
    if isinstance(v, Variant):
        return {"$variant": v.name, "args": [to_json(a) for a in v.args]}
    if isinstance(v, Record):
        return {"$record": v.type_name, "fields": {k: to_json(x) for k, x in v.fields}}
    if isinstance(v, FrozenMap):
        return {"$map": [[to_json(k), to_json(x)] for k, x in v.items]}
    raise TypeError(f"cannot encode {type(v).__name__}")


class HostFault(Exception):
    pass


class ScriptedHost:
    """Python twin of vectocheck-run's scripted host."""

    def __init__(self, script: dict[str, list[dict]]):
        self.script = {k: list(v) for k, v in script.items()}
        self.pos = {k: 0 for k in script}
        self.calls: list[list] = []

    def binding(self, cap: str):
        def call(*args):
            self.calls.append([cap, [to_json(a) for a in args]])
            items = self.script.get(cap, [])
            i = self.pos.get(cap, 0)
            if i >= len(items):
                raise HostFault("no scripted response")
            self.pos[cap] = i + 1
            r = items[i]
            if "fault" in r:
                raise HostFault(r["fault"])
            return r["py"]
        return call


# ------------------------------------------------------------------ type-directed values
STRINGS = ["", "a", "ab", " x ", "HeLLo World", "-12", "007", "42", "2147483647", "2147483648", "-2147483648",
           "+5", "1 2", "é", "été", "😀x", "a,b,c", "\t tabbed\n", "travel", "meals", "ok", "kb.write",
           "x" * 40, "ÄÖÜ", "MiXeD123", "getAndSendAll", "list_and_delete", "HTTPServer2", '{"a": 1, "b": [true, null]}',
           '[1, 2.5, "x", {"k": "v"}]', '{"a": 1, "a": 2}', '{"e": {"t": [{"m": "x@y"}]}}', "[[[[[[[[[[[[[[[[[1]]]]]]]]]]]]]]]]]",
           '"\\ud83d\\ude00"', '"\\udc00"', "-0", "1e5", "[1,]", "", "0", "-", "--1", "\u00a0nbsp\u2003", "\u3000wide\u3000", "\x0bvt\x0c", "straße", "İı", "ǅ"]
INTS = [0, 1, -1, 2, 3, 5, -5, 7, 10, 19, 20, 21, 100, 500, 501, 1000, 100000, 100001, -100,
        INT32_MAX, INT32_MIN, INT32_MAX - 1, INT32_MIN + 1, 46341, -46341, 65536]


def gen_value(rng: random.Random, t: TypeRef, types: dict, depth: int = 0, wild: float = 0.04) -> Any:
    if rng.random() < (wild if depth == 0 else wild / 4):      # occasionally the wrong shape altogether
        return rng.choice([0, "", True, UNIT, (), Variant("Ok", (1,)), 2**31, -(2**31) - 1, Variant("Nope")])
    n = t.name
    if n == "Json":
        return gen_json(rng, depth)
    if n == "Int32":
        return rng.choice(INTS) if rng.random() < 0.7 else rng.randint(-3000, 3000)
    if n == "Bool":
        return rng.random() < 0.5
    if n == "String":
        return rng.choice(STRINGS) if rng.random() < 0.8 else "".join(rng.choice("abcXYZ019 -_.,é") for _ in range(rng.randint(0, 12)))
    if n == "Unit":
        return UNIT
    if depth > 4:
        if n == "List":
            return ()
        if n == "Option":
            return Variant("None")
    if n == "List":
        return tuple(gen_value(rng, t.args[0], types, depth + 1, wild) for _ in range(rng.choice([0, 0, 1, 2, 3, 5])))
    if n == "Map":
        d = {}
        for _ in range(rng.choice([0, 1, 2, 3])):
            d[gen_value(rng, t.args[0], types, depth + 1, 0.0)] = gen_value(rng, t.args[1], types, depth + 1, wild)
        try:
            return FrozenMap.make(d)
        except TypeError:
            return FrozenMap.make({})
    if n == "Option":
        return Variant("None") if rng.random() < 0.3 else Variant("Some", (gen_value(rng, t.args[0], types, depth + 1, wild),))
    if n == "Result":
        if rng.random() < 0.7:
            return Variant("Ok", (gen_value(rng, t.args[0], types, depth + 1, wild),))
        return Variant("Err", (gen_value(rng, t.args[1], types, depth + 1, wild),))
    td = types.get(n)
    if td is None:
        return UNIT
    d = td.definition
    if isinstance(d, RefinementDef):
        if d.base.name == "Int32" and rng.random() < 0.6:
            return rng.randint(-6, 21)            # near the usual refinement bounds
        if d.base.name == "String" and rng.random() < 0.6:
            return rng.choice(["", "a", "short", "exactly8", "ninechars", "é"])
        return gen_value(rng, d.base, types, depth + 1, wild)
    if isinstance(d, RecordDef):
        fields = {f: gen_value(rng, ft, types, depth + 1, wild) for f, ft in d.fields}
        if rng.random() < 0.03 and fields:
            fields.pop(next(iter(fields)))
        return Record.make(n, fields)
    assert isinstance(d, UnionDef)
    vname, vargs = rng.choice(d.variants)
    return Variant(vname, tuple(gen_value(rng, a, types, depth + 1, wild) for a in vargs))


def gen_json(rng: random.Random, depth: int = 0) -> Variant:
    k = rng.randrange(7 if depth < 3 else 5)
    if k == 0:
        return Variant("JNull")
    if k == 1:
        return Variant("JBool", (rng.random() < 0.5,))
    if k == 2:
        return Variant("JInt", (rng.choice(INTS),))
    if k == 3:
        return Variant("JNum", (rng.choice(["1.5", "-0.0", "1e9", "2147483648"]),))
    if k == 4:
        return Variant("JStr", (rng.choice(STRINGS),))
    if k == 5:
        return Variant("JList", (tuple(gen_json(rng, depth + 1) for _ in range(rng.choice([0, 1, 2, 3]))),))
    keys = rng.sample(["a", "b", "e", "0", "x y", "é"], rng.choice([0, 1, 2, 3]))
    return Variant("JObj", (FrozenMap.make({key: gen_json(rng, depth + 1) for key in keys}),))


def gen_script(rng: random.Random, module) -> dict[str, list[dict]]:
    script: dict[str, list[dict]] = {}
    for name, cap in module.caps.items():
        items = []
        for _ in range(rng.choice([0, 1, 2, 3, 4, 6])):
            r = rng.random()
            if r < 0.08:
                items.append({"fault": rng.choice(["boom", "disk full", "x" * 300, "é"])})
            else:
                py = gen_value(rng, cap.ret, module.types, 0, wild=0.06)
                items.append({"py": py, "value": to_json(py)})
        script[name] = items
    return script


# ------------------------------------------------------------------ random programs
PRELUDE = """module fuzz.gen version "0.0.1"

cap io.get : (String) -> Result[Int32, String]
cap io.put : (Int32) -> Result[Unit, String]
cap io.ask : (String, Int32) -> Result[Bool, String]

type Small = Int32 where self >= -5 and self <= 5
type Name = String where len(self) <= 8
type Pt = Record { a: Int32, s: String }
type Shape = Union { Dot, Num(Int32), Pair(String, Int32) }

const STEMS: List[String] = ["send", "get", "", "XMLHttp", "a_b", "getAndSendAll"]
const LIMIT: Int32 = -7
const NUMS: List[Int32] = [0, 2147483647, -5]
const NEST: List[List[String]] = [["a"], []]
"""
# Constants are visible everywhere, by type, like variables that are always in scope.
CONSTS = {"STEMS": "List[String]", "LIMIT": "Int32", "NUMS": "List[Int32]"}

TYPES = ["Int32", "Bool", "String", "List[Int32]", "List[String]", "Option[Int32]", "Pt", "Shape", "Small", "Name",
         "Map[String, Int32]", "Result[Int32, String]", "Json"]
LET_TYPES = TYPES[:8] + ["Json"]


class ProgGen:
    def __init__(self, rng: random.Random):
        self.rng = rng
        self.n = 0
        self.fns: list[tuple[str, list[str], str, bool]] = []   # name, param types, ret inner, effectful

    def fresh(self) -> str:
        self.n += 1
        return f"v{self.n}"

    def vars_of(self, env: dict[str, str], t: str) -> list[str]:
        return [k for k, v in {**CONSTS, **env}.items()
                if v == t or (t == "Int32" and v == "Small") or (t == "String" and v == "Name")]

    def lit(self, t: str) -> str:
        r = self.rng
        if t in ("Int32", "Small"):
            return str(r.choice([0, 1, 2, 3, 5, 7, 10, 100, 46341, 65536, 2147483647]))
        if t == "Bool":
            return r.choice(["true", "false"])
        if t in ("String", "Name"):
            return json.dumps(r.choice(["", "a", "Hi", " pad ", "12", "-7", "x,y", "é", "abc", "2147483648", "\u00a0z ", "straße",
                                        "a.b", "e.t.0.m", "getAndSendAll", "HTTPServer2", "XMLHttpRequest", "x_y", ".", '{"a": [1, {"b": "c"}]}', "[1, 2]"]),
                              ensure_ascii=False)
        return "()"

    def base(self, t: str):
        if t in ("Int32", "Small", "Bool", "String", "Name"):
            return self.lit(t)
        return {"List[Int32]": "[]", "List[String]": "[]", "Option[Int32]": "None", "Shape": "Dot",
                "Pt": 'Pt { a: 0, s: "" }', "Result[Int32, String]": "Ok(0)", "Json": "JNull"}.get(t)

    def lam(self, op: str, seq_t: str, body_t: str, env: dict[str, str], d: int) -> str:
        """A v0.4 list op. The body is pure (no caps, no `?`, no helper calls), as the checker requires."""
        x = self.fresh()
        inner = seq_t[5:-1]
        seq = self.expr(seq_t, env, d - 1, False, True)
        body = self.expr(body_t, {**env, x: inner}, d - 1, False, True)
        return f"{op}({seq}, {x} => {body})"

    def expr(self, t: str, env: dict[str, str], d: int, eff: bool, in_contract: bool = False) -> str:
        r = self.rng
        vs = self.vars_of(env, t)
        if t == "Map[String, Int32]":
            return r.choice(vs) if vs else "()"
        if d <= 0 or r.random() < 0.25:
            if vs and (d <= 0 or r.random() < 0.7):
                return r.choice(vs)
            base = self.base(t)
            if base is not None and (d <= 0 or t in ("Int32", "Small", "Bool", "String", "Name")):
                return base
        if d <= 0:
            return "()"
        e = lambda tt: self.expr(tt, env, d - 1, eff, in_contract)
        if t in ("Int32", "Small"):
            opts = [
                lambda: f"({e('Int32')} {r.choice(['+', '-', '*'])} {e('Int32')})",
                lambda: f"(- {e('Int32')})",
                lambda: f"len({e(r.choice(['String', 'List[Int32]', 'List[String]']))})",
                lambda: f"{e('Pt')}.a" if self.vars_of(env, 'Pt') else e('Int32'),
                lambda: f"match {e('Option[Int32]')} {{ Some(q{d}) => q{d}, None => {e('Int32')} }}",
                lambda: f"match {e('Shape')} {{ Dot => 0, Num(n{d}) => n{d}, Pair(_, m{d}) => m{d} }}",
                lambda: (f"get_or({r.choice(self.vars_of(env, 'Map[String, Int32]'))}, {e('String')}, {e('Int32')})"
                         if self.vars_of(env, 'Map[String, Int32]') else e('Int32')),
                lambda: f"match {e('Int32')} {{ 0 => 1, 1 => 0, w{d} => w{d} }}",
                lambda: f"index_of({e('String')}, {e('String')})",
                lambda: f"len(split({e('String')}, {e('String')}))",
                lambda: f"len(replace({e('String')}, {e('String')}, {e('String')}))",
                lambda: f"len(words({e('String')}))",
                lambda: f"len(words_plain({e('String')}))",
                lambda: f"len(NEST)",
                lambda: f"len({self.lam(r.choice(['map', 'filter']), 'List[Int32]', r.choice(['Int32', 'Bool']), env, d)})",
                lambda: f"match json_int({e('Json')}) {{ Some(j{d}) => j{d}, None => {e('Int32')} }}",
                lambda: f"len(json_{r.choice(['list', 'keys'])}({e('Json')}))",
            ]
            if not in_contract:
                opts += [lambda: f"(div({e('Int32')}, {e('Int32')}) ?)", lambda: f"(mod({e('Int32')}, {e('Int32')}) ?)",
                         lambda: f"(parse_int({e('String')}) ?)", lambda: f"({self.call_helper(env, d, eff, 'Int32')} ?)"]
                if eff:
                    opts.append(lambda: f"(io.get({e('String')}) ?)")
            return r.choice(opts)()
        if t == "Bool":
            cmp_types = [tt for tt in TYPES if tt != "Map[String, Int32]" or self.vars_of(env, tt)]
            opts = [
                lambda: f"({e('Int32')} {r.choice(['<', '<=', '>', '>=', '==', '!='])} {e('Int32')})",
                lambda: f"({e('Bool')} {r.choice(['and', 'or'])} {e('Bool')})",
                lambda: f"(not {e('Bool')})",
                lambda: f"contains({e('List[Int32]')}, {e('Int32')})",
                lambda: f"contains({e('String')}, {e('String')})",
                lambda: f"{r.choice(['starts_with', 'ends_with'])}({e('String')}, {e('String')})",
                lambda: (lambda tt: f"({e(tt)} {r.choice(['==', '!='])} {e(tt)})")(r.choice(cmp_types)),
                lambda: self.lam(r.choice(["all", "any"]), r.choice(["List[Int32]", "List[String]"]), "Bool", env, d),
                lambda: f"match json_bool({e('Json')}) {{ Some(b{d}) => b{d}, None => {e('Bool')} }}",
                lambda: (lambda vs2: f"({r.choice(vs2)} == {r.choice(vs2)})" if vs2 else "true")(
                    self.vars_of(env, 'Pt')) if self.vars_of(env, 'Pt') else (
                        lambda vs2: f"({r.choice(vs2)} == {r.choice(vs2)})" if vs2 else "true")(
                    self.vars_of(env, 'Map[String, Int32]')),
            ]
            if eff and not in_contract:
                opts.append(lambda: f"(io.ask({e('String')}, {e('Int32')}) ?)")
            return r.choice(opts)()
        if t in ("String", "Name"):
            return r.choice([
                lambda: f"concat({e('String')}, {e('String')})",
                lambda: f"{r.choice(['lower', 'upper', 'trim'])}({e('String')})",
                lambda: f"clip({e('String')}, {e('Int32')})",
                lambda: f"int_to_string({e('Int32')})",
                lambda: f"join({e('List[String]')}, {e('String')})",
                lambda: f"sha256({e('String')})",
                lambda: f"{e('Pt')}.s" if self.vars_of(env, 'Pt') else e('String'),
                lambda: f"replace({e('String')}, {e('String')}, {e('String')})",
                lambda: f"join({r.choice(['words(' + e('String') + ')', 'words_plain(' + e('String') + ')', 'split(' + e('String') + ', ' + e('String') + ')'])}, {e('String')})",
                lambda: f"match json_str({e('Json')}) {{ Some(s{d}) => s{d}, None => {e('String')} }}",
                lambda: f"{e('Pt')}.s" if r.random() < 0.3 else f"Pt {{ a: {e('Int32')}, s: {e('String')} }}.s",
            ])()
        if t.startswith("List["):
            inner = t[5:-1]
            return r.choice([
                lambda: "[" + ", ".join(e(inner) for _ in range(r.randint(0, 3))) + "]",
                lambda: f"append({e(t)}, {e(inner)})",
                lambda: f"concat({e(t)}, {e(t)})",
                lambda: f"take_last({e(t)}, {e('Int32')})",
                lambda: self.lam("filter", t, "Bool", env, d),
                lambda: self.lam("map", r.choice(["List[Int32]", "List[String]"]), inner, env, d),
                lambda: f"split({e('String')}, {e('String')})" if inner == "String" else e(t),
            ])()
        if t == "Option[Int32]":
            return r.choice([lambda: f"Some({e('Int32')})", lambda: "None"])()
        if t == "Pt":
            if vs:
                fld = r.choice(['a', 's'])
                ft = 'Int32' if fld == 'a' else 'String'
                return f"{r.choice(vs)} with {{ {fld}: {e(ft)} }}"
            return f"Pt {{ a: {e('Int32')}, s: {e('String')} }}"
        if t == "Shape":
            return r.choice([lambda: "Dot", lambda: f"Num({e('Int32')})", lambda: f"Pair({e('String')}, {e('Int32')})"])()
        if t == "Result[Int32, String]":
            return r.choice([lambda: f"Ok({e('Int32')})", lambda: f"Err({e('String')})", lambda: f"div({e('Int32')}, {e('Int32')})"])()
        if t == "Json":
            opts = [
                lambda: "JNull",
                lambda: f"JInt({e('Int32')})", lambda: f"JStr({e('String')})", lambda: f"JBool({e('Bool')})",
                lambda: "JList([" + ", ".join(e("Json") for _ in range(r.randint(0, 2))) + "])",
                lambda: f"json_get({e('Json')}, {e('String')})",
                lambda: f"json_at({e('Json')}, {e('Int32')})",
                lambda: f"json_path({e('Json')}, {e('String')})",
            ]
            if not in_contract:
                opts.append(lambda: f"(json_parse({e('String')}) ?)")
                opts.append(lambda: f"match json_parse({e('String')}) {{ Ok(p{d}) => p{d}, Err(m{d}) => JStr(m{d}) }}")
            return r.choice(opts)()
        return vs[0] if vs else "()"

    def call_helper(self, env, d, eff, want_t: str = "Int32") -> str:
        def compat(rt: str) -> bool:
            return rt == want_t or {rt, want_t} <= {"Int32", "Small"} or {rt, want_t} <= {"String", "Name"}
        cands = [f for f in self.fns if (eff or not f[3]) and compat(f[2])]
        if not cands:
            return f"parse_int({self.expr('String', env, d - 1, eff)})"
        name, ptypes, _ret, _e = self.rng.choice(cands)
        return f"{name}(" + ", ".join(self.expr(p, env, d - 1, eff) for p in ptypes) + ")"

    def body(self, env: dict[str, str], ret: str, eff: bool, depth: int, indent: str) -> list[str]:
        r = self.rng
        lines: list[str] = []
        env = dict(env)
        for _ in range(r.randint(0, 3)):
            t = r.choice(LET_TYPES)
            v = self.fresh()
            lines.append(f"{indent}let {v} = {self.expr(t, env, 3, eff)}")
            env[v] = t
        if eff and r.random() < 0.3:
            lines.append(f"{indent}io.put({self.expr('Int32', env, 2, eff)}) ?")
        if depth > 0 and r.random() < 0.5:
            lines.append(f"{indent}if {self.expr('Bool', env, 3, eff)} {{")
            lines += self.body(env, ret, eff, depth - 1, indent + "  ")
            if r.random() < 0.5:
                lines.append(f"{indent}}} else {{")
                lines += self.body(env, ret, eff, depth - 1, indent + "  ")
                lines.append(f"{indent}}}")
                return lines          # both branches return; anything after is unreachable
            lines.append(f"{indent}}}")
        if depth > 0 and r.random() < 0.3:
            k = self.fresh()
            lines.append(f"{indent}match {self.expr('Option[Int32]', env, 2, eff)} {{")
            lines.append(f"{indent}  Some({k}) => {{")
            lines += self.body({**env, k: "Int32"}, ret, eff, depth - 1, indent + "    ")
            lines.append(f"{indent}  }},")
            lines.append(f"{indent}  None => {{")
            lines.append(f"{indent}    let {self.fresh()} = 0")
            lines.append(f"{indent}  }}")
            lines.append(f"{indent}}}")
        if r.random() < 0.1:
            lines.append(f"{indent}return Err({self.expr('String', env, 2, eff)})")
        else:
            lines.append(f"{indent}return Ok({self.expr(ret, env, 3, eff)})")
        return lines

    def program(self) -> tuple[str, list[str]]:
        r = self.rng
        out = [PRELUDE]
        for i in range(r.randint(1, 4)):
            name = f"f{i}"
            eff = r.random() < 0.5
            ptypes = [r.choice(TYPES) for _ in range(r.randint(0, 3))]
            if r.random() < 0.3:
                ptypes.append("Pt")
            params = {}
            plist = []
            for j, pt in enumerate(ptypes):
                pn = "p0" if pt == "Pt" and "p0" not in params else f"a{i}_{j}"
                params[pn] = pt
                plist.append(f"{pn}: {pt}")
            ret = r.choice(["Int32", "Bool", "String", "List[Int32]", "Shape", "Small", "Pt" if "p0" in params else "Int32"])
            effects = "[io.get, io.put, io.ask]" if eff else "[]"
            head = f"fn {name}({', '.join(plist)}) -> Result[{ret}, String]\n  effects {effects}"
            if r.random() < 0.35:
                head += f"\n  requires {self.expr('Bool', params, 2, False, True)}"
            if r.random() < 0.35:
                head += (f"\n  ensures match result {{\n    Ok(z{i}) => {self.expr('Bool', {**params, f'z{i}': ret}, 2, False, True)},"
                         f"\n    Err(_) => {r.choice(['true', 'false'])}\n  }}")
            body = self.body(params, ret, eff, 2, "  ")
            out.append(head + "\n{\n" + "\n".join(body) + "\n}\n")
            self.fns.append((name, ptypes, ret, eff))
        return "\n".join(out), [f[0] for f in self.fns]


# ------------------------------------------------------------------ campaign
def corpus_programs() -> list[str]:
    files = [ROOT / "specs" / "contracts" / "agent_harness.air"]
    files += sorted((ROOT / "tests" / "fixtures" / "valid_vectors").glob("*.air"))
    files += sorted((ROOT / "tools" / "vectocheck" / "examples").glob("*/*.air"))
    files += sorted((ROOT / "runtimes" / "engine" / "examples").glob("*.air"))
    return [f.read_text(encoding="utf-8") for f in files]


def deep_programs() -> list[tuple[str, list]]:
    """Values nested right at the interpreter's type-check depth limit (32)."""
    out = []
    for n in (30, 31, 32, 33, 34):
        t = "Int32"
        for _ in range(n):
            t = f"Option[{t}]"
        src = (f'module fuzz.deep version "1"\nfn deep(x: {t}, y: {t}) -> Result[Bool, String]\n  effects []\n'
               '{\n  return Ok(x == y)\n}\n')
        for m in (n - 2, n - 1, n, n + 1):
            v: Any = 7
            for _ in range(max(0, m)):
                v = Variant("Some", (v,))
            out.append((src, [v, v]))
    return out


def deep_call_programs() -> list[tuple[str, str]]:
    """Call chains and nested expressions on both sides of MAX_EVAL_DEPTH (256)."""
    out = []
    for kind, nest, n in [(0, 0, 64), (0, 6, 29), (0, 6, 31), (0, 9, 23), (0, 9, 25), (0, 12, 20), (1, 3, 25),
                          (1, 3, 27), (1, 5, 19), (2, 4, 29), (2, 4, 31), (2, 8, 17), (2, 8, 19)]:
        lines = [f'module fuzz.depth version "1"',
                 'fn f0(x: Int32) -> Result[Int32, String]\n  effects []\n{\n  return Ok(x)\n}']
        for i in range(1, n):
            e = f"(f{i - 1}(x) ?)"
            for _ in range(nest):
                e = [f"({e} + 0)", f"(match Some({e}) {{ Some(q) => q, None => 0 }})", f"len([{e}, 1])"][kind]
            lines.append(f"fn f{i}(x: Int32) -> Result[Int32, String]\n  effects []\n{{\n  if true {{\n"
                         f"    return Ok({e})\n  }}\n  return Ok(1)\n}}")
        out.append(("\n".join(lines) + "\n", f"f{n - 1}"))
    return out


def make_cases(rng: random.Random, src: str, per_program: int) -> list[tuple[dict, Any, list]]:
    """Returns (request for vectocheck-run, python result as JSON, python call log)."""
    try:
        checked = load_air(src)
    except AirError:
        return []
    m = checked.module
    cases = []
    for _ in range(per_program):
        fn = rng.choice(list(m.functions.values()))
        args = [gen_value(rng, p.type, m.types) for p in fn.params]
        if rng.random() < 0.03:
            args = args[:-1] if args else [1]
        script = gen_script(rng, m)
        roll = rng.random()
        fuel = DEFAULT_FUEL if roll < 0.6 else rng.randint(1, 60) if roll < 0.8 else rng.randint(60, 3000)
        host = ScriptedHost(script)
        interp = Interpreter(checked, {c: host.binding(c) for c in m.caps}, fuel=fuel)
        result = to_json(interp.call(fn.name, args))
        if fuel == DEFAULT_FUEL and rng.random() < 0.35:
            # Re-run at the exact fuel the call used, or one unit less: the two interpreters
            # must agree on the cost of every node to land on the same side of the line.
            fuel = max(1, DEFAULT_FUEL - interp.fuel - rng.choice([0, 1]))
            host = ScriptedHost(script)
            interp = Interpreter(checked, {c: host.binding(c) for c in m.caps}, fuel=fuel)
            result = to_json(interp.call(fn.name, args))
        req = {
            "source": src, "entry": fn.name, "args": [to_json(a) for a in args], "fuel": fuel,
            "host": {k: [{"fault": x["fault"]} if "fault" in x else {"value": x["value"]} for x in v] for k, v in script.items()},
        }
        cases.append((req, result, host.calls))
    return cases


def run_rust(rust_bin: str, reqs: list[dict]) -> list[dict]:
    payload = "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in reqs)
    p = subprocess.run(shlex.split(rust_bin, posix=os.name != "nt"), input=payload.encode("utf-8"), capture_output=True, timeout=600)
    if p.returncode != 0:
        raise RuntimeError(f"vectocheck-run exited {p.returncode}: {p.stderr.decode('utf-8', 'replace')[-2000:]}")
    lines = p.stdout.decode("utf-8").splitlines()
    if len(lines) != len(reqs):
        raise RuntimeError(f"vectocheck-run answered {len(lines)} of {len(reqs)} requests")
    return [json.loads(x) for x in lines]


def canon(x: Any) -> str:
    return json.dumps(x, sort_keys=True, ensure_ascii=False)


def run_campaign(rust_bin: str, programs: int = 400, seed: int = 20261128, per_program: int = 6) -> dict[str, Any]:
    rng = random.Random(seed)
    cases: list[tuple[dict, Any, list]] = []
    for src in corpus_programs():
        cases += make_cases(rng, src, 60)
    for src, entry in deep_call_programs():
        try:
            checked = load_air(src)
        except AirError:
            continue
        res = to_json(Interpreter(checked, {}).call(entry, [1]))
        cases.append(({"source": src, "entry": entry, "args": [1], "fuel": DEFAULT_FUEL, "host": {}}, res, []))
    for src, args in deep_programs():
        checked = load_air(src)
        for fuel in (DEFAULT_FUEL, 40, 70, 100, 140):
            interp = Interpreter(checked, {}, fuel=fuel)
            res = to_json(interp.call("deep", args))
            cases.append(({"source": src, "entry": "deep", "args": [to_json(a) for a in args], "fuel": fuel, "host": {}}, res, []))
    generated = accepted = 0
    while generated < programs:
        src, _ = ProgGen(rng).program()
        generated += 1
        c = make_cases(rng, src, per_program)
        if c:
            accepted += 1
            cases += c
    outs = run_rust(rust_bin, [c[0] for c in cases])
    stats = {"cases": len(cases), "generated_programs": generated, "accepted_programs": accepted,
             "ok": 0, "err": 0, "fuel_exhausted": 0, "host_calls": 0, "mismatches": 0}
    examples = []
    for (req, py_res, py_calls), out in zip(cases, outs):
        rs_res, rs_calls = out.get("result"), out.get("calls")
        stats["host_calls"] += len(py_calls)
        if isinstance(py_res, dict) and py_res.get("$variant") == "Ok":
            stats["ok"] += 1
        else:
            stats["err"] += 1
        if "fuel exhausted" in canon(py_res):
            stats["fuel_exhausted"] += 1
        if canon(py_res) != canon(rs_res) or canon(py_calls) != canon(rs_calls):
            stats["mismatches"] += 1
            if len(examples) < 5:
                examples.append({"entry": req["entry"], "args": req["args"], "fuel": req["fuel"], "python": py_res,
                                 "rust": rs_res if "result" in out else out, "python_calls": py_calls,
                                 "rust_calls": rs_calls, "source": req["source"]})
    stats["examples"] = examples
    return stats


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    rust_bin = sys.argv[1]
    programs = int(sys.argv[2]) if len(sys.argv) > 2 else 400
    seed = int(sys.argv[3]) if len(sys.argv) > 3 else 20261128
    stats = run_campaign(rust_bin, programs, seed)
    examples = stats.pop("examples")
    print("Runtime differential fuzzer:", json.dumps(stats))
    if stats["mismatches"]:
        for ex in examples:
            src = ex.pop("source")
            print("MISMATCH:", json.dumps(ex, ensure_ascii=False)[:3000])
            print("---- source ----\n" + src[:4000])
        return 1
    if stats["accepted_programs"] < programs // 10:
        print(f"FATAL: only {stats['accepted_programs']} of {programs} generated programs passed the checker; "
              "the generator has drifted from the language")
        return 1
    print("PASS: identical results, host calls and fuel faults on every sample")
    return 0


if __name__ == "__main__":
    sys.exit(main())
