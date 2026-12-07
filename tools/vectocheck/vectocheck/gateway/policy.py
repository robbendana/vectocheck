"""The policy contract: a verified, pure VectoCheck module that decides every tool call.

Interface (checked before the gateway starts; anything else is refused):

    type GatewayCall = Record { server: String, tool: String, args: Map[String, String], calls_so_far: Int32 }
    type Verdict = Union { Allow, Block(String), Ask(String) }
    fn decide(call: GatewayCall) -> Result[Verdict, String]
      effects []

The module may declare more types and helper functions, but no capabilities at all: a policy
cannot read, write, send or ask for anything, so the same call always gets the same verdict.
`Err(...)`, a runtime fault, a failed requires/ensures or fuel exhaustion are all Block.

Arguments reach the policy flattened to Map[String, String]: strings as they are, numbers and
booleans as their JSON text (`5`, `12.5`, `true`), null as `null`, arrays and objects as compact
canonical JSON. The gateway forwards exactly the object the policy saw, re-serialised, never the
raw bytes it received.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from ..air import Err, FrozenMap, Interpreter, Problem, Record, Variant, check_contract, sha256_text

ENTRY = "decide"
CALL_TYPE = "GatewayCall"
VERDICT_TYPE = "Verdict"
CALL_FIELDS = {"server": "String", "tool": "String", "args": "Map[String, String]", "calls_so_far": "Int32"}
VERDICTS = {"Allow": (), "Block": ("String",), "Ask": ("String",)}
MAX_ARGS = 64
MAX_ARG_CHARS = 65_536
MAX_KEY_CHARS = 128
INT32_MAX = 2**31 - 1


class PolicyError(Exception):
    """The policy file is not a usable gateway policy."""


@dataclass(frozen=True)
class Decision:
    verdict: str            # allow | block | ask
    reason: str = ""

    def as_dict(self) -> dict:
        return {"verdict": self.verdict, "reason": self.reason}


def _tstr(t: Any) -> str:
    return str(t)


def check_interface(checked: Any) -> list[str]:
    """Reasons the module does not fit the gateway interface (empty list = fits)."""
    m = checked.module
    out: list[str] = []
    if m.caps:
        out.append(f"a gateway policy must declare no capabilities (found {', '.join(sorted(m.caps))}); "
                   "decisions must be pure")
    td = m.types.get(CALL_TYPE)
    fields = getattr(getattr(td, "definition", None), "fields", None)
    if fields is None:
        out.append(f"missing `type {CALL_TYPE} = Record {{ server: String, tool: String, "
                   "args: Map[String, String], calls_so_far: Int32 }`")
    else:
        got = {n: _tstr(t) for n, t in fields}
        if got != CALL_FIELDS:
            out.append(f"{CALL_TYPE} must have exactly the fields {CALL_FIELDS}, found {got}")
    vd = m.types.get(VERDICT_TYPE)
    variants = getattr(getattr(vd, "definition", None), "variants", None)
    if variants is None:
        out.append(f"missing `type {VERDICT_TYPE} = Union {{ Allow, Block(String), Ask(String) }}`")
    else:
        got_v = {n: tuple(_tstr(a) for a in args) for n, args in variants}
        if got_v != VERDICTS:
            out.append(f"{VERDICT_TYPE} must be exactly Union {{ Allow, Block(String), Ask(String) }}")
    fn = m.functions.get(ENTRY)
    if fn is None:
        out.append(f"missing `fn {ENTRY}(call: {CALL_TYPE}) -> Result[{VERDICT_TYPE}, String]`")
    else:
        if len(fn.params) != 1 or _tstr(fn.params[0].type) != CALL_TYPE:
            out.append(f"`{ENTRY}` must take exactly one parameter of type {CALL_TYPE}")
        if _tstr(fn.ret) != f"Result[{VERDICT_TYPE}, String]":
            out.append(f"`{ENTRY}` must return Result[{VERDICT_TYPE}, String], found {fn.ret}")
        if fn.effects:
            out.append(f"`{ENTRY}` must have `effects []`")
    return out


def flatten_args(args: Any) -> dict[str, str]:
    """JSON tool arguments -> Map[String, String]. Raises ValueError for anything the policy
    could not see whole (so the call is blocked rather than decided on a truncated view)."""
    if args is None:
        return {}
    if not isinstance(args, dict):
        raise ValueError("tool arguments must be a JSON object")
    if len(args) > MAX_ARGS:
        raise ValueError(f"too many arguments ({len(args)} > {MAX_ARGS})")
    out: dict[str, str] = {}
    for k, v in args.items():
        if not isinstance(k, str) or not k or len(k) > MAX_KEY_CHARS:
            raise ValueError("argument names must be 1 to 128 characters")
        if isinstance(v, str):
            s = v
        elif isinstance(v, bool) or v is None or isinstance(v, (int, float)):
            s = json.dumps(v)
        else:
            s = json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        if len(s) > MAX_ARG_CHARS:
            raise ValueError(f"argument '{k[:40]}' is too large for the policy to inspect ({len(s)} characters)")
        out[k] = s
    return out


def canonical_args(args: Any) -> str:
    return json.dumps(args if args is not None else {}, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def call_fingerprint(server: str, tool: str, args: Any) -> str:
    """What an approval is bound to: this server, this tool, these exact arguments."""
    return sha256_text(json.dumps([server, tool, canonical_args(args)], separators=(",", ":"), ensure_ascii=False))


class Policy:
    def __init__(self, source: str, path: str = "policy.air"):
        checked, prob = check_contract(source)
        if prob is not None:
            raise PolicyError(f"{path} does not verify: {prob.render()}")
        reasons = check_interface(checked)
        if reasons:
            raise PolicyError(f"{path} is not a gateway policy: " + "; ".join(reasons))
        self.checked = checked
        self.source = source
        self.path = path
        self.sha256 = sha256_text(source)
        self.module_name = checked.module.name
        self.version = checked.module.version

    def decide(self, server: str, tool: str, args: Any, calls_so_far: int) -> Decision:
        try:
            flat = flatten_args(args)
        except ValueError as e:
            return Decision("block", f"BadArguments: {e}")
        call = Record.make(CALL_TYPE, {
            "server": server, "tool": tool, "args": FrozenMap.make(flat),
            "calls_so_far": min(max(int(calls_so_far), 0), INT32_MAX),
        })
        res = Interpreter(self.checked, {}).call(ENTRY, [call])
        if not isinstance(res, Variant) or res.name != "Ok":
            detail = res.args[0] if isinstance(res, Variant) and res.args else "policy failed"
            return Decision("block", f"PolicyError: {str(detail)[:300]}")
        v = res.args[0]
        if not isinstance(v, Variant) or v.name not in VERDICTS:
            return Decision("block", "PolicyError: not a Verdict")
        if v.name == "Allow":
            return Decision("allow", "")
        reason = str(v.args[0])[:1000] if v.args else ""
        return Decision("block" if v.name == "Block" else "ask", reason)


def load_policy(path) -> Policy:
    from pathlib import Path
    p = Path(path)
    try:
        src = p.read_text(encoding="utf-8")
    except FileNotFoundError:
        raise PolicyError(f"policy file not found: {p}") from None
    return Policy(src, str(p.name))


# ------------------------------------------------------------------ examples
@dataclass
class ExampleOutcome:
    name: str
    passed: bool
    expected: str
    got: Decision
    detail: str = ""


def run_policy_examples(policy: Policy, examples: Any) -> tuple[list[ExampleOutcome], list[Problem]]:
    """Each example: {"name", "call": {"server", "tool", "args", "calls_so_far"?}, "expect": allow|block|ask,
    "reason_contains"?}. Returns outcomes and format problems."""
    probs: list[Problem] = []
    outs: list[ExampleOutcome] = []
    if not isinstance(examples, list) or not examples:
        return outs, [Problem("examples", "G_EXAMPLES_SHAPE", "policy examples must be a non-empty JSON array")]
    for i, ex in enumerate(examples):
        where = f"example {i + 1}"
        if not isinstance(ex, dict) or not isinstance(ex.get("call"), dict) or ex.get("expect") not in ("allow", "block", "ask"):
            probs.append(Problem("examples", "G_EXAMPLE_SHAPE",
                                 "each example needs a `call` object and `expect` of allow, block or ask", where=where))
            continue
        c = ex["call"]
        name = str(ex.get("name") or where)
        if not isinstance(c.get("server"), str) or not isinstance(c.get("tool"), str):
            probs.append(Problem("examples", "G_EXAMPLE_SHAPE", "`call` needs string `server` and `tool`", where=name))
            continue
        n = c.get("calls_so_far", 0)
        if type(n) is not int or n < 0:
            probs.append(Problem("examples", "G_EXAMPLE_SHAPE", "`calls_so_far` must be a whole number >= 0", where=name))
            continue
        got = policy.decide(c["server"], c["tool"], c.get("args", {}), n)
        ok = got.verdict == ex["expect"]
        detail = ""
        want = ex.get("reason_contains")
        if ok and isinstance(want, str) and want not in got.reason:
            ok = False
            detail = f"reason {got.reason!r} does not contain {want!r}"
        if not ok and not detail:
            detail = f"expected {ex['expect']}, got {got.verdict}" + (f" ({got.reason})" if got.reason else "")
        outs.append(ExampleOutcome(name, ok, ex["expect"], got, detail))
    return outs, probs


__all__ = ["Policy", "PolicyError", "Decision", "load_policy", "flatten_args", "canonical_args",
           "call_fingerprint", "run_policy_examples", "check_interface", "Err"]
