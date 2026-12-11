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
from pathlib import Path
from typing import Any

from ..air import Err, FrozenMap, Interpreter, Problem, Record, Variant, check_contract, sha256_text
from ..proof_bundle import (
    BoundedReadError,
    MAX_PROOF_FILE_BYTES,
    MAX_SOURCE_BYTES,
    PROOF_ENGINE_VERSION,
    read_bounded_utf8_file,
    verify_proof_bundle,
)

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


class PolicyActivationError(PolicyError):
    """Proof-required policy activation or validation failed with a structured reason code."""

    def __init__(self, reason_code: str, message: str):
        self.reason_code = reason_code
        self.message = message
        super().__init__(message)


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
    def __init__(self, source: str, path: str = "policy.air", *, proof_info: dict[str, Any] | None = None):
        checked, prob = check_contract(source)
        if prob is not None:
            raise PolicyError(f"{path} does not verify: {prob.render()}")
        reasons = check_interface(checked)
        if reasons:
            raise PolicyError(f"{path} is not a gateway policy: " + "; ".join(reasons))
        fn = checked.module.functions[ENTRY]
        if proof_info is None and fn.ensures:
            from ..policy_verifier import verify_policy_source
            res = verify_policy_source(source, ENTRY)
            if res.verdict == "Refuted":
                raise PolicyError(
                    f"{path} breaks postcondition clause {res.failed_clause}: {res.reason}"
                )
        self.checked = checked
        self.source = source
        self.path = path
        self.sha256 = sha256_text(source)
        self.module_name = checked.module.name
        self.version = checked.module.version
        self.proof_info: dict[str, Any] = dict(proof_info) if proof_info is not None else {
            "proof_required": False,
            "proof_status": "not_required",
            "proof_schema": None,
            "proof_scope": None,
            "proof_engine_version": None,
            "eligibility": None,
            "activation_eligible": False,
            "obligation_count": 0,
        }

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
    p = Path(path)
    try:
        src, _ = read_bounded_utf8_file(
            p,
            max_bytes=MAX_SOURCE_BYTES,
            label="policy file",
            missing_code="POLICY_UNREADABLE",
            unreadable_code="POLICY_UNREADABLE",
            oversize_code="BUDGET_EXHAUSTED",
        )
    except BoundedReadError as e:
        raise PolicyError(e.reason) from None
    return Policy(src, str(p.name))


def load_verified_policy(
    policy_path: Path | str,
    *,
    proof_required: bool = False,
    proof_path: Path | str | None = None,
    expected_engine_version: str | None = None,
    entry: str = ENTRY,
    policy_sha256: str | None = None,
) -> Policy:
    """Load a gateway policy once, enforcing exact-source proof checking when `proof_required` is enabled."""
    p = Path(policy_path)
    try:
        candidate_source, cand_sha = read_bounded_utf8_file(
            p,
            max_bytes=MAX_SOURCE_BYTES,
            label="policy file",
            missing_code="POLICY_UNREADABLE",
            unreadable_code="POLICY_UNREADABLE",
            oversize_code="BUDGET_EXHAUSTED",
        )
    except BoundedReadError as e:
        raise PolicyActivationError(e.reason_code, e.reason) from None

    if policy_sha256 and policy_sha256 != cand_sha:
        raise PolicyActivationError(
            "POLICY_HASH_MISMATCH",
            f"{p.name} changed: its SHA-256 is {cand_sha}, but the config pins {policy_sha256}. "
            "Review the change, then update policy_sha256.",
        )

    if not proof_required:
        return Policy(candidate_source, str(p.name))

    if entry != ENTRY:
        raise PolicyActivationError("ENTRY_MISMATCH", f"gateway policy entry must be '{ENTRY}', got '{entry}'")
    if proof_path is None:
        raise PolicyActivationError("PROOF_MISSING", "proof_required is enabled, but no proof bundle path is configured")

    pp = Path(proof_path)
    try:
        bundle_text, _ = read_bounded_utf8_file(
            pp,
            max_bytes=MAX_PROOF_FILE_BYTES,
            label="proof bundle",
            missing_code="PROOF_MISSING",
            unreadable_code="PROOF_MALFORMED",
            oversize_code="BUDGET_EXHAUSTED",
        )
    except BoundedReadError as e:
        raise PolicyActivationError(e.reason_code, e.reason) from None

    try:
        bundle = json.loads(bundle_text)
    except (json.JSONDecodeError, RecursionError, ValueError) as e:
        raise PolicyActivationError("PROOF_MALFORMED", f"proof bundle is not valid JSON ({pp.name}): {e}") from None

    chk = verify_proof_bundle(
        bundle,
        candidate_source,
        entry,
        expected_engine_version=expected_engine_version or PROOF_ENGINE_VERSION,
        require_non_vacuous=True,
        raw_proof_bytes=len(bundle_text.encode("utf-8")),
    )
    if not chk.ok or chk.snapshot is None or not chk.snapshot.activation_eligible:
        raise PolicyActivationError(
            chk.reason_code,
            f"proof-required activation refused [{chk.reason_code}]: {chk.reason}",
        )

    pol = Policy(
        chk.snapshot.source,
        str(p.name),
        proof_info={
            "proof_required": True,
            "proof_status": "verified",
            "proof_schema": chk.snapshot.schema,
            "proof_scope": chk.snapshot.scope,
            "proof_engine_version": chk.snapshot.engine_version,
            "eligibility": chk.snapshot.eligibility,
            "activation_eligible": chk.snapshot.activation_eligible,
            "obligation_count": chk.snapshot.obligation_count,
        },
    )
    if pol.sha256 != chk.snapshot.source_sha256:
        raise PolicyActivationError("SOURCE_HASH_MISMATCH", "constructed policy digest did not match verified snapshot")
    return pol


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


__all__ = ["Policy", "PolicyError", "PolicyActivationError", "Decision", "load_policy", "load_verified_policy",
           "flatten_args", "canonical_args", "call_fingerprint", "run_policy_examples", "check_interface", "Err"]
