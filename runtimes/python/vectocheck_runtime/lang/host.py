"""Runs an `.air` contract as the agent harness.

The harness logic lives in the contract. This module only:
  * binds the host capabilities (vault, approval, audit log, reasoner) to the capability names
    the contract declares, and to nothing else;
  * converts `HarnessState` to and from the contract's `HarnessState` record;
  * drives a bounded episode, one interpreted `execute_step` per transition;
  * fails closed: every failed step is written to the audit log by the host (a contract may
    exit through `?` without auditing), and an audit failure ends the episode.

Nothing here raises past the harness boundary. Every fault is an `Err`.
"""
from __future__ import annotations
from typing import Any, Callable, Mapping, Union

from vectocheck_py.checker import CheckedModule, load_air
from vectocheck_py.errors import AirError
from vectocheck_py.parser import RecordDef, RefinementDef, TypeRef

from .. import agent_harness as rt
from .interpreter import DEFAULT_FUEL, UNIT, Err, FrozenMap, Interpreter, Ok, Record, Variant

HARD_MAX_TRANSITIONS = rt.HARD_MAX_STEPS
STATE_TYPE = "HarnessState"
_EXPECTED_STATE_FIELD_TYPES = {
    "goal": "String",
    "step": "Int32",
    "max_steps": "Int32",
    "context_chunks": "List[String]",
    "allowed_tools": "List[String]",
    "done": "Bool",
}


def _unwrap_refinement(types: Mapping[str, Any], t: TypeRef) -> TypeRef:
    seen: set[str] = set()
    cur = t
    while cur.name in types and cur.name not in seen:
        seen.add(cur.name)
        td = types[cur.name].definition
        if isinstance(td, RefinementDef):
            cur = td.base
        else:
            break
    return cur


def _to_air_list(v: Any) -> Any:
    """Convert Python lists/tuples to AIR list tuples without coercing strings/dicts."""
    return tuple(v) if isinstance(v, (list, tuple)) else v


def _from_runtime(res: Any, convert: Callable[[Any], Any] = lambda v: v) -> Variant:
    if isinstance(res, rt.Ok):
        return Ok(convert(res.value))
    if isinstance(res, rt.Err):
        return Err(str(res.error))
    raise TypeError(f"host capability returned {type(res).__name__}, not Ok/Err")


def action_to_air(action: Any) -> Variant:
    if isinstance(action, rt.FinalAnswer):
        if type(action.answer) is not str:
            raise TypeError("FinalAnswer.answer must be str")
        return Variant("FinalAnswer", (action.answer,))
    if isinstance(action, rt.InvokeTool):
        call = action.call
        if not isinstance(call, rt.ToolCall):
            raise TypeError("InvokeTool.call must be ToolCall")
        if type(call.tool_name) is not str:
            raise TypeError("ToolCall.tool_name must be str")
        if not isinstance(call.arguments, dict):
            raise TypeError("ToolCall.arguments must be dict")
        for k, v in call.arguments.items():
            if type(k) is not str or type(v) is not str:
                raise TypeError("ToolCall.arguments keys and values must be str")
        return Variant("InvokeTool", (Record.make("ToolCall", {
            "tool_name": call.tool_name,
            "arguments": FrozenMap.make(call.arguments),
        }),))
    raise TypeError("reasoner returned an unknown action")


def trace_event_to_dict(ev: Variant) -> dict[str, Any]:
    """`Blocked(2, "shell.exec")` -> {"event": "Blocked", "step": 2, "args": ["shell.exec"]}."""
    def plain(v: Any) -> Any:
        if v is UNIT:
            return None
        if isinstance(v, Variant):
            return {"variant": v.name, "args": [plain(a) for a in v.args]}
        if isinstance(v, Record):
            return {k: plain(x) for k, x in v.fields}
        if isinstance(v, tuple):
            return [plain(x) for x in v]
        if isinstance(v, FrozenMap):
            return {str(k): plain(x) for k, x in v.items}
        return v
    args = [plain(a) for a in ev.args]
    if args and type(args[0]) is int:
        return {"event": ev.name, "step": args[0], "args": args[1:]}
    return {"event": ev.name, "args": args}


def bindings_from_capabilities(caps: rt.Capabilities) -> dict[str, Callable[..., Variant]]:
    """Every capability this host can offer, keyed by its `.air` name."""
    def llm_reason(goal: str, allowed: tuple, context: tuple) -> Variant:
        prompt = f"GOAL: {goal}\nALLOWED_TOOLS: {list(allowed)}\nCONTEXT:\n" + "\n".join(context)
        return _from_runtime(caps.llm_reason(prompt, list(allowed)), action_to_air)

    def audit_log(ev: Variant) -> Variant:
        res = caps.audit_log(trace_event_to_dict(ev))
        if isinstance(res, rt.Err):
            return Err(f"AuditFailure: {res.error}")
        return _from_runtime(res, lambda _v: UNIT)

    def approve(title: str, body: str) -> Variant:
        res = caps.approve_mutation(title, body)
        # Only a literal True approves. Anything truthy-but-not-True is a host bug, not consent.
        if isinstance(res, rt.Ok) and type(res.value) is not bool:
            return Err("ApprovalMustBeBool")
        return _from_runtime(res)

    return {
        "llm.reason": llm_reason,
        "kb.list": lambda: _from_runtime(caps.kb_list(), _to_air_list),
        "kb.search": lambda q, limit: _from_runtime(caps.kb_search(q, limit), _to_air_list),
        "kb.write": lambda title, body: _from_runtime(caps.kb_write(title, body), lambda _v: UNIT),
        "approve.mutation": approve,
        "audit.log": audit_log,
    }


def state_to_air(state: rt.HarnessState) -> Record:
    # Fields are passed through untouched; the interpreter checks them against the contract's
    # HarnessState type (so a bool step, a negative step or an oversized budget is an Err).
    return Record.make(STATE_TYPE, {
        "goal": state.goal,
        "step": state.step,
        "max_steps": state.max_steps,
        "context_chunks": state.context_chunks,
        "allowed_tools": state.allowed_tools,
        "done": state.done,
    })


def state_from_air(rec: Record) -> rt.HarnessState:
    d = rec.as_dict()
    return rt.HarnessState(
        goal=d["goal"], step=d["step"], max_steps=d["max_steps"],
        context_chunks=tuple(d["context_chunks"]), allowed_tools=tuple(d["allowed_tools"]), done=d["done"],
    )


class ContractHarness:
    """An agent harness whose behaviour is the given `.air` contract.

    Raises `AirError` if the contract does not verify, and `ValueError` if it needs a capability
    this host does not provide. A contract may declare fewer capabilities than the host offers;
    the ones it does not declare are not bound and cannot be reached.
    """
    def __init__(
        self,
        contract: Union[str, CheckedModule],
        caps: rt.Capabilities,
        entry: str = "execute_step",
        fuel: int = DEFAULT_FUEL,
    ) -> None:
        self.checked: CheckedModule = load_air(contract) if isinstance(contract, str) else contract
        self.caps = caps
        self.entry = entry
        available = bindings_from_capabilities(caps)
        declared = set(self.checked.module.caps)
        unbound = declared - set(available)
        if unbound:
            raise ValueError(f"Contract declares capabilities this host does not provide: {sorted(unbound)}")
        fn = self.checked.module.functions.get(entry)
        if fn is None or len(fn.params) != 1 or fn.params[0].type.name != STATE_TYPE or fn.params[0].type.args:
            raise ValueError(f"Contract must define `fn {entry}(state: {STATE_TYPE}) -> Result[{STATE_TYPE}, String]`")
        ret = fn.ret
        if (
            ret.name != "Result"
            or len(ret.args) != 2
            or ret.args[0].name != STATE_TYPE
            or ret.args[0].args
            or ret.args[1].name != "String"
            or ret.args[1].args
        ):
            raise ValueError(f"`{entry}` must return Result[{STATE_TYPE}, String]")
        state_td = self.checked.module.types.get(STATE_TYPE)
        if state_td is None or not isinstance(state_td.definition, RecordDef):
            raise ValueError(f"Contract must define `type {STATE_TYPE} = Record {{ ... }}`")
        state_fields = {f: t for f, t in state_td.definition.fields}
        if set(state_fields) != set(_EXPECTED_STATE_FIELD_TYPES):
            raise ValueError(
                f"`{STATE_TYPE}` must have exact fields {sorted(_EXPECTED_STATE_FIELD_TYPES)}, "
                f"got {sorted(state_fields)}"
            )
        for fname, expected_kind in _EXPECTED_STATE_FIELD_TYPES.items():
            base = _unwrap_refinement(self.checked.module.types, state_fields[fname])
            if expected_kind == "List[String]":
                elem_ok = (
                    base.name == "List"
                    and len(base.args) == 1
                    and _unwrap_refinement(self.checked.module.types, base.args[0]).name == "String"
                )
                if not elem_ok:
                    raise ValueError(f"`{STATE_TYPE}.{fname}` must have base type List[String]")
            elif base.name != expected_kind or base.args:
                raise ValueError(f"`{STATE_TYPE}.{fname}` must have base type {expected_kind}")
        self.interp = Interpreter(self.checked, {name: available[name] for name in declared}, fuel=fuel)

    def _audit_host_event(self, event: dict[str, Any]) -> rt.Result[None, str]:
        try:
            res = self.caps.audit_log(event)
        except Exception as exc:
            return rt.Err(f"AuditCapabilityFault: {type(exc).__name__}")
        if isinstance(res, rt.Ok):
            return res
        return rt.Err(str(getattr(res, "error", "AuditCapabilityReturnedNonResult")))

    def _fail(self, state: Any, err: str) -> rt.Err[str]:
        step = getattr(state, "step", None)
        logged = self._audit_host_event({
            "event": "StepFailed",
            "step": step if rt._is_strict_int(step) else repr(step)[:64],
            "error": err[:512],
        })
        if isinstance(logged, rt.Err):
            return rt.Err(f"AuditFailure({logged.error}) while recording {err}")
        return rt.Err(err)

    def step(self, state: rt.HarnessState) -> rt.Result[rt.HarnessState, str]:
        """One transition. Never raises."""
        try:
            record = state_to_air(state)
        except Exception as exc:
            return self._fail(state, f"InvalidHarnessState: {type(exc).__name__}")
        res = self.interp.call(self.entry, [record])
        if res.name == "Err":
            return self._fail(state, str(res.args[0]))
        try:
            return rt.Ok(state_from_air(res.args[0]))
        except Exception as exc:
            return self._fail(state, f"InvalidHarnessState: {type(exc).__name__}")

    def _validate_initial_state(self, state: Any) -> str | None:
        if not isinstance(state, rt.HarnessState):
            return "InvalidHarnessState: expected HarnessState"
        try:
            record = state_to_air(state)
            self.interp.fuel = self.interp.max_fuel
            self.interp.depth = 0
            self.interp.check_type(record, TypeRef(STATE_TYPE), "initial state")
        except Exception as exc:
            return f"InvalidHarnessState: {exc}"
        if state.done is not False:
            return "EpisodeCannotStartDone"
        if not (rt._is_strict_int(state.step) and state.step == 0):
            return "EpisodeMustStartAtStepZero"
        return None

    def run(self, initial_state: rt.HarnessState) -> rt.Result[rt.HarnessState, str]:
        """Bounded episode: at most HARD_MAX_TRANSITIONS steps. Never raises."""
        state = initial_state
        bad = self._validate_initial_state(state)
        if bad is not None:
            return self._fail(state, bad)
        for _ in range(HARD_MAX_TRANSITIONS):
            if state.done is True:
                return rt.Ok(state)
            if rt._is_strict_int(state.max_steps) and state.step >= state.max_steps:
                break
            res = self.step(state)
            if isinstance(res, rt.Err):
                return res
            state = res.value
        if state.done is True:
            return rt.Ok(state)
        logged = self._audit_host_event({"event": "BudgetExhausted", "step": state.step})
        if isinstance(logged, rt.Err):
            return rt.Err(f"AuditFailure({logged.error}) while recording BudgetExhausted")
        return rt.Ok(state)


def execute_step(
    state: rt.HarnessState, caps: rt.Capabilities, contract: Union[str, CheckedModule]
) -> rt.Result[rt.HarnessState, str]:
    """One step of `contract`. An unverifiable or incompatible contract is an Err, not a raise."""
    try:
        harness = ContractHarness(contract, caps)
    except (AirError, ValueError) as exc:
        return rt.Err(f"ContractRejected: {exc}")
    return harness.step(state)


def run_verified_episode(
    initial_state: rt.HarnessState, caps: rt.Capabilities, contract: Union[str, CheckedModule]
) -> rt.Result[rt.HarnessState, str]:
    try:
        harness = ContractHarness(contract, caps)
    except (AirError, ValueError) as exc:
        return rt.Err(f"ContractRejected: {exc}")
    return harness.run(initial_state)
