"""Track 1 production offline AIR policy verifier and proof-bundle producer.

Produces independently verifiable `vectocheck-proof/1` bundles for supported pure AIR
functions, verifies them via `proof_bundle.verify_proof_bundle`, and replays any
candidate counterexample through the real AIR interpreter before reporting `Refuted`.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import json
from typing import Any

from ._literal_text import holds
from .air import INT32_MAX, INT32_MIN, UNIT, FrozenMap, Record, Variant
from .proof_bundle import (
    DEFAULT_BUDGET,
    MAX_NESTING_DEPTH,
    PROOF_ENGINE_VERSION,
    PROOF_SCHEMA,
    PROOF_SCOPE,
    AtomRef,
    BoolExpr,
    EnumVal,
    ExtractedModel,
    ExtractionError,
    OptVal,
    OpaqueMap,
    OpaqueVal,
    RecordVal,
    ResultIntVal,
    StrSlot,
    _Replay,
    encode_witness_args,
    extract_obligations,
    parse_int_text,
    verify_proof_bundle,
)
from vectocheck_runtime.lang.interpreter import MAX_STRING_CHARS


@dataclass(frozen=True)
class VerificationResult:
    verdict: str                  # "Verified" | "Refuted" | "Inconclusive"
    reason_code: str
    reason: str
    scope: str = PROOF_SCOPE
    engine_version: str = PROOF_ENGINE_VERSION
    schema: str = PROOF_SCHEMA
    entry: str = ""
    source_sha256: str = ""
    eligibility: str = "unknown"  # "witnessed" | "proved_empty" | "unknown"
    activation_eligible: bool = False
    obligation_count: int = 0
    admitted_witness: list[Any] | None = None
    failed_clause: int | None = None
    failed_clause_text: str | None = None
    counterexample: list[Any] | None = None
    replay: dict[str, Any] | None = None
    proof_bundle: dict[str, Any] | None = field(default=None, repr=False)

    def to_dict(self, *, include_proof: bool = True) -> dict[str, Any]:
        out: dict[str, Any] = {
            "verdict": self.verdict,
            "reason_code": self.reason_code,
            "reason": self.reason,
            "scope": self.scope,
            "engine_version": self.engine_version,
            "schema": self.schema,
            "entry": self.entry,
            "source_sha256": self.source_sha256,
            "eligibility": self.eligibility,
            "activation_eligible": self.activation_eligible,
            "obligation_count": self.obligation_count,
            "admitted_witness": self.admitted_witness,
            "failed_clause": self.failed_clause,
            "failed_clause_text": self.failed_clause_text,
            "counterexample": self.counterexample,
            "replay": self.replay,
        }
        if include_proof:
            out["proof_bundle"] = self.proof_bundle
        return out

    def render(self) -> str:
        lines = [f"{self.verdict} [{self.reason_code}]: {self.reason}"]
        lines.append(
            f"  entry={self.entry or '?'} | scope={self.scope} | engine={self.engine_version} "
            f"| eligibility={self.eligibility} | activation_eligible={'yes' if self.activation_eligible else 'no'}"
        )
        if self.admitted_witness is not None:
            lines.append(f"  admitted witness: {json.dumps(self.admitted_witness, ensure_ascii=False)}")
        if self.failed_clause is not None:
            lines.append(f"  failed ensures clause {self.failed_clause}: {self.failed_clause_text or ''}")
        if self.counterexample is not None:
            lines.append(f"  counterexample: {json.dumps(self.counterexample, ensure_ascii=False)}")
        if self.replay is not None:
            lines.append(f"  replay: {json.dumps(self.replay, ensure_ascii=False)}")
        return "\n".join(lines)


class _BudgetStop(Exception):
    pass


class _Solver:
    """Bounded difference-constraints + literal string solver producing Split/Close trees."""

    def __init__(self, model: ExtractedModel, budget: int):
        self.model = model
        self.budget = budget
        self.num_slots = [
            sid for sid, spec in sorted(model.slots.items()) if spec.kind in ("Int32", "Bool", "Enum")
        ]
        self.max_node = max(self.num_slots, default=0)

    def step(self, count: int = 1) -> None:
        self.budget -= count
        if self.budget < 0:
            raise _BudgetStop("verifier work budget exhausted")

    def eval_bool(self, expr: Any, choices: dict[str, bool], depth: int = 0) -> bool | None:
        self.step()
        if depth > MAX_NESTING_DEPTH + 16:
            raise _BudgetStop("formula nesting limit exceeded")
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
        return None

    def collect_unassigned(self, expr: Any, choices: dict[str, bool], out: list[str], seen: set[str]) -> None:
        """Collect unassigned atom IDs appearing in still-unevaluated subexpressions."""
        self.step()
        if type(expr) is bool:
            return
        if isinstance(expr, AtomRef):
            if expr.atom_id not in choices and expr.atom_id not in seen:
                seen.add(expr.atom_id)
                out.append(expr.atom_id)
            return
        if isinstance(expr, BoolExpr):
            if self.eval_bool(expr, choices) is not None:
                return
            for sub in expr.args:
                self.collect_unassigned(sub, choices, out, seen)

    def collect_forced_literals(self, expr: Any, truth: bool, out: dict[str, bool]) -> None:
        """Collect atom truth values strictly forced by (expr == truth) along pure conjunctions."""
        self.step()
        if isinstance(expr, AtomRef):
            out.setdefault(expr.atom_id, truth)
            return
        if isinstance(expr, BoolExpr):
            if expr.op == "not":
                self.collect_forced_literals(expr.args[0], not truth, out)
            elif (expr.op == "and" and truth) or (expr.op == "or" and not truth):
                self.collect_forced_literals(expr.args[0], truth, out)
                self.collect_forced_literals(expr.args[1], truth, out)

    def solve_diff(self, choices: dict[str, bool]) -> tuple[str, Any]:
        edges: list[tuple[int, int, int, list[Any]]] = []
        for aid, truth in choices.items():
            atom = self.model.atoms[aid]
            if atom.kind != "le":
                continue
            if truth:
                edges.append((atom.left, atom.right, atom.limit, ["atom", aid]))
            else:
                edges.append((atom.right, atom.left, -atom.limit - 1, ["atom", aid]))
        for sid in self.num_slots:
            spec = self.model.slots[sid]
            edges.append((0, sid, -spec.lo, ["domain_lo", sid]))
            edges.append((sid, 0, spec.hi, ["domain_hi", sid]))

        nodes = self.max_node + 1
        self.step(nodes + len(edges))
        pot = [0] * nodes
        pred: list[int | None] = [None] * nodes

        for it in range(nodes):
            last: int | None = None
            for idx, (left, right, limit, _) in enumerate(edges):
                self.step()
                cand = pot[right] + limit
                if cand < pot[left]:
                    pot[left] = cand
                    pred[left] = idx
                    last = left
            if last is None:
                anchor = pot[0]
                vals = {sid: pot[sid] - anchor for sid in self.num_slots}
                for sid in self.num_slots:
                    spec = self.model.slots[sid]
                    if not (spec.lo <= vals[sid] <= spec.hi):
                        return "unknown", None
                for left, right, limit, _ in edges:
                    lv = 0 if left == 0 else vals[left]
                    rv = 0 if right == 0 else vals[right]
                    if lv - rv > limit:
                        return "unknown", None
                return "feasible", vals
            if it + 1 == nodes:
                v = last
                for _ in range(nodes):
                    self.step()
                    idx = pred[v]
                    if idx is None:
                        return "unknown", None
                    v = edges[idx][1]
                start = v
                cycle_tags: list[list[Any]] = []
                total = 0
                for _ in range(nodes):
                    self.step()
                    idx = pred[v]
                    if idx is None:
                        return "unknown", None
                    left, right, limit, tag = edges[idx]
                    if left != v:
                        return "unknown", None
                    cycle_tags.append(tag)
                    total += limit
                    v = right
                    if v == start:
                        break
                if v == start and total < 0 and 1 <= len(cycle_tags) <= len(self.model.slots) + 1:
                    return "contradiction", cycle_tags
                return "unknown", None
        return "unknown", None

    def _text_candidates(self, facts: list[tuple[str, str, bool, str]]):
        yield from ("", "a", "0", "1", "x")
        prefix = max((lit for op, lit, y, _ in facts if op == "starts_with" and y), key=len, default="")
        suffix = max((lit for op, lit, y, _ in facts if op == "ends_with" and y), key=len, default="")
        middles = list(dict.fromkeys(lit for op, lit, y, _ in facts if op == "contains" and y))
        for _, lit, y, _ in facts:
            if y:
                yield lit
            yield lit + "_alt"
            yield "alt_" + lit
        for k in range(min(len(prefix), len(suffix), 64), -1, -1):
            self.step()
            if prefix[len(prefix) - k:] == suffix[:k]:
                yield prefix + suffix[k:]
        size = sum(len(m) for m in middles) + len(prefix) + len(suffix)
        if size <= MAX_STRING_CHARS:
            yield prefix + "".join(middles) + suffix
            if size + len(middles) + 4 <= MAX_STRING_CHARS:
                for sep in ("x", "_", "0", " ", "-"):
                    self.step()
                    yield sep.join((prefix, *middles, suffix))
                    yield prefix + sep + "".join(middles) + suffix
                    yield "".join(middles) + sep + prefix + suffix

    def solve_strings(self, choices: dict[str, bool]) -> tuple[str, Any]:
        by_slot: dict[int, list[tuple[str, str, bool, str]]] = {}
        for aid, truth in choices.items():
            atom = self.model.atoms[aid]
            if atom.kind == "str":
                by_slot.setdefault(atom.left, []).append((atom.str_op, atom.literal, truth, aid))

        values: dict[int, str] = {}
        for sid, facts in by_slot.items():
            for i, (op1, lit1, y1, id1) in enumerate(facts):
                for op2, lit2, y2, id2 in facts[:i]:
                    self.step(1 + (len(lit1) + len(lit2)) // 256)
                    if self.model.atoms[id1].str_op == "equal" and y1 and self.model.atoms[id2].str_op == "equal" and y2 and lit1 != lit2:
                        return "contradiction", [id1, id2]
                    if _contradicts_pair((op1, lit1, y1), (op2, lit2, y2)):
                        return "contradiction", [id1, id2]

            eq_val = next((lit for op, lit, y, _ in facts if op == "equal" and y), None)
            if eq_val is not None:
                if all(holds(op, eq_val, lit) == y for op, lit, y, _ in facts):
                    values[sid] = eq_val
                    continue
                # Find the specific fact that contradicts eq_val
                eq_id = next(aid for op, _, y, aid in facts if op == "equal" and y)
                bad_id = next(aid for op, lit, y, aid in facts if holds(op, eq_val, lit) != y)
                return "contradiction", [eq_id, bad_id]

            found = None
            for cand in self._text_candidates(facts):
                self.step(1 + len(cand) // 256)
                if len(cand) <= MAX_STRING_CHARS and all(holds(op, cand, lit) == y for op, lit, y, _ in facts):
                    found = cand
                    break
            if found is None:
                return "unknown", None
            values[sid] = found
        return "feasible", values

    def reconstruct_args(self, num_vals: dict[int, int], str_vals: dict[int, str]) -> tuple[Any, ...]:
        map_entries: dict[int, dict[str, str]] = {}
        for probe in self.model.map_probes:
            dest = map_entries.setdefault(probe.map_slot, {})
            if probe.mode == "parse_int":
                ok_v = num_vals.get(probe.val.is_ok, 0)
                n_v = num_vals.get(probe.val.value_slot, 0)
                if ok_v == 1:
                    dest[probe.key] = str(n_v)
                else:
                    if parse_int_text(probe.default) is not None:
                        dest[probe.key] = "not_an_int"
            else:
                sv = str_vals.get(probe.val.slot, probe.default)
                if sv != probe.default:
                    dest[probe.key] = sv

        def build(val: Any) -> Any:
            if val is UNIT:
                return UNIT
            if isinstance(val, AtomRef):
                # Bool parameter/field encoded as bool_atom(slot): 0 - slot <= -1
                atom = self.model.atoms[val.atom_id]
                return num_vals.get(atom.right, 0) == 1
            if hasattr(val, "slot") and isinstance(val, EnumVal):
                idx = num_vals.get(val.slot, 0)
                return Variant(val.variants[idx], ())
            if hasattr(val, "slot") and hasattr(val, "offset"):
                return num_vals.get(val.slot, 0) + val.offset
            if isinstance(val, StrSlot):
                return str_vals.get(val.slot, "")
            if isinstance(val, OptVal):
                if num_vals.get(val.is_some, 0) == 1:
                    return Variant("Some", (build(val.payload),))
                return Variant("None")
            if isinstance(val, OpaqueMap):
                return FrozenMap.make(map_entries.get(val.slot, {}))
            if isinstance(val, OpaqueVal):
                if val.kind == "List":
                    return ()
                if val.kind == "Option":
                    return Variant("None")
                return ""
            if isinstance(val, RecordVal):
                return Record.make(val.type_name, {k: build(v) for k, v in val.fields})
            raise ValueError(f"cannot reconstruct witness for {val!r}")

        return tuple(build(shape) for _, shape in self.model.param_shapes)

    def _pick_split_atom(
        self, assumptions: tuple[Any, ...], claim: Any, choices: dict[str, bool]
    ) -> str | None:
        # 1. Split on unassigned atoms inside claim first (minimizes tree size).
        claim_atoms: list[str] = []
        self.collect_unassigned(claim, choices, claim_atoms, set())
        if claim_atoms:
            return claim_atoms[0]

        # 2. Claim is already False (or constant); look for forced assumption contradiction first.
        forced: dict[str, bool] = {}
        for a in assumptions:
            if self.eval_bool(a, choices) is None:
                self.collect_forced_literals(a, True, forced)
        forced_unassigned = {k: v for k, v in forced.items() if k not in choices}
        if forced_unassigned:
            probe = {**choices, **forced_unassigned}
            dkind, ddata = self.solve_diff(probe)
            if dkind == "contradiction":
                for tag in ddata:
                    if tag[0] == "atom" and tag[1] in forced_unassigned:
                        return tag[1]
            skind, sdata = self.solve_strings(probe)
            if skind == "contradiction":
                for aid in sdata:
                    if aid in forced_unassigned:
                        return aid

        # 3. Fallback: pick first unassigned atom in unevaluated assumptions.
        assump_atoms: list[str] = []
        seen: set[str] = set()
        for a in assumptions:
            if self.eval_bool(a, choices) is None:
                self.collect_unassigned(a, choices, assump_atoms, seen)
                if assump_atoms:
                    return assump_atoms[0]
        return None

    def prove_tree(
        self,
        assumptions: tuple[Any, ...],
        claim: Any,
        choices: dict[str, bool],
        depth: int = 0,
    ) -> tuple[str, Any]:
        self.step()
        for a in assumptions:
            if self.eval_bool(a, choices) is False:
                return "PROVED", {"op": "close", "kind": "off_spine"}
        if self.eval_bool(claim, choices) is True:
            return "PROVED", {"op": "close", "kind": "tautology"}

        dkind, ddata = self.solve_diff(choices)
        if dkind == "contradiction":
            return "PROVED", {"op": "close", "kind": "neg_cycle", "edges": ddata}
        skind, sdata = self.solve_strings(choices)
        if skind == "contradiction":
            return "PROVED", {"op": "close", "kind": "str_conflict", "atoms": sdata}

        aid = self._pick_split_atom(assumptions, claim, choices)
        if aid is None:
            if dkind == "feasible" and skind == "feasible":
                return "COUNTEREXAMPLE", self.reconstruct_args(ddata, sdata)
            return "UNKNOWN", "unresolved constraints without concrete counterexample"

        if depth >= MAX_NESTING_DEPTH:
            return "UNKNOWN", f"proof split depth exceeded limit ({MAX_NESTING_DEPTH})"

        choices[aid] = True
        try:
            yes_status, yes_val = self.prove_tree(assumptions, claim, choices, depth + 1)
        finally:
            del choices[aid]

        if yes_status == "COUNTEREXAMPLE":
            return "COUNTEREXAMPLE", yes_val

        choices[aid] = False
        try:
            no_status, no_val = self.prove_tree(assumptions, claim, choices, depth + 1)
        finally:
            del choices[aid]

        if yes_status == "PROVED" and no_status == "PROVED":
            return "PROVED", {"op": "split", "atom": aid, "yes": yes_val, "no": no_val}
        if no_status == "COUNTEREXAMPLE":
            return "COUNTEREXAMPLE", no_val
        if yes_status == "UNKNOWN":
            return "UNKNOWN", yes_val
        return "UNKNOWN", no_val


def _contradicts_pair(first: tuple[str, str, bool], second: tuple[str, str, bool]) -> bool:
    from ._literal_text import contradicts
    return contradicts(first, second)


def _sha256_text(text: str) -> str:
    import hashlib
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _clause_source_text(source: str, fn: Any, clause_1based: int) -> str | None:
    if not (1 <= clause_1based <= len(fn.ensures)):
        return None
    line = getattr(fn.ensures[clause_1based - 1], "line", 0)
    lines = source.splitlines()
    if 1 <= line <= len(lines):
        return lines[line - 1].strip()
    return None


def _format_runtime_val(v: Any) -> str:
    if isinstance(v, Variant):
        if not v.args:
            return v.name
        return f"{v.name}({', '.join(_format_runtime_val(a) for a in v.args)})"
    return repr(v)


def verify_policy_source(source: str, entry: str, *, budget: int = DEFAULT_BUDGET) -> VerificationResult:
    """Verify an AIR function offline, producing an independently checked proof or replayed counterexample."""
    sha = _sha256_text(source) if type(source) is str else ""
    try:
        model = extract_obligations(source, entry, budget=budget)
    except ExtractionError as exc:
        return VerificationResult(
            verdict="Inconclusive",
            reason_code=exc.reason_code,
            reason=exc.reason,
            entry=entry if type(entry) is str else "",
            source_sha256=sha,
        )

    solver = _Solver(model, model.budget_remaining)
    try:
        # 1. Entry eligibility check: prove empty or obtain a concrete input reaching a normal Ok result.
        empty_tree: dict[str, Any] | None = None
        admitted_witness_raw: list[Any] | None = None
        entry_status, entry_val = solver.prove_tree(model.entry_assumptions, False, {})
        if entry_status == "PROVED":
            empty_tree = entry_val
        elif entry_status == "COUNTEREXAMPLE":
            candidate_paths = [entry_val]
            # Also try paths that explicitly reach an Ok(...) return if initial witness hits Err(...).
            replay0 = _Replay(model.checked)
            res0 = replay0.call(model.entry, list(entry_val))
            if replay0.clause is not None:
                encoded = encode_witness_args(model, entry_val)
                return VerificationResult(
                    verdict="Refuted",
                    reason_code="REFUTED_POSTCONDITION",
                    reason=f"function '{entry}' broke ensures clause {replay0.clause} on replayed input",
                    entry=entry,
                    source_sha256=model.source_sha256,
                    eligibility="witnessed",
                    activation_eligible=False,
                    obligation_count=len(model.obligations),
                    failed_clause=replay0.clause,
                    failed_clause_text=_clause_source_text(source, model.fn, replay0.clause),
                    counterexample=encoded,
                    replay={
                        "engine": "python-interpreter",
                        "entry": entry,
                        "args": encoded,
                        "returned": _format_runtime_val(res0),
                        "failed_clause": replay0.clause,
                        "observed_root_ensures_violation": True,
                    },
                )
            if isinstance(res0, Variant) and res0.name == "Ok":
                admitted_witness_raw = encode_witness_args(model, entry_val)
            else:
                for ok_assump in model.ok_return_witness_paths:
                    st, ok_args = solver.prove_tree(ok_assump, False, {})
                    if st == "COUNTEREXAMPLE":
                        rep_ok = _Replay(model.checked)
                        res_ok = rep_ok.call(model.entry, list(ok_args))
                        if rep_ok.clause is not None:
                            encoded = encode_witness_args(model, ok_args)
                            return VerificationResult(
                                verdict="Refuted",
                                reason_code="REFUTED_POSTCONDITION",
                                reason=f"function '{entry}' broke ensures clause {rep_ok.clause} on replayed input",
                                entry=entry,
                                source_sha256=model.source_sha256,
                                eligibility="witnessed",
                                activation_eligible=False,
                                obligation_count=len(model.obligations),
                                failed_clause=rep_ok.clause,
                                failed_clause_text=_clause_source_text(source, model.fn, rep_ok.clause),
                                counterexample=encoded,
                                replay={
                                    "engine": "python-interpreter",
                                    "entry": entry,
                                    "args": encoded,
                                    "returned": _format_runtime_val(res_ok),
                                    "failed_clause": rep_ok.clause,
                                    "observed_root_ensures_violation": True,
                                },
                            )
                        if isinstance(res_ok, Variant) and res_ok.name == "Ok":
                            admitted_witness_raw = encode_witness_args(model, ok_args)
                            break

        # 2. Prove every extracted obligation or replay a genuine counterexample.
        cert: dict[str, Any] = {}
        first_unresolved: tuple[str, str, dict[str, Any] | None] | None = None
        entry_faulted = False

        for ob in model.obligations:
            status, val = solver.prove_tree(ob.assumptions, ob.claim, {})
            if status == "PROVED":
                cert[ob.key] = val
                continue
            if ob.route_tag.startswith("entry"):
                entry_faulted = True
            if status == "COUNTEREXAMPLE":
                if ob.kind == "unsupported":
                    if first_unresolved is None:
                        first_unresolved = (
                            "UNSUPPORTED_CONSTRUCT",
                            ob.detail or f"branch construct is outside {PROOF_SCOPE}",
                            None,
                        )
                    continue
                if ob.kind == "budget":
                    if first_unresolved is None:
                        first_unresolved = (
                            "BUDGET_EXHAUSTED",
                            ob.detail or "branch condition or route budget exceeded",
                            None,
                        )
                    continue
                replay = _Replay(model.checked)
                res = replay.call(model.entry, list(val))
                encoded = encode_witness_args(model, val)
                if replay.clause is not None:
                    return VerificationResult(
                        verdict="Refuted",
                        reason_code="REFUTED_POSTCONDITION",
                        reason=f"function '{entry}' broke ensures clause {replay.clause} on replayed input",
                        entry=entry,
                        source_sha256=model.source_sha256,
                        eligibility="witnessed",
                        activation_eligible=False,
                        obligation_count=len(model.obligations),
                        admitted_witness=admitted_witness_raw,
                        failed_clause=replay.clause,
                        failed_clause_text=_clause_source_text(source, model.fn, replay.clause),
                        counterexample=encoded,
                        replay={
                            "engine": "python-interpreter",
                            "entry": entry,
                            "args": encoded,
                            "returned": _format_runtime_val(res),
                            "failed_clause": replay.clause,
                            "observed_root_ensures_violation": True,
                        },
                    )
                if first_unresolved is None:
                    err_txt = str(res.args[0]) if isinstance(res, Variant) and res.name == "Err" and res.args else _format_runtime_val(res)
                    replay_info = {
                        "engine": "python-interpreter",
                        "entry": entry,
                        "args": encoded,
                        "returned": _format_runtime_val(res),
                        "failed_clause": None,
                        "observed_root_ensures_violation": False,
                    }
                    if ob.kind == "range" and "Int32 overflow" in err_txt:
                        first_unresolved = (
                            "ARITHMETIC_RANGE_UNPROVED",
                            f"intermediate or return Int32 arithmetic may overflow ({err_txt})",
                            replay_info,
                        )
                    elif err_txt.startswith("RuntimeFault:"):
                        first_unresolved = (
                            "EXECUTION_FAULT_OBSERVED",
                            f"execution fault observed during replay ({err_txt})",
                            replay_info,
                        )
                    else:
                        first_unresolved = (
                            "UNRESOLVED_OBLIGATION",
                            f"could not prove obligation '{ob.key}' or confirm postcondition violation (replay returned {err_txt})",
                            replay_info,
                        )
                continue
            if first_unresolved is None:
                first_unresolved = ("UNRESOLVED_OBLIGATION", str(val), None)

        if first_unresolved is not None:
            rcode, rmsg, rplay = first_unresolved
            eff_elig = "unknown" if (entry_faulted or admitted_witness_raw is None) else "witnessed"
            return VerificationResult(
                verdict="Inconclusive",
                reason_code=rcode,
                reason=rmsg,
                entry=entry,
                source_sha256=model.source_sha256,
                eligibility=eff_elig,
                activation_eligible=False,
                obligation_count=len(model.obligations),
                admitted_witness=None if entry_faulted else admitted_witness_raw,
                replay=rplay,
            )

        # 3. Package proof bundle and verify independently (never trust producer directly).
        if admitted_witness_raw is not None:
            elig = "witnessed"
        elif empty_tree is not None:
            elig = "proved_empty"
        else:
            return VerificationResult(
                verdict="Inconclusive",
                reason_code="NO_NORMAL_RESULT",
                reason="implication obligations closed, but no admitted input reached a normal Ok result",
                entry=entry,
                source_sha256=model.source_sha256,
                eligibility="unknown",
                activation_eligible=False,
                obligation_count=len(model.obligations),
            )

        bundle: dict[str, Any] = {
            "schema": PROOF_SCHEMA,
            "engine_version": PROOF_ENGINE_VERSION,
            "scope": PROOF_SCOPE,
            "source": model.source,
            "source_sha256": model.source_sha256,
            "entry": model.entry,
            "eligibility": elig,
            "certificate": cert,
        }
        if elig == "witnessed":
            bundle["admitted_witness"] = admitted_witness_raw
        else:
            bundle["empty_entry"] = empty_tree

        check = verify_proof_bundle(bundle, source, entry, require_non_vacuous=False, budget=budget)
        if not check.ok or check.snapshot is None:
            return VerificationResult(
                verdict="Inconclusive",
                reason_code=check.reason_code,
                reason=f"independent proof checker declined bundle: {check.reason}",
                entry=entry,
                source_sha256=model.source_sha256,
                eligibility=elig,
                activation_eligible=False,
                obligation_count=len(model.obligations),
            )

        snap = check.snapshot
        if snap.activation_eligible:
            return VerificationResult(
                verdict="Verified",
                reason_code="VERIFIED_WITNESSED",
                reason=f"independently verified {snap.obligation_count} obligation(s) with replayed admitted input",
                entry=entry,
                source_sha256=snap.source_sha256,
                eligibility=snap.eligibility,
                activation_eligible=True,
                obligation_count=snap.obligation_count,
                admitted_witness=snap.admitted_witness,
                replay={
                    "engine": "python-interpreter",
                    "entry": entry,
                    "args": snap.admitted_witness,
                    "returned": "Ok(...)",
                    "failed_clause": None,
                    "observed_root_ensures_violation": False,
                },
                proof_bundle=bundle,
            )

        return VerificationResult(
            verdict="Verified",
            reason_code="VERIFIED_VACUOUS",
            reason="entry preconditions are contradictory (vacuous); not eligible for proof-required activation",
            entry=entry,
            source_sha256=snap.source_sha256,
            eligibility=snap.eligibility,
            activation_eligible=False,
            obligation_count=snap.obligation_count,
            proof_bundle=bundle,
        )

    except _BudgetStop as exc:
        return VerificationResult(
            verdict="Inconclusive",
            reason_code="BUDGET_EXHAUSTED",
            reason=str(exc),
            entry=entry,
            source_sha256=model.source_sha256,
            obligation_count=len(model.obligations),
        )
