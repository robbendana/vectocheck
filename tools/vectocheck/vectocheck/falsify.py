"""Bounded property-based `ensures` falsifier for pure VectoCheck functions.

Synthesizes and mutates inputs for pure functions (`fn.ensures` and `not fn.effects`)
using literals and bounds extracted from the contract itself and from examples.json.
Never synthesizes mock return values for effectful functions.
"""
from __future__ import annotations

import random
import re
from typing import Any

from vectocheck_py.parser import (  # type: ignore
    Binary,
    Block,
    Call,
    ExprStmt,
    Field,
    FnDecl,
    If,
    Let,
    ListLit,
    ListOp,
    Lit,
    MatchExpr,
    Name,
    Pattern,
    RecordLit,
    RefinementDef,
    Return,
    Try,
    TypeRef,
    Unary,
    With,
)

from .air import INT32_MAX, INT32_MIN, UNIT, Err, FrozenMap, Interpreter, Problem, Record, Variant
from .examples import expand_examples
from .values import ValueError_, bind_args, plain

DEFAULT_TRIALS = 200
MAX_ATTEMPTS = 420
DEFAULT_FUEL = 10_000
DEFAULT_SEED = 0x5643_0600
_SEPS = ("_", "-", " ", "camel")


def _split_words(s: str) -> list[str]:
    spaced = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", s)
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", spaced)
    return [w.lower() for w in re.findall(r"[A-Za-z0-9]+", spaced) if w]


def _join_tokens(toks: list[str], sep: str) -> str:
    clean = [t for t in toks if t]
    if not clean:
        return ""
    if sep == "camel":
        head = clean[0].lower()
        tail = "".join(t[:1].upper() + t[1:].lower() for t in clean[1:])
        return head + tail
    return sep.join(clean)


def _add_unique(dst: list[Any], val: Any) -> None:
    if not any(type(x) is type(val) and x == val for x in dst):
        dst.append(val)


def _walk_pattern(pat: Pattern, strs: list[str], ints: list[int]) -> None:
    if pat.kind == "lit":
        if isinstance(pat.value, str):
            _add_unique(strs, pat.value)
        elif type(pat.value) is int:
            _add_unique(ints, pat.value)
    for a in pat.args:
        _walk_pattern(a, strs, ints)


def _walk_expr(e: Any, strs: list[str], ints: list[int], callees: list[str] | None = None) -> None:
    if e is None:
        return
    if isinstance(e, Lit):
        if isinstance(e.value, str):
            _add_unique(strs, e.value)
        elif type(e.value) is int:
            _add_unique(ints, e.value)
    elif isinstance(e, Unary):
        if e.op == "-" and isinstance(e.operand, Lit) and type(e.operand.value) is int:
            val = -e.operand.value
            if INT32_MIN <= val <= INT32_MAX:
                _add_unique(ints, val)
        _walk_expr(e.operand, strs, ints, callees)
    elif isinstance(e, Binary):
        _walk_expr(e.left, strs, ints, callees)
        _walk_expr(e.right, strs, ints, callees)
    elif isinstance(e, Field):
        _walk_expr(e.obj, strs, ints, callees)
    elif isinstance(e, Try):
        _walk_expr(e.expr, strs, ints, callees)
    elif isinstance(e, With):
        _walk_expr(e.obj, strs, ints, callees)
        for _, v in e.updates:
            _walk_expr(v, strs, ints, callees)
    elif isinstance(e, Call):
        if callees is not None and isinstance(e.callee, Name):
            _add_unique(callees, e.callee.ident)
        _walk_expr(e.callee, strs, ints, callees)
        for a in e.args:
            _walk_expr(a, strs, ints, callees)
    elif isinstance(e, ListLit):
        for item in e.items:
            _walk_expr(item, strs, ints, callees)
    elif isinstance(e, ListOp):
        _walk_expr(e.seq, strs, ints, callees)
        _walk_expr(e.body, strs, ints, callees)
    elif isinstance(e, RecordLit):
        for _, v in e.fields:
            _walk_expr(v, strs, ints, callees)
    elif isinstance(e, MatchExpr):
        _walk_expr(e.scrutinee, strs, ints, callees)
        for arm in e.arms:
            _walk_pattern(arm.pattern, strs, ints)
            if isinstance(arm.body, Block):
                _walk_block(arm.body, strs, ints, callees)
            else:
                _walk_expr(arm.body, strs, ints, callees)


def _walk_block(b: Block, strs: list[str], ints: list[int], callees: list[str] | None = None) -> None:
    for s in b.stmts:
        if isinstance(s, Let):
            _walk_expr(s.value, strs, ints, callees)
        elif isinstance(s, Return):
            _walk_expr(s.value, strs, ints, callees)
        elif isinstance(s, ExprStmt):
            _walk_expr(s.expr, strs, ints, callees)
        elif isinstance(s, If):
            _walk_expr(s.cond, strs, ints, callees)
            _walk_block(s.then, strs, ints, callees)
            if s.orelse is not None:
                _walk_block(s.orelse, strs, ints, callees)
        elif isinstance(s, MatchExpr):
            _walk_expr(s, strs, ints, callees)


def _int_from_expr(e: Any, module: Any) -> int | None:
    if isinstance(e, Lit) and type(e.value) is int:
        return e.value
    if isinstance(e, Unary) and e.op == "-" and isinstance(e.operand, Lit) and type(e.operand.value) is int:
        v = -e.operand.value
        return v if INT32_MIN <= v <= INT32_MAX else None
    if isinstance(e, Name) and e.ident in getattr(module, "consts", {}):
        return _int_from_expr(module.consts[e.ident].value, module)
    return None


def _refinement_bounds(pred: Any, module: Any) -> tuple[int | None, int | None, list[int]]:
    """Extract conservative lower/upper bounds and edge ints from `self` comparisons."""
    lo: int | None = None
    hi: int | None = None
    edges: list[int] = []

    def walk(e: Any) -> None:
        nonlocal lo, hi
        if not isinstance(e, Binary):
            return
        if e.op == "and":
            walk(e.left)
            walk(e.right)
            return
        if e.op not in (">=", "<=", ">", "<"):
            return
        flip = {"<": ">", "<=": ">=", ">": "<", ">=": "<="}
        op = e.op
        val = None
        if isinstance(e.left, Name) and e.left.ident == "self":
            val = _int_from_expr(e.right, module)
        elif isinstance(e.right, Name) and e.right.ident == "self":
            val = _int_from_expr(e.left, module)
            op = flip[op]
        if val is None:
            return
        for d in (-1, 0, 1):
            c = val + d
            if INT32_MIN <= c <= INT32_MAX:
                _add_unique(edges, c)
        if op == ">=":
            lo = val if lo is None else max(lo, val)
        elif op == ">":
            b = min(val + 1, INT32_MAX)
            lo = b if lo is None else max(lo, b)
        elif op == "<=":
            hi = val if hi is None else min(hi, val)
        elif op == "<":
            b = max(val - 1, INT32_MIN)
            hi = b if hi is None else min(hi, b)

    walk(pred)
    return lo, hi, edges


def _collect_fn_context(fn: FnDecl, module: Any, cases: list[dict]) -> dict[str, Any]:
    ensures_strs: list[str] = []
    ensures_ints: list[int] = []
    for e in fn.ensures:
        _walk_expr(e, ensures_strs, ensures_ints)

    const_strs: list[str] = []
    const_ints: list[int] = []
    for k in getattr(module, "consts", {}).values():
        _walk_expr(k.value, const_strs, const_ints)

    helper_strs: list[str] = []
    helper_ints: list[int] = []
    visited: set[str] = {fn.name}
    queue: list[FnDecl] = [fn]
    while queue:
        cur = queue.pop(0)
        callees: list[str] = []
        for req in cur.requires:
            _walk_expr(req, helper_strs, helper_ints, callees)
        _walk_block(cur.body, helper_strs, helper_ints, callees)
        for cname in callees:
            if cname not in visited and cname in module.functions:
                callee = module.functions[cname]
                if not callee.effects:
                    visited.add(cname)
                    queue.append(callee)

    ex_tuples: list[list[Any]] = []
    ex_by_param: dict[str, list[Any]] = {p.name: [] for p in fn.params}
    ex_strs: list[str] = []
    ex_words: list[str] = []
    ex_ints: list[int] = []
    other_words: list[str] = []

    def harvest_json_val(v: Any, words_out: list[str]) -> None:
        if isinstance(v, str):
            _add_unique(ex_strs, v)
            for w in _split_words(v):
                _add_unique(words_out, w)
        elif type(v) is int:
            _add_unique(ex_ints, v)
        elif isinstance(v, list):
            for x in v[:20]:
                harvest_json_val(x, words_out)
        elif isinstance(v, dict):
            for k, x in list(v.items())[:20]:
                for w in _split_words(str(k)):
                    _add_unique(words_out, w)
                harvest_json_val(x, words_out)

    for c in cases:
        if not isinstance(c, dict):
            continue
        is_fn = c.get("entry") == fn.name
        raw_args = c.get("args")
        if is_fn:
            try:
                bound = bind_args(fn, raw_args if raw_args is not None else [], module)
                ex_tuples.append(bound)
                for p, val in zip(fn.params, bound):
                    _add_unique(ex_by_param[p.name], val)
            except (ValueError_, RecursionError):
                pass
        harvest_json_val(raw_args, ex_words if is_fn else other_words)

    for w in other_words:
        _add_unique(ex_words, w)

    return {
        "ensures_strs": ensures_strs,
        "ensures_ints": ensures_ints,
        "const_strs": const_strs,
        "const_ints": const_ints,
        "helper_strs": helper_strs,
        "helper_ints": helper_ints,
        "ex_tuples": ex_tuples,
        "ex_by_param": ex_by_param,
        "ex_strs": ex_strs,
        "ex_words": ex_words,
        "ex_ints": ex_ints,
    }


def _string_candidates(param_name: str, ctx: dict[str, Any], rng: random.Random) -> list[str]:
    ensures_lits = [s for s in ctx["ensures_strs"] if 0 < len(s) <= 32]
    const_lits = [s for s in ctx["const_strs"] if 0 < len(s) <= 32]
    helper_lits = [s for s in ctx["helper_strs"] if 0 < len(s) <= 32]
    param_ex = [v for v in ctx["ex_by_param"].get(param_name, []) if isinstance(v, str)]
    all_ex = param_ex + [s for s in ctx["ex_strs"] if s not in param_ex]

    out: list[str] = []
    for s in ensures_lits:
        _add_unique(out, s)
    for s in const_lits[:16] + helper_lits[:16] + param_ex[:12]:
        _add_unique(out, s)
    for s in ("", " ", "0", "-1", "1"):
        _add_unique(out, s)

    ensures_tokens: list[str] = []
    for s in ensures_lits[:8]:
        ws = _split_words(s)
        _add_unique(ensures_tokens, ws[0] if len(ws) == 1 else s)

    context_words: list[str] = []
    for w in ctx["ex_words"][:20]:
        _add_unique(context_words, w)
    for s in const_lits[:20] + helper_lits[:24]:
        for w in _split_words(s):
            _add_unique(context_words, w)
    if not context_words:
        context_words = ["a", "b", "c"]
    neutral_words = [w for w in context_words if w not in ensures_tokens] or context_words

    # 1. Splice ensures literals before last 2 tokens and middle of existing example strings.
    w_fill = neutral_words[0]
    w_fill2 = neutral_words[1] if len(neutral_words) > 1 else w_fill
    for base_s in all_ex[:12]:
        toks = _split_words(base_s)
        for lit in ensures_tokens[:5]:
            spliced_lists: list[list[str]] = []
            if len(toks) >= 3:
                spliced_lists.append(toks[:-2] + [lit] + toks[-2:])
            elif len(toks) == 2:
                spliced_lists.append([toks[0], lit, toks[1], w_fill])
                spliced_lists.append([lit] + toks)
            elif len(toks) == 1:
                spliced_lists.append([toks[0], lit, w_fill, w_fill2])
            if toks:
                mid = len(toks) // 2
                spliced_lists.append(toks[:mid] + [lit] + toks[mid:])
            else:
                half = len(base_s) // 2
                _add_unique(out, base_s[:half] + lit + base_s[half:])
            for sp in spliced_lists:
                for sep in _SEPS:
                    _add_unique(out, _join_tokens(sp, sep))

    # 2. Systematic 2/3/4-token joins placing ensures literals at front, middle, and end.
    for lit in ensures_tokens[:6]:
        w0 = neutral_words[0]
        w1 = neutral_words[1] if len(neutral_words) > 1 else w0
        w2 = neutral_words[2] if len(neutral_words) > 2 else w1
        patterns = [
            [lit, w0],
            [w0, lit],
            [lit, w0, w1],
            [w0, lit, w1],
            [w0, w1, lit],
            [lit, w0, w1, w2],
            [w0, lit, w1, w2],
            [w0, w1, lit, w2],
        ]
        for pat in patterns:
            for sep in _SEPS:
                _add_unique(out, _join_tokens(pat, sep))

    # 3. Deterministic random multi-token combinations & splices.
    word_pool = (ensures_tokens + context_words)[:36]
    if word_pool:
        for _ in range(48):
            k = rng.choice((2, 3, 4))
            toks = [rng.choice(word_pool) for _ in range(k)]
            if ensures_tokens and rng.random() < 0.7:
                pos = rng.randrange(k)
                toks[pos] = rng.choice(ensures_tokens)
            _add_unique(out, _join_tokens(toks, rng.choice(_SEPS)))

    return out


def _int_candidates(param_name: str, lo: int | None, hi: int | None, ctx: dict[str, Any], rng: random.Random) -> list[int]:
    raw: list[int] = []
    for src in (ctx["ensures_ints"], ctx["const_ints"], ctx["helper_ints"],
                [v for v in ctx["ex_by_param"].get(param_name, []) if type(v) is int],
                ctx["ex_ints"]):
        for v in src[:16]:
            for d in (0, -1, 1):
                c = v + d
                if INT32_MIN <= c <= INT32_MAX:
                    _add_unique(raw, c)
    for c in (0, 1, -1, 2, -2, 10, 100, -100, INT32_MIN, INT32_MAX):
        _add_unique(raw, c)
    if lo is not None:
        for d in (0, 1, -1):
            if INT32_MIN <= lo + d <= INT32_MAX:
                _add_unique(raw, lo + d)
    if hi is not None:
        for d in (0, -1, 1):
            if INT32_MIN <= hi + d <= INT32_MAX:
                _add_unique(raw, hi + d)
    in_bounds = [v for v in raw if (lo is None or v >= lo) and (hi is None or v <= hi)]
    r_lo = lo if lo is not None else -10_000
    r_hi = hi if hi is not None else 10_000
    if r_lo <= r_hi:
        span_lo = max(r_lo, -1_000_000)
        span_hi = min(r_hi, 1_000_000)
        if span_lo > span_hi:
            span_lo, span_hi = r_lo, r_hi
        if not in_bounds:
            _add_unique(in_bounds, r_lo)
            _add_unique(in_bounds, r_hi)
            _add_unique(in_bounds, (r_lo + r_hi) // 2)
        for _ in range(24):
            _add_unique(in_bounds, rng.randint(span_lo, span_hi))
    return in_bounds or raw


def _json_candidates(param_name: str, ctx: dict[str, Any], rng: random.Random) -> list[Variant]:
    out: list[Variant] = [
        Variant("JObj", (FrozenMap.make({}),)),
        Variant("JNull"),
        Variant("JList", ((),)),
        Variant("JBool", (False,)),
        Variant("JBool", (True,)),
        Variant("JInt", (0,)),
        Variant("JStr", ("",)),
    ]
    for v in ctx["ex_by_param"].get(param_name, []):
        if isinstance(v, Variant) and v not in out:
            out.append(v)

    keys = []
    for s in ctx["ensures_strs"][:6] + ctx["const_strs"][:8] + ctx["helper_strs"][:12] + ctx["ex_words"][:8]:
        if s and len(s) <= 40:
            _add_unique(keys, s)
    vals: list[Variant] = [
        Variant("JNull"),
        Variant("JBool", (True,)),
        Variant("JBool", (False,)),
        Variant("JInt", (1,)),
        Variant("JStr", (keys[0] if keys else "x",)),
        Variant("JList", ((),)),
        Variant("JObj", (FrozenMap.make({}),)),
    ]
    for k in keys[:8]:
        v = rng.choice(vals)
        item = Variant("JObj", (FrozenMap.make({k: v}),))
        if item not in out:
            out.append(item)
    return out


def _synth_pool(t: TypeRef, param_name: str, module: Any, ctx: dict[str, Any], rng: random.Random,
                depth: int = 0, lo: int | None = None, hi: int | None = None) -> list[Any]:
    ex_vals = [v for v in ctx["ex_by_param"].get(param_name, [])] if depth == 0 else []
    n = t.name
    if n == "Int32":
        return _int_candidates(param_name, lo, hi, ctx, rng)
    if n == "Bool":
        return [False, True]
    if n == "Unit":
        return [UNIT]
    if n == "String":
        return _string_candidates(param_name, ctx, rng)
    if n == "Json":
        return _json_candidates(param_name, ctx, rng)
    if n == "List":
        if depth >= 3:
            return [()]
        elems = _synth_pool(t.args[0], param_name, module, ctx, rng, depth + 1)
        out = list(ex_vals)
        _add_unique(out, ())
        for e in elems[:6]:
            _add_unique(out, (e,))
        if len(elems) >= 2:
            _add_unique(out, (elems[0], elems[1]))
            for _ in range(6):
                ln = rng.randint(1, 3)
                _add_unique(out, tuple(rng.choice(elems[:12]) for _ in range(ln)))
        return out
    if n == "Option":
        if depth >= 3:
            return [Variant("None")]
        inner = _synth_pool(t.args[0], param_name, module, ctx, rng, depth + 1)
        out = list(ex_vals)
        _add_unique(out, Variant("None"))
        for v in inner[:8]:
            _add_unique(out, Variant("Some", (v,)))
        return out
    if n == "Result":
        if depth >= 3:
            return [Variant("Err", ("err",))]
        ok_vals = _synth_pool(t.args[0], param_name, module, ctx, rng, depth + 1)
        err_vals = _synth_pool(t.args[1], param_name, module, ctx, rng, depth + 1)
        out = list(ex_vals)
        for v in ok_vals[:6]:
            _add_unique(out, Variant("Ok", (v,)))
        for v in err_vals[:4]:
            _add_unique(out, Variant("Err", (v,)))
        return out
    if n == "Map":
        if depth >= 3:
            return [FrozenMap.make({})]
        ks = _synth_pool(t.args[0], param_name, module, ctx, rng, depth + 1)
        vs = _synth_pool(t.args[1], param_name, module, ctx, rng, depth + 1)
        out = list(ex_vals)
        _add_unique(out, FrozenMap.make({}))
        for k in ks[:6]:
            for v in vs[:3]:
                _add_unique(out, FrozenMap.make({k: v}))
        return out

    td = module.types.get(n)
    if td is None:
        return ex_vals
    defn = td.definition
    if isinstance(defn, RefinementDef):
        r_lo, r_hi, edges = _refinement_bounds(defn.predicate, module)
        if lo is not None:
            r_lo = lo if r_lo is None else max(r_lo, lo)
        if hi is not None:
            r_hi = hi if r_hi is None else min(r_hi, hi)
        pool = _synth_pool(defn.base, param_name, module, ctx, rng, depth, r_lo, r_hi)
        if defn.base.name == "Int32":
            for e in reversed(edges):
                if (r_lo is None or e >= r_lo) and (r_hi is None or e <= r_hi):
                    if e in pool:
                        pool.remove(e)
                    pool.insert(0, e)
        return pool
    if hasattr(defn, "fields"):
        if depth >= 3:
            return ex_vals
        field_pools = [(f, _synth_pool(ft, f, module, ctx, rng, depth + 1)) for f, ft in defn.fields]
        out = list(ex_vals)
        if all(p for _, p in field_pools):
            _add_unique(out, Record.make(n, {f: p[0] for f, p in field_pools}))
            for _ in range(12):
                _add_unique(out, Record.make(n, {f: rng.choice(p[:10]) for f, p in field_pools}))
        return out
    if hasattr(defn, "variants"):
        out = list(ex_vals)
        for vname, vargs in defn.variants:
            if not vargs:
                _add_unique(out, Variant(vname))
            elif depth < 3:
                arg_pools = [_synth_pool(at, param_name, module, ctx, rng, depth + 1) for at in vargs]
                if all(arg_pools):
                    _add_unique(out, Variant(vname, tuple(p[0] for p in arg_pools)))
                    for _ in range(4):
                        _add_unique(out, Variant(vname, tuple(rng.choice(p[:8]) for p in arg_pools)))
        return out
    return ex_vals


def _short_val(v: Any) -> str:
    try:
        s = repr(plain(v))
    except Exception:
        s = repr(v)
    return s if len(s) <= 80 else s[:77] + "..."


def _args_key(args: list[Any]) -> tuple:
    return tuple((type(a).__name__, a) for a in args)


def falsify_ensures(
    checked: Any,
    examples: Any,
    trials: int = DEFAULT_TRIALS,
    fuel: int = DEFAULT_FUEL,
    seed: int = DEFAULT_SEED,
) -> list[Problem]:
    """Run bounded property-based tests against pure functions with `ensures` clauses."""
    module = checked.module
    targets = [module.functions[name] for name in module.order if module.functions[name].ensures and not module.functions[name].effects]
    if not targets:
        return []
    cases: list[dict] = []
    if isinstance(examples, list):
        expanded, _ = expand_examples(examples)
        cases = [c for c in expanded if isinstance(c, dict)]

    # Pure functions cannot call capabilities, so a closed Err binding suffices for Interpreter.__init__.
    dummy_caps = {c: (lambda *a, c=c: Err("UnexpectedCapCall")) for c in module.caps}
    problems: list[Problem] = []

    for idx, fn in enumerate(targets):
        rng = random.Random(seed + idx)
        interp = Interpreter(checked, dummy_caps, fuel=fuel)
        if not fn.params:
            res = interp.call(fn.name, [])
            if isinstance(res, Variant) and res.name == "Err" and res.args and isinstance(res.args[0], str):
                if "EnsuresViolated:" in res.args[0]:
                    problems.append(Problem("examples", "X_ENSURES_VIOLATED",
                                            f"`{fn.name}()` broke its own `ensures` promise ({res.args[0]})",
                                            fn.line, fn.name))
            continue

        ctx = _collect_fn_context(fn, module, cases)
        pools = [_synth_pool(p.type, p.name, module, ctx, rng) for p in fn.params]
        if any(not p for p in pools):
            continue

        # Build prioritized trial queue: first single-param sweeps over neutral/example anchors, then random mixes.
        anchors: list[list[Any]] = [[p[0] for p in pools]]
        for ex_arg in ctx["ex_tuples"][:6]:
            if ex_arg not in anchors:
                anchors.append(ex_arg)

        candidates: list[list[Any]] = []
        seen: set[tuple] = set()

        def enqueue(args: list[Any]) -> None:
            k = _args_key(args)
            if k not in seen:
                seen.add(k)
                candidates.append(args)

        for anchor in anchors[:3]:
            enqueue(list(anchor))
            for pi, pool in enumerate(pools):
                for val in pool[:48]:
                    cand = list(anchor)
                    cand[pi] = val
                    enqueue(cand)

        for _ in range(MAX_ATTEMPTS):
            if len(candidates) >= MAX_ATTEMPTS:
                break
            cand = []
            for pi, pool in enumerate(pools):
                head = pool[: min(len(pool), 24)]
                if rng.random() < 0.75:
                    cand.append(rng.choice(head))
                else:
                    cand.append(rng.choice(pool))
            enqueue(cand)

        executed = 0
        for args in candidates[:MAX_ATTEMPTS]:
            if executed >= trials:
                break
            res = interp.call(fn.name, args)
            if isinstance(res, Variant) and res.name == "Err" and res.args and isinstance(res.args[0], str):
                msg = res.args[0]
                if msg.startswith("RequiresViolated:") or "does not conform to" in msg:
                    continue
                executed += 1
                if "EnsuresViolated:" in msg:
                    preview = ", ".join(f"{p.name}={_short_val(a)}" for p, a in zip(fn.params, args))
                    problems.append(Problem(
                        "examples",
                        "X_ENSURES_VIOLATED",
                        f"`{fn.name}({preview})` broke its own `ensures` promise ({msg})",
                        fn.line,
                        fn.name,
                    ))
                    break
            else:
                executed += 1

    return problems
