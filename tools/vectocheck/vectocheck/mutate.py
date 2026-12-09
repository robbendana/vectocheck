"""Mutation check: how strong are the examples?

Makes small, deliberate changes to the contract, one at a time (flip `>=` to `>`, `and` to `or`,
`true` to `false`, a number by one, a string to "", one verdict for another), keeps the ones that
still verify, and runs every example against each. A mutant the examples catch is "killed". One
that passes every example "survives": the contract could be wrong in that exact way and no example
would notice. Survivors show where an example is missing, usually at a boundary.

Mutants are built from the lexer's tokens, so a change never lands inside a comment, and every
mutant is a whole program that went through the same checker.

The same run checks the rules themselves. A rule (each `requires` and `ensures` clause, and each
property in examples.json) only counts once it has been seen failing: on an example, or on at
least one mutant. A rule nothing ever breaks is vacuous. It may be true, but passing it proves
nothing, because it would pass on a wrong contract too.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from vectocheck_py.lexer import tokenize  # type: ignore

from .air import check_contract
from .examples import expand_examples, run_example

MAX_MUTANTS = 400
SWAP = {"==": "!=", "!=": "==", "<": "<=", "<=": "<", ">": ">=", ">=": ">", "+": "-", "-": "+",
        "and": "or", "or": "and", "true": "false", "false": "true"}


@dataclass
class Mutant:
    line: int
    before: str
    after: str
    source: str

    @property
    def label(self) -> str:
        return f"line {self.line}: `{self.before}` -> `{self.after or '(removed)'}`"


@dataclass
class MutationReport:
    total: int = 0
    killed: int = 0
    stillborn: int = 0                         # mutants that no longer verify (the checker caught them)
    survivors: list[tuple[Mutant, str]] = field(default_factory=list)
    # Mutants that only change a detail an example said doesn't matter: a different detail inside the same outcome kind where the
    # example expects {"ok_kind": ...}. Not gaps, so they count neither as caught nor as surviving.
    label_only: list[tuple[Mutant, str]] = field(default_factory=list)
    capped: bool = False
    rules: list["Rule"] = field(default_factory=list)

    @property
    def vacuous(self) -> list["Rule"]:
        return [r for r in self.rules if r.seen_failing is None]

    @property
    def score(self) -> int:
        live = self.killed + len(self.survivors)
        return 100 if live == 0 else round(100 * self.killed / live)

    def as_dict(self) -> dict:
        return {"mutants": self.total, "killed": self.killed, "survived": len(self.survivors),
                "did_not_verify": self.stillborn, "score_percent": self.score, "capped": self.capped,
                "label_only": [{"line": m.line, "change": f"{m.before} -> {m.after}", "source_line": src}
                               for m, src in self.label_only],
                "survivors": [{"line": m.line, "change": f"{m.before} -> {m.after}", "source_line": src}
                              for m, src in self.survivors],
                "rules": [{"rule": r.rid, "line": r.line, "text": r.text, "seen_failing": r.seen_failing}
                          for r in self.rules],
                "vacuous": [r.rid for r in self.vacuous]}

    def render(self, show: int = 25) -> str:
        out = [f"Mutation check: {self.total} small changes to the contract. {self.stillborn} no longer verify, "
               f"{self.killed} were caught by an example, {len(self.survivors)} survived. "
               f"Score {self.score}% of verifying mutants caught."]
        if self.label_only:
            out[0] += (f" {len(self.label_only)} more only change the details of an outcome your examples say "
                       "don't matter (ok_kind: any details will do), so they are not gaps.")
        if self.capped:
            out.append(f"(Stopped at {MAX_MUTANTS} mutants.)")
        if self.survivors:
            out.append("Each survivor is a way the contract could be wrong that no example notices. "
                       "Add an example that tells the two apart (often at a boundary), or decide it doesn't matter:")
            for m, src in self.survivors[:show]:
                out.append(f"- {m.label}   {src}")
            if len(self.survivors) > show:
                out.append(f"- ... and {len(self.survivors) - show} more")
        else:
            out.append("Every verifying mutant was caught: the examples pin the contract down.")
        if self.rules:
            out.append(f"Rules: {len(self.rules) - len(self.vacuous)} of {len(self.rules)} seen failing on an example "
                       "or a mutant.")
            if self.vacuous:
                out.append("Vacuous: nothing ever breaks these, so passing them proves nothing. Make the rule "
                           "say more, or add an example that gets near its edge:")
                for r in self.vacuous:
                    out.append(f"- {r.rid}{f' (line {r.line})' if r.line else ''}: {r.text}")
        return "\n".join(out)


@dataclass
class Rule:
    rid: str          # "ensures spots_left 1", "requires rsvp 1", "property anything that can send asks first"
    line: int
    text: str
    seen_failing: str | None = None      # what first broke it, or None while vacuous


def rules(source: str, checked: Any, examples: Any) -> list[Rule]:
    """The contract's requires/ensures clauses, then examples.json's properties, in source order."""
    lines = source.splitlines()
    toks = tokenize(source)
    out: list[Rule] = []
    for f in sorted(checked.module.functions.values(), key=lambda f: f.line):
        heads = [t for t in toks if t.kind != "string" and t.text in ("requires", "ensures")
                 and f.line <= t.line < f.body.line]
        ends = [t.line for t in heads[1:]] + [f.body.line]
        clauses = [(t, " ".join(x.strip() for x in lines[t.line - 1:max(t.line, end - 1)])) for t, end in zip(heads, ends)]
        for kind in ("requires", "ensures"):
            for i, (t, text) in enumerate([c for c in clauses if c[0].text == kind], 1):
                text = text if len(text) <= 160 else text[:157] + "..."
                out.append(Rule(f"{kind} {f.name} {i}", t.line, text))
    for ex in examples if isinstance(examples, list) else []:
        if isinstance(ex, dict) and "property" in ex:
            out.append(Rule(f"property {ex['property']}", 0, str(ex.get("says", ex["property"]))))
    return out


def _string_end(src: str, start: int) -> int:
    i = start + 1
    while i < len(src):
        if src[i] == "\\":
            i += 2
            continue
        if src[i] == '"':
            return i + 1
        i += 1
    return len(src)


def mutants(source: str, checked: Any) -> list[Mutant]:
    toks = tokenize(source)
    starts = [0]
    for i, c in enumerate(source):
        if c == "\n":
            starts.append(i + 1)
    mod = checked.module
    # Only the code a run executes: function bodies and refinement predicates. Mutating a signature
    # or a `requires`/`ensures` header changes the promise, not the logic.
    body_lines: set[int] = set()
    for f in mod.functions.values():
        start_line = f.body.line
        end_line = getattr(f, "end_line", None)
        if end_line is None:
            depth = 0
            started = False
            for tok in toks:
                if tok.kind == "eof" or tok.line < start_line:
                    continue
                if tok.kind != "string" and tok.text == "{":
                    depth += 1
                    started = True
                elif tok.kind != "string" and tok.text == "}" and started:
                    depth -= 1
                    if depth == 0:
                        end_line = tok.line
                        break
        if end_line is None:
            end_line = start_line
        body_lines.update(range(start_line, end_line + 1))
    for td in mod.types.values():
        if hasattr(td.definition, "predicate"):
            body_lines.add(td.line)
    # Constants are data the logic reads: a word dropped from a shared list ("" instead of "send")
    # must be caught too, or the word was never needed.
    for k in getattr(mod, "consts", {}).values():
        body_lines.update(range(k.line, k.end_line + 1))
    variants = {}
    for td in mod.types.values():
        vs = getattr(td.definition, "variants", None)
        if vs:
            nullary = [v for v, a in vs if not a]
            for i, v in enumerate(nullary):
                if len(nullary) > 1:
                    variants[v] = nullary[(i + 1) % len(nullary)]
    out: list[Mutant] = []
    prev = None
    for t in toks:
        if t.kind == "eof" or t.line not in body_lines:
            prev = t
            continue
        off = starts[t.line - 1] + t.col - 1
        if t.kind == "string":
            end = _string_end(source, off)
            text = source[off:end]
            repl = ['""'] if text != '""' else ['"x"']
        else:
            end = off + len(t.text)
            text = t.text
            repl = []
            is_binary_op = prev is not None and (
                prev.kind in ("int", "string")
                or (prev.kind == "ident" and prev.text not in ("return", "and", "or", "not", "if", "else", "match", "where", "with"))
                or prev.text in (")", "]", "}", "?")
            )
            if text in SWAP and not (text in ("+", "-") and not is_binary_op):
                repl.append(SWAP[text])
            if text == "not":
                repl.append("")
            if t.kind == "int":
                repl.append(str(t.value + 1))
                if t.value > 0:
                    repl.append(str(t.value - 1))
            if t.kind == "ident" and text in variants:
                repl.append(variants[text])
        for r in repl:
            out.append(Mutant(t.line, text, r, source[:off] + r + source[end:]))
        prev = t
    return out


def mutation_check(source: str, checked: Any, examples: Any, limits: dict[str, int] | None = None) -> MutationReport:
    rep = MutationReport()
    groups: list[tuple[str | None, list[Any]]] = []          # (property rule id or None, its cases)
    for ex in examples if isinstance(examples, list) else []:
        cases, problems = expand_examples([ex])
        if problems:
            raise ValueError(problems[0].message)
        groups.append((f"property {ex['property']}" if isinstance(ex, dict) and "property" in ex else None, cases))
    rep.rules = rules(source, checked, examples)
    by_id = {r.rid: r for r in rep.rules}

    def note(rid: str, why: str) -> None:
        r = by_id.get(rid)
        if r is not None and r.seen_failing is None:
            r.seen_failing = why

    original: dict[int, Any] = {}                # what the real contract gives on each ok_kind case
    for _, cases in groups:                      # a requires/ensures an example already trips is not vacuous
        for c in cases:
            if isinstance(c, dict):
                r0 = run_example(checked, c, limits)
                for t in r0.tripped:
                    note(t, f"example '{c.get('name', '?')}'")
                if isinstance(c.get("expect"), dict) and "ok_kind" in c["expect"]:
                    original[id(c)] = r0.result
    kind_cases = [c for _, cases in groups for c in cases if id(c) in original]
    lines = source.splitlines()
    ms = mutants(source, checked)
    if len(ms) > MAX_MUTANTS:
        ms, rep.capped = ms[:MAX_MUTANTS], True
    for m in ms:
        rep.total += 1
        mc, prob = check_contract(m.source)
        if prob is not None:
            rep.stillborn += 1
            continue
        # Once every rule has been seen failing, the first failing case settles the mutant.
        thorough = any(r.seen_failing is None for r in rep.rules)
        killed = False
        for prop, cases in groups:
            for c in cases:
                if not isinstance(c, dict):
                    continue
                r = run_example(mc, c, limits)
                for t in r.tripped:
                    note(t, f"mutant {m.label}")
                if not r.passed:
                    killed = True
                    if prop is not None:
                        note(prop, f"mutant {m.label}")
                if killed and not thorough:
                    break
            if killed and not thorough:
                break
        if killed:
            rep.killed += 1
        else:
            src = lines[m.line - 1].strip() if m.line <= len(lines) else ""
            # A survivor that changes an ok_kind case's answer only changed details the person said don't
            # matter (the example passed, so the outcome is the same). One that changes nothing is a gap.
            if any(run_example(mc, c, limits).result != original[id(c)] for c in kind_cases):
                rep.label_only.append((m, src))
            else:
                rep.survivors.append((m, src))
    return rep
