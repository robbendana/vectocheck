"""Is this what you meant? Concrete questions a person can answer, and their answers kept as examples.

A contract can verify, and every example can pin it down, and it can still be the wrong rule: the AI
wrote the examples from its own guess. A person who can't read the contract will say "looks right" to
a summary. So instead of a summary to approve, this module asks about concrete situations, in plain
words, each with the answer the contract gives today:

  "If someone runs review with name = "get_and_delete", the contract answers AlwaysAsk. Is that what
   you want?"

Questions come from the files, not from a model, and the ones most likely to hide a wrong guess come
first:

  unpinned    a surviving mutant (a slightly different contract every example still passes) and an
              input where the two disagree. Nobody has decided this case yet; the person decides it.
  surprising  a real value (from a corpus) that looks like an example but gets a different answer.
  safety      an example that promises something never happens (forbid_calls) or that refuses.
  boundary    an example exactly at, or one away from, a number in the contract.
  outcome     one example for each kind of answer, so the person sees every decision at least once.

The person's answers go back through `record()`. Each answer becomes a row of the table
"confirmed by the person (<entry>)" in examples.json, with the person's own words. A "yes" pins the
contract's answer. A "no" records what the person wants instead, so the example fails until the
contract is changed: a contradiction is a failing example, never a note that gets lost.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any

from vectocheck_py.lexer import tokenize  # type: ignore

from .air import check_contract
from .examples import MAX_EXAMPLES, _mock_bindings, _Tracer, expand_examples
from .values import ValueError_, bind_args, to_json

CONFIRMED = "confirmed by the person"
KINDS = ("unpinned", "surprising", "safety", "boundary", "outcome")
MUST_ANSWER = ("unpinned", "surprising", "safety")     # open questions of these kinds keep "confirmed" open
MAX_QUESTIONS = 30             # decisions (a group of look-alikes counts once) kept per round
MAX_CONSIDERED = 400          # questions found before look-alikes are grouped
PROBE_BUDGET = 3_000          # contract runs spent looking for inputs where a mutant disagrees
MAX_SURVIVORS = 60
MAX_WORDS = 300               # characters of the person's words kept in an example


class ConfirmError(Exception):
    pass


@dataclass
class Question:
    id: str
    kind: str
    entry: str
    args: dict
    mocks: dict
    answer: Any                     # the contract's answer today, as {"ok": v} or {"err": v}
    calls: list[str]
    text: str
    why: str
    alternative: Any = None         # unpinned: what the mutant answers instead
    source: str = ""                # the example, value or mutant it came from
    says: str = ""                  # the example's own plain words, when it came from one
    alt_calls: list[str] | None = None   # unpinned: the mutant's outside actions
    lookalike: Any = None           # surprising: (example value, its answer, shared words)
    alt_checked: Any = None         # unpinned: the verified mutant, to measure impact on the real list
    # filled in by shape(): how the question is put to the person
    role: str = "decide"            # "decide" (needs an answer) or "fyi" (a notice, no answer needed)
    risk: int = 0
    alone: bool = False             # must get its own answer: a blanket "all yes" does not cover it
    moment: str = ""
    you_see: str = ""
    choices: list[str] = field(default_factory=list)
    impact: str = ""
    group: list[str] = field(default_factory=list)   # ids of questions answered together with this one

    @property
    def for_ai(self) -> str:
        return f"{self.entry}({show_args(self.args)})"

    def plain(self) -> str:
        """The question as the person should hear it: the moment, what they see, the choice, the impact."""
        parts = [self.moment, self.you_see]
        if self.role == "decide" and self.choices:
            parts.append("A) " + self.choices[0] + "  B) " + self.choices[1])
        if self.impact:
            parts.append(self.impact)
        return " ".join(p for p in parts if p)

    def as_dict(self) -> dict:
        d = {"id": self.id, "kind": self.kind, "role": self.role, "risk": self.risk,
             "answer_alone": self.alone, "question": self.plain(), "moment": self.moment,
             "you_see": self.you_see, "choices": self.choices, "impact": self.impact, "detail": self.text,
             "why": self.why, "for_ai": self.for_ai, "entry": self.entry,
             "args": self.args, "contract_answer": self.answer, "calls": self.calls}
        if self.group:
            d["answer_together"] = self.group
        if self.alternative is not None:
            d["alternative"] = self.alternative
        if self.mocks:
            d["mocks"] = self.mocks
        return d


@dataclass
class Questions:
    questions: list[Question] = field(default_factory=list)
    confirmed: int = 0              # cases the person already confirmed
    notes: list[str] = field(default_factory=list)
    friction: str = ""              # how many real values would ask the person (needs a real list)
    overall: str = ""               # what saying yes to everything changes
    real_total: int = 0

    @property
    def decisions(self) -> list[Question]:
        """Questions that need the person's answer, riskiest first (group followers left out)."""
        lead = [q for q in self.questions if q.role == "decide" and not self._follower(q)]
        return sorted(lead, key=lambda q: (-q.risk, KINDS.index(q.kind)))

    @property
    def fyi(self) -> list[Question]:
        return [q for q in self.questions if q.role == "fyi" and not self._follower(q)]

    def _follower(self, q: Question) -> bool:
        return bool(q.group) and q.group[0] != q.id

    @property
    def open_must(self) -> int:
        return sum(1 for q in self.questions if q.kind in MUST_ANSWER and q.role == "decide")

    @property
    def done(self) -> bool:
        return self.confirmed > 0 and self.open_must == 0


# ------------------------------------------------------------------ plain words
def _short(v: Any, n: int = 80) -> str:
    s = json.dumps(v, ensure_ascii=False, sort_keys=True) if not isinstance(v, str) else json.dumps(v, ensure_ascii=False)
    return s if len(s) <= n else s[: n - 3] + "..."


def show_value(v: Any) -> str:
    if v is None:
        return "nothing (done)"
    if isinstance(v, str):
        return v
    if isinstance(v, dict) and set(v) == {"tag", "args"} and isinstance(v["tag"], str):
        return v["tag"] + (f"({', '.join(_short(a, 40) for a in v['args'])})" if v["args"] else "")
    if isinstance(v, dict) and v and all(isinstance(k, str) and re.fullmatch(r"[A-Za-z_]\w*", k) for k in v) \
            and all(not isinstance(x, (dict, list)) for x in v.values()):
        return ", ".join(f"{k.replace('_', ' ')} {x if not isinstance(x, str) else json.dumps(x, ensure_ascii=False)}"
                         for k, x in v.items())    # a record: "subtotal 3000, discount 0, ..."
    return _short(v)


def show_answer(got: Any) -> str:
    if isinstance(got, dict) and set(got) == {"ok"}:
        return show_value(got["ok"])
    if isinstance(got, dict) and set(got) == {"err"}:
        e = got["err"]
        if isinstance(e, str) and e.startswith("RequiresViolated"):
            return "a refusal (the input breaks one of its rules, so it does nothing)"
        if isinstance(e, str) and e.startswith("EnsuresViolated"):
            return "an error (it would break one of its own promises)"
        if isinstance(e, str) and "does not conform to" in e:
            return "a refusal (the input is outside what it accepts)"
        return f"a refusal: {show_value(e)}"
    if isinstance(got, dict) and set(got) == {"err_contains"}:
        return f"a refusal mentioning {_short(got['err_contains'])}"
    return _short(got)


def show_calls(calls: list[str], has_caps: bool) -> str:
    if not has_caps:
        return ""
    if not calls:
        return ", without doing anything outside"
    seen = list(dict.fromkeys(calls))
    return ", and it uses " + ", then ".join(seen)


def show_args(args: dict) -> str:
    return ", ".join(f"{k} = {_short(v)}" for k, v in args.items()) or "no input"


def _human(name: str) -> str:
    return name.replace("_", " ")


def qid(entry: str, args: dict, mocks: dict) -> str:
    raw = json.dumps([entry, args, mocks], sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:10]


STOP = {"a", "an", "and", "or", "the", "to", "of", "by", "for", "in", "on", "at", "all", "my", "with", "from", "is"}


def words(s: str) -> set[str]:
    s = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", s)
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", s)
    return {w for w in re.split(r"[^A-Za-z0-9]+", s.lower()) if w and w not in STOP}


# ------------------------------------------------------------------ running one case
def _named(fn: Any, args: Any) -> dict | None:
    names = [p.name for p in fn.params]
    if isinstance(args, dict):
        return dict(args) if set(args) == set(names) else None
    if isinstance(args, list) and len(args) == len(names):
        return dict(zip(names, args))
    return None


def answer(checked: Any, entry: str, args: dict, mocks: dict, limits: dict | None) -> tuple[Any, list[str]] | None:
    """The contract's answer and calls for one input, or None when it can't be shown cleanly
    (bad input shape, or the run needs a mock the case doesn't have)."""
    module = checked.module
    fn = module.functions.get(entry)
    if fn is None:
        return None
    try:
        bound = bind_args(fn, args, module)
    except (ValueError_, RecursionError):
        return None
    calls: list[str] = []
    faults: list[str] = []
    try:
        interp = _Tracer(checked, _mock_bindings(module, mocks, calls, faults, limits))
        res = interp.call(entry, bound)
        got = to_json(res, fn.ret, module)
    except (ValueError_, RecursionError):
        return None
    if faults:
        return None
    return got, calls


# ------------------------------------------------------------------ the questions
def _cases(examples: Any) -> list[dict]:
    try:
        cases, _ = expand_examples(examples)
    except Exception:
        return []
    return [c for c in cases if isinstance(c, dict)]


def _literals(contract: str) -> tuple[list[int], list[str]]:
    ints: list[int] = []
    strs: list[str] = []
    for t in tokenize(contract):
        if t.kind == "int" and t.value not in ints:
            ints.append(t.value)
        elif t.kind == "string" and isinstance(t.value, str) and t.value and t.value not in strs and len(t.value) <= 40:
            strs.append(t.value)
    return ints[:40], strs[:80]


def _probes(base: dict, fn: Any, ints: list[int], strs: list[str], extra: list[str], first: Any) -> list[dict]:
    """Inputs near an example: one parameter changed at a time. Values built from `first` (the
    literal a mutant changed) come first, because they are the likeliest to tell the two apart."""
    out: list[dict] = []
    seen: set[str] = set()

    def add(name: str, v: Any) -> None:
        a = {**base, name: v}
        k = json.dumps(a, sort_keys=True)
        if v != base[name] and k not in seen:
            seen.add(k)
            out.append(a)

    for p in fn.params:
        v = base.get(p.name)
        if isinstance(v, bool):
            add(p.name, not v)
        elif isinstance(v, int):
            focus = [first] if isinstance(first, int) and not isinstance(first, bool) else []
            for lit in focus + ints:
                for d in (0, -1, 1):
                    add(p.name, lit + d)
            add(p.name, v - 1)
            add(p.name, v + 1)
        elif isinstance(v, str):
            focus = [first] if isinstance(first, str) and first else []
            for lit in focus + strs + extra:
                add(p.name, lit)
                if v:
                    add(p.name, f"{v}_{lit}")
                    add(p.name, f"{lit}_{v}")
    return out


def _literal_value(text: str) -> Any:
    if re.fullmatch(r"-?\d+", text or ""):
        return int(text)
    if len(text or "") >= 2 and text.startswith('"') and text.endswith('"'):
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            return None
    return None


def build(contract: str, checked: Any, examples: Any, limits: dict | None, survivors: list | None = None,
          corpus: dict | None = None, budget: int = PROBE_BUDGET) -> Questions:
    """All the questions worth asking, most important first.

    survivors: the mutation check's surviving mutants (Mutant objects), or None when not measured.
    corpus: {"entry", "arg", "values", "args"?, "mocks"?} to look for surprising real values."""
    module = checked.module
    has_caps = bool(module.caps)
    cases = _cases(examples)
    confirmed_keys: set[str] = set()
    plain_cases: list[tuple[dict, dict, dict]] = []      # (case, named args, mocks)
    out = Questions()
    for c in cases:
        fn = module.functions.get(c.get("entry"))
        named = _named(fn, c.get("args", [])) if fn is not None else None
        if named is None:
            continue
        mocks = c.get("mocks") or {}
        if not isinstance(mocks, dict):
            continue
        k = qid(c["entry"], named, mocks)
        if str(c.get("name", "")).startswith(CONFIRMED):
            confirmed_keys.add(k)
            out.confirmed += 1
        else:
            plain_cases.append((c, named, mocks))
    asked: set[str] = set(confirmed_keys)
    qs: list[Question] = []
    # One real value is asked about once: not again for each other input it was tried with (another server
    # type, another user kind), and not again once the person has answered it.
    list_arg = (corpus or {}).get("arg")
    asked_vals: set[tuple[str, str, str]] = set()
    if isinstance(list_arg, str):
        for c, named, _ in [(c, _named(module.functions[c["entry"]], c.get("args", [])), 0) for c in cases
                            if c.get("entry") in module.functions and str(c.get("name", "")).startswith(CONFIRMED)]:
            if named and list_arg in named:
                asked_vals.add((c["entry"], list_arg, json.dumps(named[list_arg], sort_keys=True)))

    def fresh_value(entry: str, base: dict, probe: dict) -> bool:
        """False when this probe only repeats a value already asked about (it changes one input to it)."""
        diff = [k for k in probe if probe[k] != base.get(k)]
        if len(diff) != 1:
            return True
        return (entry, diff[0], json.dumps(probe[diff[0]], sort_keys=True)) not in asked_vals

    def ask(kind: str, entry: str, args: dict, mocks: dict, got: Any, calls: list[str], text: str, why: str,
            alternative: Any = None, source: str = "", **more: Any) -> bool:
        k = qid(entry, args, mocks)
        if k in asked:
            return False
        asked.add(k)
        qs.append(Question(k, kind, entry, args, mocks, got, calls, text, why, alternative, source, **more))
        return True

    def scenario(entry: str, args: dict) -> str:
        return f"If someone runs {_human(entry)} with {show_args(args)}"

    # 1. unpinned: a mutant every example passes, and an input where it answers differently
    ints, strs = _literals(contract)
    extra = [str(v) for v in (corpus or {}).get("values", [])[:200] if isinstance(v, str)]
    runs = 0
    real_cache: dict[str, Any] = {}
    # A mutant may take a path the example never took and call a capability it has no mock for.
    # Borrow one answer from another example, so the two can still be compared.
    pool: dict[str, Any] = {}
    for _, _, mk in plain_cases:
        for cname, spec in mk.items():
            if cname not in pool and not (isinstance(spec, list) and not spec):
                pool[cname] = spec[0] if isinstance(spec, list) else spec
    for m in (survivors or [])[:MAX_SURVIVORS]:
        mc, prob = check_contract(m.source)
        if prob is not None:
            continue
        found = False
        for c, named, own in plain_cases:
            fn = module.functions[c["entry"]]
            mocks = {**{k: v for k, v in pool.items() if k not in own}, **own}
            for probe in _probes(named, fn, ints, strs, extra, _literal_value(m.before)):
                if runs >= budget:
                    break
                key = json.dumps([c["entry"], probe, mocks], sort_keys=True)
                if key not in real_cache:
                    runs += 1
                    real_cache[key] = answer(checked, c["entry"], probe, mocks, limits)
                real = real_cache[key]
                if real is None or not fresh_value(c["entry"], named, probe):
                    continue
                runs += 1
                alt = answer(mc, c["entry"], probe, mocks, limits)
                if alt is None or alt == real:
                    continue
                text = (f"{scenario(c['entry'], probe)}, what should happen? Today the contract answers "
                        f"{show_answer(real[0])}{show_calls(real[1], has_caps)}. But nothing has decided this case "
                        f"yet: a contract that answered {show_answer(alt[0])}{show_calls(alt[1], has_caps)} would pass "
                        "every example too. Which one is right?")
                found = ask("unpinned", c["entry"], probe, mocks, real[0], real[1], text,
                            f"no example decides it (mutant {m.label})", alt[0], m.label,
                            alt_calls=alt[1], alt_checked=mc)
                if found:
                    diff = [k for k in probe if probe[k] != named.get(k)]
                    if len(diff) == 1:
                        asked_vals.add((c["entry"], diff[0], json.dumps(probe[diff[0]], sort_keys=True)))
                break
            if found or runs >= budget:
                break
        if runs >= budget:
            out.notes.append(f"stopped looking for undecided cases after {budget} runs")
            break

    # 2. surprising: a real value that looks like an example but gets a different answer
    if corpus and corpus.get("values"):
        entry, arg = corpus.get("entry"), corpus.get("arg")
        fn = module.functions.get(entry)
        same = [(c, n, mk) for c, n, mk in plain_cases if c["entry"] == entry and isinstance(n.get(arg), str)]
        base = corpus.get("args") if isinstance(corpus.get("args"), dict) else (dict(same[0][1]) if same else None)
        mocks0 = corpus.get("mocks") if isinstance(corpus.get("mocks"), dict) else (same[0][2] if same else {})
        if fn is not None and base is not None and arg in [p.name for p in fn.params]:
            ex_answers = []
            for c, n, mk in same:   # each example's name, asked with the same input as the corpus values
                r = answer(checked, entry, {**base, arg: n[arg]}, mocks0, limits)
                if r is not None:
                    ex_answers.append((n[arg], words(n[arg]), r))
            found_s: list[tuple[float, Question]] = []
            example_values = {ev for ev, _, _ in ex_answers}
            for v in corpus["values"][:2000]:
                if not isinstance(v, str) or v in example_values:
                    continue
                probe = {**base, arg: v}
                r = answer(checked, entry, probe, mocks0, limits)
                if r is None:
                    continue
                wv = words(v)
                best = None
                for ev, ew, er in ex_answers:
                    shared = wv & ew
                    if not shared or ev == v:
                        continue
                    score = len(shared) / len(wv | ew)
                    if best is None or score > best[0]:
                        best = (score, ev, shared, er)
                if best is None or best[3][0] == r[0]:
                    continue
                score, ev, shared, er = best
                text = (f"\"{v}\" looks like \"{ev}\" (both have {', '.join(sorted(shared))}), but \"{ev}\" gets "
                        f"{show_answer(er[0])} and \"{v}\" gets {show_answer(r[0])}. Is {show_answer(r[0])} right for "
                        f"\"{v}\"?")
                k = qid(entry, probe, mocks0)
                if k not in asked:
                    found_s.append((score, Question(k, "surprising", entry, probe, mocks0, r[0], r[1], text,
                                                    f"looks like the example \"{ev}\" but gets a different answer",
                                                    None, v, lookalike=(ev, er[0], sorted(shared)))))
            found_s.sort(key=lambda x: -x[0])
            for _, q in found_s[:10]:
                if q.id not in asked:
                    asked.add(q.id)
                    qs.append(q)

    # 3-5. from the examples themselves
    int_lits = set(ints)
    by_outcome: set[tuple[str, str]] = set()
    for kind in ("safety", "boundary", "outcome"):
        for c, named, mocks in plain_cases:
            r = answer(checked, c["entry"], named, mocks, limits)
            if r is None:
                continue
            got, calls = r
            says = str(c.get("says") or "").strip()
            lead = f"{scenario(c['entry'], named)}, the contract answers {show_answer(got)}{show_calls(calls, has_caps)}."
            if kind == "safety":
                forbid = [x for x in c.get("forbid_calls") or [] if isinstance(x, str)]
                refuses = isinstance(got, dict) and "err" in got
                if not forbid and not refuses:
                    continue
                promise = (f" It promises never to use {', '.join(forbid)} here." if forbid else "")
                ask("safety", c["entry"], named, mocks, got, calls,
                    f"{lead}{promise} Is that right? (The example says: {says})" if says else f"{lead}{promise} Is that right?",
                    "a promise that something never happens, or a refusal", source=str(c.get("name", "")),
                    says=says, alt_calls=forbid or None)
            elif kind == "boundary":
                near = [k for k, v in named.items() if isinstance(v, int) and not isinstance(v, bool)
                        and any(abs(v - L) <= 1 for L in int_lits)]
                if not near:
                    continue
                ask("boundary", c["entry"], named, mocks, got, calls,
                    f"{lead} This is right at a limit ({', '.join(near)}). Is that the answer you want here?",
                    "an input exactly at, or one away from, a number in the contract", source=str(c.get("name", "")),
                    says=says)
            else:
                key = (c["entry"], show_answer(got))
                if key in by_outcome:
                    continue
                by_outcome.add(key)
                ask("outcome", c["entry"], named, mocks, got, calls,
                    f"{lead} Is that what you want?" + (f" (The example says: {says})" if says else ""),
                    "one example of each kind of answer", source=str(c.get("name", "")), says=says)
    # An undecided case whose other answer is just "breaks its own promise" matters less to the person.
    internal = lambda q: q.kind == "unpinned" and "own promises" in show_answer(q.alternative)  # noqa: E731
    qs = [q for q in qs if not internal(q)] + [q for q in qs if internal(q)]
    qs.sort(key=lambda q: KINDS.index(q.kind))
    out.questions = qs[:MAX_CONSIDERED]
    shape(out, checked, corpus, limits, examples)
    return out


# ------------------------------------------------------------------ how the questions are put to the person
# A person who doesn't read code says "all yes" to a list of tool names. So each question opens with a
# moment and what they will see, names go last (for the AI), only real decisions need an answer, the
# riskiest one or two need their own answer, and with a real list each says how much it changes.
MAX_DECISIONS = 5
MAX_ALONE = 2
ALONE_RISK = 6
# Words in an outcome's NAME (its union variant, e.g. Ask, NeedsApproval) that mean "a person decides".
# Only the name counts, never what it carries, and only words that mean nothing else: "pending", "review",
# "hold", "card" or "check" are ordinary states, products and payment cards in other kinds of apps.
ASK_WORDS = {"ask", "asks", "approve", "approval", "escalate", "escalated"}
GUARD = ("RequiresViolated", "does not conform to")
BLANKET = re.compile(
    r"^\W*(?:all|everything|them all)\W*$"
    r"|^\W*(?:y|yes|yep|yeah|ok|okay|sure)\W+(?:to\s+)?(?:all|everything|them all)\b"
    r"|\b(?:yes|yep|yeah|ok|okay|sure)\s+(?:to\s+)?(?:all|everything|them all)\b"
    r"|\ball\s+(?:yes|good|fine|ok|okay|right)\b"
    r"|\b(?:yes|yep|yeah|ok|okay|sure|all|everything)\s*,?\s*except\b"
    r"|\b(?:lgtm|looks good|sounds good)\b",
    re.I,
)


def _plural(word: str, count: int = 2) -> str:
    if not word:
        return ""
    if count == 1:
        return word
    if word.endswith(("ss", "us", "is", "os", "as", "x", "z", "ch", "sh")):
        return word + "es"
    if word.endswith("y") and len(word) > 1 and word[-2].lower() not in "aeiou":
        return word[:-1] + "ies"
    if word.endswith("s"):
        return word
    return word + "s"


def phrase(got: Any) -> str:
    """{"ok": "AlwaysAsk"} -> "always ask": the answer in plain words."""
    if isinstance(got, dict) and set(got) == {"ok"}:
        v = got["ok"]
        tag, rest = (v["tag"], v["args"]) if isinstance(v, dict) and set(v) == {"tag", "args"} else (v, [])
        if isinstance(tag, str) and re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*", tag):
            s = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", tag).replace("_", " ").lower()
            return s + (": " + ", ".join(a if isinstance(a, str) else _short(a, 40) for a in rest) if rest else "")
    if _guard(got):
        return "refused"
    return show_answer(got)


def _acts(calls: list[str] | None, has_caps: bool) -> str:
    if not has_caps or calls is None:
        return ""
    if not calls:
        return ", and nothing is done outside"
    return ", and it uses " + " then ".join(c.replace(".", " ").replace("_", " ") for c in dict.fromkeys(calls))


def careful(got: Any) -> int:
    """How careful an answer is: 2 refuses, 1 asks the person, 0 goes ahead."""
    if isinstance(got, dict) and "err" in got:
        return 2
    v = got.get("ok") if isinstance(got, dict) else None
    tag = v.get("tag") if isinstance(v, dict) else v
    return 1 if isinstance(tag, str) and words(tag) & ASK_WORDS else 0


def _guard(got: Any) -> bool:
    e = got.get("err") if isinstance(got, dict) else None
    return isinstance(e, str) and (e.startswith(GUARD[0]) or GUARD[1] in e)


def _plain_args(args: dict) -> str:
    out = []
    for k, v in args.items():
        if v is None or v == {} or v == []:
            continue
        out.append(f"{_human(k)} \"{_human(v)}\"" if isinstance(v, str) else f"{_human(k)} {_short(v, 40)}")
    return ", ".join(out) or "no input"


def _sentence(s: str) -> str:
    s = s.strip()
    return s if not s or s[-1] in ".!?" else s + "."


def _table(source: str) -> str | None:
    m = re.match(r"(.*) \[(row \d+|.*)\]$", source or "")
    return m.group(1) if m else None


def real_runs(checked: Any, examples: Any, corpus: dict | None, limits: dict | None):
    """(entry, arg, base args, mocks, [(value, answer)]) for the real list, or None."""
    if not corpus or not corpus.get("values"):
        return None
    module = checked.module
    entry, arg = corpus.get("entry"), corpus.get("arg")
    fn = module.functions.get(entry)
    if fn is None or arg not in [p.name for p in fn.params]:
        return None
    base, mocks = corpus.get("args"), corpus.get("mocks")
    if not isinstance(base, dict) or not isinstance(mocks, dict):
        for c in _cases(examples):
            n = _named(fn, c.get("args", [])) if c.get("entry") == entry else None
            if n is not None and isinstance(c.get("mocks") or {}, dict):
                base = base if isinstance(base, dict) else n
                mocks = mocks if isinstance(mocks, dict) else (c.get("mocks") or {})
                break
    if not isinstance(base, dict):
        return None
    mocks = mocks if isinstance(mocks, dict) else {}
    runs, used = [], []
    for v in corpus["values"][:2000]:
        r = answer(checked, entry, {**base, arg: v}, mocks, limits)
        if r is not None:
            runs.append((v, r[0]))
            used.append(r[1])
    return entry, arg, base, mocks, runs, used


def shape(out: Questions, checked: Any, corpus: dict | None, limits: dict | None, examples: Any = None) -> None:
    has_caps = bool(checked.module.caps)
    real = real_runs(checked, examples, corpus, limits)
    arg_word = _human(real[1]) if real else ""
    total = len(real[4]) if real else 0
    out.real_total = total
    same_words: list[Question] = []   # undecided cases whose two answers read the same: nothing to ask
    for q in out.questions:
        today = f"{phrase(q.answer)}{_acts(q.calls, has_caps)}"
        q.moment = _sentence(q.says) if q.says else f"Someone uses {_human(q.entry)} with {_plain_args(q.args)}."
        q.you_see = f"Today: \"{today}\"."
        q.choices = [f"keep \"{today}\" (today)", "something else (say what)"]
        if q.kind == "unpinned":
            other = f"{phrase(q.alternative)}{_acts(q.alt_calls, has_caps)}"
            if other == today:
                same_words.append(q)
            q.choices = [f"\"{today}\" (today)", f"\"{other}\""]
            q.you_see = "Nothing has decided this case yet. " + q.you_see
            differs = careful(q.answer) != careful(q.alternative) or set(q.calls) != set(q.alt_calls or [])
            q.risk = 1 if "own promises" in show_answer(q.alternative) else 6 + (3 if differs else 0)
        elif q.kind == "surprising":
            ev, er, shared = q.lookalike
            if corpus and corpus.get("arg"):
                q.moment = f"A {_human(corpus['arg'])} called \"{_human(q.source)}\" comes up."
            q.you_see = (f"Today: \"{today}\", but \"{_human(ev)}\" (it also has {', '.join(shared)}) gets "
                         f"\"{phrase(er)}\".")
            q.choices = [f"keep \"{today}\" (today)", f"treat it like \"{_human(ev)}\": \"{phrase(er)}\""]
            if careful(q.answer) > careful(er):
                q.role, q.risk = "fyi", 1
                q.you_see += " That is the more careful answer. Recommended: keep it, an extra question is safer than a missed one."
            else:
                q.risk = 9 if careful(q.answer) < careful(er) else 5
        elif q.kind == "safety":
            if _guard(q.answer) and not q.alt_calls:
                q.role, q.risk = "fyi", 0
                q.you_see = "Today: refused, before any rule runs." if q.says else "It is simply refused, before any rule runs."
            elif q.alt_calls:
                never = ", ".join(c.replace(".", " ") for c in q.alt_calls)
                q.choices = [f"it never uses {never} here (today)", f"it may use {never} here"]
                q.risk = 7
            else:
                q.risk = 4
        elif q.kind == "boundary":
            q.you_see = "This is right at a limit. " + q.you_see
            q.risk = 4
        else:
            q.risk = 3 if careful(q.answer) == 0 else 2
    out.questions = [q for q in out.questions if q not in same_words]
    _group_lookalikes(out)
    _keep_top(out)
    for q in out.questions:
        if q.group and q.group[0] != q.id:
            continue
        if real and q.entry == real[0]:
            entry, arg, base, mocks, runs, _ = real
            if q.kind == "unpinned" and q.alt_checked is not None:
                members = [m for m in out.questions if m.id in q.group and m.alt_checked is not None] or [q]
                n = 0
                for v, got in runs:       # a value counts once, however many look-alike changes would move it
                    n += any((alt := answer(m.alt_checked, entry, {**base, arg: v}, mocks, limits)) is not None
                             and alt[0] != got for m in members)
                q.impact = (f"Picking B changes how {n} of your {total} real {_plural(arg_word, total)} are handled; A changes none."
                            if n else f"Either way none of your {total} real {_plural(arg_word, total)} changes today; it only "
                                      "matters for new ones.")
            elif q.kind == "surprising":
                like = [v for v, got in runs if isinstance(v, str) and set(q.lookalike[2]) <= words(v) and got == q.answer]
                q.impact = f"{len(like)} of your {total} real {_plural(arg_word, total)} are like this one."
            else:
                n = sum(1 for _, got in runs if got == q.answer)
                q.impact = f"{n} of your {total} real {_plural(arg_word, total)} get this same answer today."
    if not any(q.role == "decide" for q in out.questions) and not out.confirmed and out.questions:
        out.questions[0].role = "decide"
    for q in out.decisions[:MAX_ALONE]:
        if q.risk >= ALONE_RISK:
            q.alone = True
    if real:
        # Generic: how the contract's own outcomes spread over the person's real list, in its own words
        # (never assumes the outcomes are approvals), plus how many real values use each outside action.
        by: dict[str, int] = {}
        for _, got in real[4]:
            by[phrase(got)] = by.get(phrase(got), 0) + 1
        parts = ", ".join(f"{n} {k}" for k, n in sorted(by.items(), key=lambda kv: -kv[1])[:6])
        extra = len(by) - 6
        parts += f", and {extra} other kinds" if extra > 0 else ""
        out.friction = f"How this plays out on your {total} real {_plural(arg_word, total)}: {parts}."
        asks = sum(1 for _, got in real[4] if careful(got) == 1)   # by the outcome's name only
        if asks:
            out.friction += f" {asks} of {total} ({round(100 * asks / total)}%) need a person's OK."
        uses: dict[str, int] = {}
        for calls in real[5]:
            for c in set(calls):
                uses[c] = uses.get(c, 0) + 1
        if uses:
            out.friction += " Outside actions used: " + ", ".join(
                f"{c.replace('.', ' ').replace('_', ' ')} on {n}" for c, n in sorted(uses.items(), key=lambda kv: -kv[1])[:4]) + "."
        out.overall = (f"Saying yes to everything keeps today's behavior, so none of your {total} real "
                       f"{_plural(arg_word, total)} changes.")
    else:
        out.overall = "Saying yes to everything keeps the rules exactly as they are today."


def _group_lookalikes(out: Questions) -> None:
    """Questions that would get the same answer from the person are put to them once: the first stands for
    the rest and its answer is recorded for every one (see record()). Two kinds of look-alikes:
      - cases from one table (or rule) with the same answer;
      - undecided or surprising cases (different values) whose two answers read exactly the same, e.g.
        200 names all moving from "go ahead" to "ask". The person decides the pattern, not each value."""
    groups: dict[tuple, list[Question]] = {}
    for q in out.questions:
        t = _table(q.source)
        if t is not None and q.kind in ("safety", "boundary", "outcome"):
            key = (t, q.role, q.kind, q.entry, json.dumps(q.answer, sort_keys=True), tuple(q.calls))
            groups.setdefault(key, []).append(q)
    for (t, *_), qs in groups.items():
        if len(qs) < 2:
            continue
        lead = qs[0]
        varying = [k for k in lead.args if any(x.args.get(k) != lead.args[k] for x in qs)]
        shown = [", ".join(_human(x.args[k]) if isinstance(x.args[k], str) else _short(x.args[k], 30) for k in varying)
                 for x in qs[:6]]
        more = f", and {len(qs) - 6} more" if len(qs) > 6 else ""
        lead.moment = f"These {len(qs)} work the same way ({t}): {'; '.join(shown)}{more}."
        lead.risk = max(x.risk for x in qs)
        ids = [x.id for x in qs]
        for x in qs:
            x.group = ids
    loose: dict[tuple, list[Question]] = {}
    for q in out.questions:
        if q.group or q.kind not in ("unpinned", "surprising"):
            continue
        other = q.alternative if q.kind == "unpinned" else q.lookalike[1]
        other_calls = q.alt_calls if q.kind == "unpinned" else None
        key = (q.kind, q.role, q.entry, json.dumps(q.answer, sort_keys=True), tuple(q.calls),
               json.dumps(other, sort_keys=True), tuple(other_calls or ()))
        loose.setdefault(key, []).append(q)
    for qs in loose.values():
        if len(qs) < 2:
            continue
        lead = qs[0]
        varying = [k for k in lead.args if any(x.args.get(k) != lead.args[k] for x in qs)]
        shown = [", ".join(_human(x.args[k]) if isinstance(x.args[k], str) else _short(x.args[k], 30) for k in varying)
                 for x in qs[:6]]
        more = f", and {len(qs) - 6} more" if len(qs) > 6 else ""
        lead.moment = (f"{len(qs)} cases like this one all get the same answer today and would all change the "
                       f"same way ({'; '.join(shown)}{more}). Your answer here counts for all {len(qs)}.")
        lead.risk = max(x.risk for x in qs)
        ids = [x.id for x in qs]
        for x in qs:
            x.group = ids


def _keep_top(out: Questions) -> None:
    """Keep the first MAX_QUESTIONS decisions (a whole group counts once), in kind order."""
    leads: list[str] = []
    for q in out.questions:
        head = q.group[0] if q.group else q.id
        if head not in leads:
            leads.append(head)
    keep = set(leads[:MAX_QUESTIONS])
    if len(leads) > MAX_QUESTIONS:
        out.notes.append(f"{len(leads) - MAX_QUESTIONS} more lower-priority cases were left for a later round")
    out.questions = [q for q in out.questions if (q.group[0] if q.group else q.id) in keep]


# ------------------------------------------------------------------ the answers
def _table_name(entry: str, with_calls: bool) -> str:
    return f"{CONFIRMED} ({entry})" if with_calls else f"{CONFIRMED} ({entry}, answer only)"


def _columns(fn: Any, with_calls: bool) -> list[str]:
    return [p.name for p in fn.params] + ["mocks", "expect"] + (["expect_calls"] if with_calls else []) + ["says"]


def _ok_expect(v: Any) -> bool:
    return isinstance(v, dict) and len(v) == 1 and next(iter(v)) in ("ok", "err", "err_contains")


YES_WORDS = {"yes", "yep", "yeah", "y", "a", "ok", "okay", "sure", "right", "correct", "keep", "fine"}
NO_WORDS = {"no", "nope", "nah", "n", "b", "wrong", "change"}
VAGUE = {"idk", "dunno", "whatever", "maybe", "unsure", "not sure", "?", "hm", "hmm", "skip"}


def _reject_vague(q: Question, agree: Any, said: str) -> None:
    """A recorded answer must be a real answer to THIS question: not a blanket reply, not a shrug, and
    not the opposite of what the person's own first word says."""
    plain = " ".join(said.lower().split())
    if BLANKET.search(said):
        raise ConfirmError(f"answer {q.id}: \"{said}\" is a blanket reply, not an answer to this question. Ask the "
                           "person this decision (or its group) and quote what they said about it.")
    if not re.search(r"[a-z0-9]", plain) or plain.strip(" .!?") in VAGUE:
        raise ConfirmError(f"answer {q.id}: \"{said}\" does not answer the question. If the person isn't sure, "
                           "suggest the safer choice, say why, and record their reply to that.")
    first = re.sub(r"[^a-z]", "", plain.split()[0]) if plain.split() else ""
    if isinstance(agree, bool) and ((first in NO_WORDS and agree) or (first in YES_WORDS and not agree)):
        raise ConfirmError(f"answer {q.id}: the person's words (\"{said}\") say "
                           f"{'no' if first in NO_WORDS else 'yes'}, but agree is {str(agree).lower()}. Record what "
                           "they actually said.")


def record(examples: Any, questions: Questions, answers: Any, checked: Any) -> tuple[list, list[str], list[str]]:
    """Add each answer to examples.json as a row of a "confirmed by the person" table for its entry.
    A yes pins the contract's answer and its outside actions. A no records what the person wants
    instead (`expect`, and `expect_calls` when the outside actions should differ).
    Returns (new examples list, lines saying what happened, ids that contradict the contract)."""
    if not isinstance(examples, list):
        raise ConfirmError("examples.json must be a JSON array")
    if not isinstance(answers, list) or not answers:
        raise ConfirmError("`answers` must be a non-empty list of {id, agree, person_said, expect?, expect_calls?}")
    if len(answers) > MAX_QUESTIONS:
        raise ConfirmError(f"at most {MAX_QUESTIONS} answers at a time")
    by_id = {q.id: q for q in questions.questions}
    module = checked.module
    new = json.loads(json.dumps(examples))
    tables: dict[tuple[str, bool], dict] = {}
    for ex in new:
        if isinstance(ex, dict) and isinstance(ex.get("table"), str) and ex["table"].startswith(CONFIRMED + " ("):
            tables[(ex.get("entry"), not ex["table"].endswith(", answer only)"))] = ex
    lines: list[str] = []
    contradictions: list[str] = []
    seen: set[str] = set()
    pairs: list[tuple[Question, dict]] = []
    said_count: dict[str, int] = {}
    for a in answers:
        if not isinstance(a, dict):
            raise ConfirmError("each answer must be an object {id, agree, person_said, expect?, expect_calls?}")
        q = by_id.get(a.get("id"))
        if q is None:
            raise ConfirmError(f"no open question with id {a.get('id')!r}. Ask vectocheck_confirm for the questions "
                               "again with the same files (and the same values, if you passed a corpus).")
        if isinstance(a.get("person_said"), str):
            k = " ".join(a["person_said"].lower().split())
            said_count[k] = said_count.get(k, 0) + 1
        # the first question of a group stands for the whole group (one table or rule, one answer)
        members = [by_id[i] for i in q.group if i in by_id] if q.group and q.group[0] == q.id else [q]
        pairs += [(m, a) for m in members]
    for a in answers:
        q = by_id[a["id"]]
        said = a.get("person_said")
        if q.alone and isinstance(said, str):
            k = " ".join(said.lower().split())
            if said_count.get(k, 0) > 1 or BLANKET.search(said):
                raise ConfirmError(f"answer {q.id}: this is one of the riskiest questions, so it needs its own answer. "
                                   "A blanket reply (\"all yes\", \"yes except 4\", the same words as another "
                                   "answer) does not cover it. Ask the person this one on its own, as a choice "
                                   f"between A) {q.choices[0]} and B) {q.choices[1]}, and quote their reply.")
        if isinstance(said, str):
            _reject_vague(q, a.get("agree"), said)
    for q, a in pairs:
        if q.id in seen:
            raise ConfirmError(f"question {q.id} is answered twice")
        seen.add(q.id)
        agree = a.get("agree")
        if not isinstance(agree, bool):
            raise ConfirmError(f"answer {q.id}: `agree` must be true or false")
        said = a.get("person_said")
        if not isinstance(said, str) or not said.strip():
            raise ConfirmError(f"answer {q.id}: `person_said` must quote what the person actually said. Ask them; "
                               "never answer for them.")
        said = " ".join(said.split())[:MAX_WORDS]
        calls = a.get("expect_calls")
        if calls is not None and not (isinstance(calls, list) and all(isinstance(c, str) and c in module.caps
                                                                      for c in calls) and len(calls) <= 100):
            raise ConfirmError(f"answer {q.id}: `expect_calls` must list capabilities the contract declares, in order")
        if agree:
            if "expect" in a or calls is not None:
                raise ConfirmError(f"answer {q.id}: the person agreed, so leave out expect and expect_calls")
            expect, calls = q.answer, list(q.calls)
        else:
            expect = a.get("expect", q.answer if calls is not None else None)
            if not _ok_expect(expect):
                raise ConfirmError(f"answer {q.id}: the person said no, so pass `expect` with the answer they want, "
                                   'as {"ok": value}, {"err": value} or {"err_contains": "text"}, and `expect_calls` '
                                   "if the outside actions should be different"
                                   + (f" (the other choice was {json.dumps(q.alternative)})" if q.alternative is not None else ""))
        with_calls = calls is not None
        fn = module.functions[q.entry]
        t = tables.get((q.entry, with_calls))
        if t is None:
            if len(new) >= MAX_EXAMPLES:
                raise ConfirmError(f"examples.json already has {MAX_EXAMPLES} entries; merge some into tables first")
            t = {"table": _table_name(q.entry, with_calls), "entry": q.entry, "says": "{says}",
                 "columns": _columns(fn, with_calls), "rows": []}
            tables[(q.entry, with_calls)] = t
            new.append(t)
        want = f"{show_answer(expect)}{show_calls(calls, bool(module.caps)) if with_calls else ''}"
        row = {**q.args, "mocks": q.mocks, "expect": expect, "says": f"{show_args(q.args)} gives {want}. "
               f"The person said: \"{said}\""}
        if with_calls:
            row["expect_calls"] = calls
        cols = t.get("columns") or []
        if not isinstance(t.get("rows"), list) or set(cols) != set(row) or len(cols) != len(row):
            raise ConfirmError(f"the table '{t.get('table')}' was edited by hand; its columns must be "
                               f"{_columns(fn, with_calls)}")
        t["rows"].append([row[c] for c in cols])
        same = expect == q.answer and (not with_calls or calls == q.calls)
        if agree:
            lines.append(f"- {q.id}: kept {want} for {show_args(q.args)} (the person agreed)")
        elif same:
            lines.append(f"- {q.id}: the person said no, but what you recorded is what the contract already does "
                         f"({want}). Check you understood them, and record what they want instead.")
        else:
            contradictions.append(q.id)
            lines.append(f"- {q.id}: the person wants {want} for {show_args(q.args)}, but the contract gives "
                         f"{show_answer(q.answer)}{show_calls(q.calls, bool(module.caps))}. This example FAILS until "
                         "the contract changes.")
    return new, lines, contradictions


HOW_TO_ASK = (
    "How to ask (for you, the AI): the person may not read code, so open each decision with its moment and what "
    "they will see, retold in their own world (their apps, their data) if you can, and keep tool names and values "
    "out of it: those are in [brackets] for you. Ask a few at a time and never answer for them. A general "
    "\"looks good\" is not an answer. Questions marked ANSWER ON ITS OWN need their own reply, as a choice between A "
    "and B: a blanket \"all yes\" does not cover them. If they aren't sure, suggest the safer choice and say why. "
    "The \"for your info\" items need no answer; mention them in a line each.")


def render(qs: Questions, show: int = MAX_DECISIONS) -> str:
    if not qs.questions:
        head = (f"No open questions. The person has confirmed {qs.confirmed} case{'s' if qs.confirmed != 1 else ''}."
                if qs.confirmed else "No questions found to ask.")
        return head
    dec, fyi = qs.decisions, qs.fyi
    n = len(dec)
    out = [f"{n} decision{'s' if n != 1 else ''} for the person"
           f"{f' ({qs.confirmed} already confirmed)' if qs.confirmed else ''}, riskiest first"
           f"{f', and {len(fyi)} for their info' if fyi else ''}."]
    if qs.friction:
        out.append(qs.friction)
    else:
        out.append("No real list was given, so there is no estimate of how many questions this will cause. If the "
                   "rule decides over a real list (tool names, product codes, statuses, commands), pass it as `values`.")
    out.append(qs.overall)
    out.append(HOW_TO_ASK)
    for i, q in enumerate(dec[:show], 1):
        tag = "ANSWER ON ITS OWN. " if q.alone else ""
        together = f", answers all {len(q.group)} together" if q.group else ""
        out.append(f"{i}. {tag}{q.plain()} [id {q.id}{together}; {q.kind}; {q.for_ai}]")
    if n > show:
        out.append(f"{n - show} more decision{'s' if n - show != 1 else ''} come after these are answered "
                   "(ask vectocheck_confirm again).")
    if fyi:
        out.append("For your info (no answer needed):")
        for q in fyi[:8]:
            together = f", {len(q.group)} cases" if q.group else ""
            out.append(f"- {q.moment} {q.you_see} [id {q.id}{together}; {q.for_ai}]")
        if len(fyi) > 8:
            out.append(f"- ... and {len(fyi) - 8} more")
    out += [f"({x})" for x in qs.notes]
    return "\n".join(out)
