"""Prompts for drafting and repairing VectoCheck projects. The system prompt is built once per process
and is byte-identical across rounds, so the API can cache it."""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from . import values
from .adapters import catalog_text
from .air import builtins, grammar_text
from .examples import __doc__ as EXAMPLES_DOC
from .manifest import __doc__ as MANIFEST_DOC

EXAMPLE_DIR = Path(__file__).resolve().parent.parent / "examples" / "expense_approver"

RULES = """\
Rules the checker enforces (a draft that breaks one is rejected and sent back to you):
- The file starts with `module <dotted.name> version "<x.y.z>"`. ASCII only outside strings/comments.
  Comments are `//`. Strings are single-line with escapes \\" \\\\ \\n \\t.
- No loops, no recursion (direct or mutual): the call graph must be a DAG. Keywords while/for/loop/goto/eval/exec are forbidden.
- Every fn and every cap returns Result[T, E]. Every path through a fn body ends in `return`. No code after `return`.
- A function's `effects [...]` must list every capability it calls AND every capability of every fn it calls (transitively).
  Effects may only name declared caps. Pure helpers use `effects []`.
- Capabilities are called by their full dotted name, e.g. `ledger.save(k, v)`. A cap's namespace (the part
  before the first dot) must not equal any function, type, parameter or local name. Caps, fns and builtins are never values.
- A call used as a statement must end in `?` or be bound with `let`; never discard a Result.
  `expr ?` unwraps Ok or returns the Err from the current fn (not allowed in requires/ensures).
- `requires` / `ensures` are pure expressions (no fn or cap calls, no `?`); `ensures` may use `result`.
- match must be exhaustive (cover every variant, or end with `_`). Patterns: _, literals, names, Ctor(p, ...).
- `let` names are immutable and may not be rebound or shadow anything; `_` is not a binding name.
- Int32 arithmetic is checked (+ - *). Division is `div(a, b)` and remainder `mod(a, b)`: both truncate toward
  zero and return Result[Int32, String] (Err "DivideByZero" / "Overflow"), so use `?` or match on them.
  Comparisons are non-associative: parenthesise.
- Records: `Record { a: T, b: U }`, build one with a literal `T { a: x, b: y }` (every field, once), read nested
  fields `r.a.b`, update `r with { a: v }`.
- Unions: `Union { A(T), B }`; constructors are called like functions: `A(x)`, `B`.
- Refinements: `type Pct = Int32 where self >= 0 and self <= 100` (checked whenever a value crosses a boundary).
- Text: lower(s), upper(s) (ASCII letters only), trim(s) (ASCII whitespace), contains(s, part) for substring
  search (contains(list, x) still works on lists), starts_with(s, p), ends_with(s, p). parse_int(s) returns
  Result[Int32, String]: optional "-" then 1 to 10 ASCII digits, no spaces (trim first), Err "NotANumber" or
  "OutOfRange". Builtin names are reserved: never use them as parameter, local or fn names.
- Names and text: split(s, sep) -> List[String]; words(s) -> List[String] splits a name into lowercase words
  (`get_and_send_all`, `getAndSendAll` and `GetAndSendAll` all give ["get", "and", "send", "all"]);
  index_of(s, part) -> Int32 (-1 if absent); replace(s, old, new). words_plain(s) splits only at
  characters that are not letters or digits, never inside camelCase (`getAndSend` gives ["getandsend"]);
  use it when the real code you are modelling does not split camelCase.
- Named constants for shared lists and numbers: `const WRITE_WORDS: List[String] = ["send", "delete"]` at the
  top level, then use WRITE_WORDS in any expression, e.g. `any(words(name), w => contains(WRITE_WORDS, w))`
  or `any(STEMS, p => contains(name, p))`. Names are UPPER_CASE; the type is Int32, Bool, String or a List
  of them; the value must be written out as literals (no calls, no operators, no other constants).
- Bounded list operations: map(xs, x => body), filter(xs, x => cond), all(xs, x => cond), any(xs, x => cond).
  `x => body` is only allowed as their second argument. The body may use builtins, constructors and functions
  with `effects []`; it may not call capabilities or use `?`. Lists hold at most 1,024 items, and a function
  called inside a body counts 1,024 times toward the call limit, so keep bodies to builtins or tiny helpers.
  Example: `any(words(name), w => contains(["send", "delete"], w))`.
- JSON: the builtin type `Json` is a union JNull | JBool(Bool) | JInt(Int32) | JNum(String) | JStr(String) |
  JList(List[Json]) | JObj(Map[String, Json]). json_parse(s) -> Result[Json, String] (strict). Readers never fail:
  json_get(j, "key") and json_at(j, i) and json_path(j, "event.attendees.0.email") return JNull when absent;
  json_str / json_int / json_bool return Option; json_list returns List[Json] ([] if not a list); json_keys
  returns the sorted keys. A parameter of type Json takes any JSON value in args and mocks.
- No method calls on values, no map literals, no other lambdas. Builtins (name/arity): {builtins}.
  List literals are fine: `["a", "b"]`.
"""

GUIDE = """\
How to turn the person's intent into a project:
1. Resolve ambiguity explicitly. Every guess you make about what they meant becomes a short, concrete
   assumption in plain English (thresholds, boundaries, what happens on failure, what is stored where).
   Prefer the safest reasonable reading. If part of the intent cannot be built in this language (unbounded
   loops, user interfaces, heavy computation), say so in an assumption and build the closest bounded version.
2. Put the program's logic in the contract. Give each outside action its own capability named for its
   purpose (`boss.approve`, `report.save`), declared with EXACTLY the signature of the adapter that will back it.
   Ask only for the capabilities the intent needs, and the narrowest config (folders, hosts, max_calls).
3. Use refinement types for value ranges, `requires` for preconditions, and `ensures` for the promises that matter.
4. Write examples that a non-programmer can read and recognise as their intent: `says` is one plain sentence.
   Cover every entrypoint, the normal path, each boundary (e.g. exactly at a threshold), each failure mode,
   and each safety promise (use forbid_calls, e.g. "a denied request never writes anything").
   Every `return` in the contract must be reached by at least one example, or verify fails.
   When many inputs share one expected outcome, write a property (for_each) or a table instead of copies.
   A table or property counts as ONE entry toward the 100-entry limit, however many rows it has (up to
   5,000 cases in all), and every row is its own case for check and mutate. So a rule that is a word list
   gets one table row per word; never pack many inputs into one example with map.
   When only the outcome matters and not its details (e.g. "not allowed", whatever the reason), expect {"ok_kind": "NotAllowed"}:
   it passes for NotAllowed("too late") and NotAllowed("unknown state") alike, so one table holds every row without splitting it.
   Examples are checked against the contract with mocked capabilities; mocks must fit the cap's return type.
5. When you are sent problems from a previous draft, fix every one and return the COMPLETE corrected files.
   If an example is what is wrong (not the contract), fix the example, but never weaken a safety promise
   the person asked for to make it pass.
"""

OUTPUT = """\
Answer with exactly these four sections and nothing else:
<assumptions>
- one plain-English assumption per line
</assumptions>
<contract>
...the complete app.air...
</contract>
<manifest>
...the complete vectocheck.json...
</manifest>
<examples>
...the complete examples.json...
</examples>
"""


@lru_cache(maxsize=1)
def system_prompt() -> str:
    ex = {n: (EXAMPLE_DIR / n).read_text(encoding="utf-8") for n in ("app.air", "vectocheck.json", "examples.json")}
    grammar = grammar_text()
    parts = [
        "You are VectoCheck, the authoring half of the VectoCheck toolchain. A person describes software in plain language. "
        "You write a small, verifiable program for it: a VectoCheck (.air) contract that holds the logic and "
        "declares every outside action as a capability, a manifest that binds each capability to a vetted "
        "adapter with tight limits, and examples that pin down the intended behaviour. A deterministic checker "
        "verifies the contract, and the examples run against it. The person reads your assumptions and examples "
        "to confirm you understood them, so write those for a non-programmer.",
        "# VectoCheck language (grammar)\n" + (grammar or "(grammar file not found; follow the rules and example)"),
        "# " + RULES.replace("{builtins}", ", ".join(f"{k}/{v}" for k, v in sorted(builtins().items())) or "see grammar"),
        "# Adapter catalog (the only ways a program can touch the outside world)\n" + catalog_text(),
        "# Manifest format (vectocheck.json)\n" + (MANIFEST_DOC or ""),
        "# Examples format (examples.json)\n" + (EXAMPLES_DOC or ""),
        "# JSON value shapes used in args, mocks and expect\n" + (values.__doc__ or ""),
        "# " + GUIDE,
        "# A complete, passing project for reference\n"
        f"<contract>\n{ex['app.air']}</contract>\n<manifest>\n{ex['vectocheck.json']}</manifest>\n"
        f"<examples>\n{ex['examples.json']}</examples>",
        "# Output format\n" + OUTPUT,
    ]
    return "\n\n".join(parts)


def draft_request(intent: str) -> str:
    return f"Build a VectoCheck project for this intent:\n\n<intent>\n{intent.strip()}\n</intent>"


def repair_request(intent: str, contract: str, manifest: str, examples: str, problems: list[str]) -> str:
    return (f"<intent>\n{intent.strip()}\n</intent>\n\nYour previous draft:\n<contract>\n{contract}\n</contract>\n"
            f"<manifest>\n{manifest}\n</manifest>\n<examples>\n{examples}\n</examples>\n\n"
            "It was rejected. Problems found by the checker and the example runner:\n"
            + "\n".join(f"- {p}" for p in problems)
            + "\n\nFix every problem and return the complete corrected project in the output format.")


def change_request(intent: str, contract: str, manifest: str, examples: str, change: str) -> str:
    return (f"<intent>\n{intent.strip()}\n</intent>\n\nThe current, verified project:\n<contract>\n{contract}\n</contract>\n"
            f"<manifest>\n{manifest}\n</manifest>\n<examples>\n{examples}\n</examples>\n\n"
            f"The person asks for this change:\n<change>\n{change.strip()}\n</change>\n\n"
            "Update the project. Keep every existing example that still reflects the intent, add examples for the "
            "change, and update the assumptions. Return the complete project in the output format.")
