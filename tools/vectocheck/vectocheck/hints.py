"""Plain-English fix hints for checker, manifest and example codes.

The checker's own messages are exact but terse. A hint says what to change, so the drafting model
(or a person reading `vectocheck check`) can fix the problem on the next try.
"""
from __future__ import annotations

HINTS: dict[str, str] = {
    "E_SYNTAX_ERROR": "The contract doesn't parse at this line. Compare it with the grammar and the worked example.",
    "E_MISSING_MODULE": 'Start the file with a header like: module my.app version "0.1.0"',
    "E_TURING_LOOP_FORBIDDEN": "Loops aren't allowed. Handle a fixed number of items, or let the caller call the entrypoint once per item.",
    "E_DIRECT_RECURSION_FORBIDDEN": "A function can't call itself. Unroll the logic into a fixed number of steps.",
    "E_MUTUAL_RECURSION_FORBIDDEN": "Functions call each other in a circle. Arrange them so calls only go one way.",
    "E_CALL_TREE_TOO_LARGE": "Too many calls can happen in one run. Call helper functions fewer times. A call inside map/filter/all/any counts 1,024 times; use builtins there, or a tiny helper.",
    "E_AMBIENT_AUTHORITY_VIOLATION": "This function uses a capability it doesn't list. Add it to the function's `effects [...]`.",
    "E_TRANSITIVE_EFFECT_ESCALATION": "This function calls a helper that has more effects than it does. Add the helper's effects to the caller's `effects [...]`.",
    "E_UNDECLARED_CAP_CALL": "This calls a capability that isn't declared. Add a `cap name.verb : (...) -> Result[..., String]` line.",
    "E_UNKNOWN_EFFECT": "An `effects` list names a capability that isn't declared with `cap`.",
    "E_DISCARDED_RESULT": "A call on its own line throws its result away. End it with `?`, or bind it with `let x = ...`.",
    "E_CAP_NAMESPACE_SHADOWING": "A parameter or local has the same name as a capability's first part (e.g. `guests` vs `guests.add`). Rename the parameter.",
    "E_FN_NAME_SHADOWING": "A parameter or local has the same name as a function. Rename it.",
    "E_NAME_SHADOWING": "This name is reserved (a builtin like `len`, `lower` or `div`, or `self`/`result`/`_`). Pick another name.",
    "E_HIGHER_ORDER_ALIAS_FORBIDDEN": "Functions, builtins and capabilities can only be called, never stored in a variable or passed as a value.",
    "E_INVALID_CALLEE": "Values have no methods. Call a builtin or function with the value as an argument instead, e.g. `len(s)` not `s.len()`.",
    "E_UNKNOWN_CALLEE": "That function doesn't exist. Use a function you defined, a declared capability, a constructor, or a builtin.",
    "E_ARITY_MISMATCH": "Wrong number of arguments for this call.",
    "E_UNBOUND_NAME": "This name isn't defined here. Check spelling, or bind it with `let` first.",
    "E_UNKNOWN_TYPE": "This type isn't defined. Declare it with `type Name = ...` or use Int32, Bool, String, Unit, List, Map, Option or Result.",
    "E_UNKNOWN_CTOR": "This pattern names a constructor that doesn't exist on the type being matched.",
    "E_NON_EXHAUSTIVE_MATCH": "The match doesn't cover every case. Add the missing variants, or end with `_ => ...`.",
    "E_MISSING_RETURN": "Some path through this function doesn't return. Make every branch end with `return`.",
    "E_UNREACHABLE_CODE": "Code after a `return` can never run. Remove it.",
    "E_UNSAFE_FN_RETURN": "Every function must return `Result[T, E]`.",
    "E_UNSAFE_CAP_RETURN": "Every capability must return `Result[T, E]`.",
    "E_EFFECT_IN_CONTRACT": "`requires`, `ensures` and refinements may use only builtins and constructors, not functions or capabilities.",
    "E_TRY_IN_CONTRACT": "`?` isn't allowed in `requires`, `ensures` or refinements.",
    "E_INT_LITERAL_RANGE": "Numbers must fit in Int32 (-2147483648 to 2147483647).",
    "E_NON_ASCII_CODE": "Only ASCII is allowed outside strings and comments. Check for curly quotes or accented names.",
    "E_UNTERMINATED_STRING": "A string is missing its closing quote.",
    "E_NESTING_TOO_DEEP": "Expressions nest too deeply. Split them with `let`.",
    "E_DUPLICATE_BINDING": "This `let` name is already used in this function. Names can't be rebound; pick a new one.",
    "M_UNBOUND_CAP": "Every `cap` in the contract needs an entry under `capabilities` in vectocheck.json.",
    "M_EXTRA_CAP": "vectocheck.json binds a capability the contract doesn't declare. Remove it, or add the `cap` line.",
    "M_SIGNATURE_MISMATCH": "The capability's type in the contract must match the adapter's signature exactly. See the adapter catalog.",
    "M_UNKNOWN_ADAPTER": "Use one of the adapters in the catalog (`vectocheck adapters`).",
    "M_CONFIG": "An adapter's config is wrong. See the adapter catalog for its allowed keys.",
    "M_UNKNOWN_ENTRYPOINT": "An entrypoint in vectocheck.json isn't a function in the contract.",
    "X_FAILED": "The contract doesn't do what this example says. Fix the logic or, if the example is wrong, the example.",
    "X_UNREACHED_BRANCH": "Add an example whose inputs and mocks lead to this return (often an edge case or a capability that fails). If no input can ever get there, the branch is dead or the logic before it is wrong: remove or fix it.",
    "X_UNCOVERED_ENTRYPOINT": "Every entrypoint needs at least one example in examples.json.",
    "J_INVALID_JSON": "This file isn't valid JSON.",
    "X_BAD_TABLE": "A table needs columns (parameter names or says/expect/mocks/expect_calls/forbid_calls) and rows with one value per column.",
    "X_BAD_PROPERTY": 'A property needs for_each ({"param": [values...]}) and one expect that holds for every value.',
    "E_EFFECT_IN_LIST_OP": "map/filter/all/any bodies can't call capabilities or functions with effects. Do the effect once, outside the list operation.",
    "E_TRY_IN_LIST_OP": "`?` isn't allowed inside map/filter/all/any. Use match inside the body, or check the list first.",
    "E_NOT_A_RECORD": "Record literals `T { field: value }` only work for types declared as `Record { ... }`.",
    "E_UNKNOWN_FIELD": "This record literal names a field the type doesn't declare. Check the field names in the type.",
    "E_MISSING_FIELD": "A record literal must give every field of the type. Add the missing one.",
    "E_DUPLICATE_FIELD": "A field is given twice. Give each field once.",
}


def hint(code: str) -> str:
    return HINTS.get(code, "")
