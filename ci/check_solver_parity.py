"""Compare the offline solvers on checked-in arithmetic rules, without a CLI."""
import json
from pathlib import Path
import subprocess

from vectocheck.air import Record, Variant, check_contract
from vectocheck.solver import _Replay, check_function

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests/fixtures/solver_parity"
PREFIX = "AIR_PARITY "
EXPECTED = {
    "early_conjunction": ("Inconclusive", "unknown", None),
    "guarded_conjunction": ("Verified", "witnessed", None),
    "ordered_negation": ("Verified", "witnessed", None),
    "stopped_conjunction": ("Verified", "proved_empty", None),
    "stopped_disjunction": ("Verified", "witnessed", None),
    "fee_sibling_refuted": ("Refuted", "witnessed", 2),
    "fee_sibling_unknown": ("Inconclusive", "witnessed", None),
    "nested_fee_return": ("Verified", "witnessed", None),
    "pruned_fee_arm": ("Verified", "witnessed", None),
    "scoped_fee_fallthrough": ("Verified", "witnessed", None),
    "fee_continuation_limit": ("Verified", "witnessed", None),
    "fee_limit_ordered": ("Verified", "witnessed", None),
    "fee_limit_reversed": ("Inconclusive", "unknown", None),
    "fee_split_negation": ("Verified", "witnessed", None),
    "fee_split_ordered": ("Verified", "witnessed", None),
    "fee_split_positive": ("Refuted", "witnessed", 1),
    "fee_split_reversed": ("Inconclusive", "witnessed", None),
    "fee_split_zero": ("Refuted", "witnessed", 1),
    "promise_first_fee_fault_later": ("Refuted", "witnessed", 1),
    "promise_ordered": ("Verified", "witnessed", None),
    "promise_reversed": ("Inconclusive", "witnessed", None),
    "promise_second_fee": ("Verified", "witnessed", None),
    "promise_second_fee_wrong": ("Refuted", "witnessed", 2),
    "entry_later_rejection_fault_first": ("Inconclusive", "unknown", None),
    "entry_second_band_wrong": ("Refuted", "witnessed", 1),
    "entry_split_both_reject": ("Verified", "proved_empty", None),
    "entry_two_bands": ("Verified", "witnessed", None),
    "bool_quote_disabled": ("Verified", "witnessed", None),
    "bool_quote_equality": ("Verified", "witnessed", None),
    "bool_quote_opt_in": ("Verified", "witnessed", None),
    "bool_quote_wrong": ("Refuted", "witnessed", 1),
    "record_quote": ("Verified", "witnessed", None),
    "record_quote_two_inputs": ("Verified", "witnessed", None),
    "record_quote_two_inputs_wrong": ("Refuted", "witnessed", 1),
    "record_quote_wrong": ("Refuted", "witnessed", 1),
    "enum_match_ordered": ("Verified", "witnessed", None),
    "enum_match_fault": ("Inconclusive", "witnessed", None),
    "enum_match_wrong": ("Refuted", "witnessed", 2),
    "enum_input_echo": ("Verified", "witnessed", None),
    "enum_input_quote": ("Verified", "witnessed", None),
    "enum_input_quote_wrong": ("Refuted", "witnessed", 1),
    "enum_quote": ("Verified", "witnessed", None),
    "enum_quote_wrong": ("Refuted", "witnessed", 1),
    "early_amount": ("Inconclusive", "unknown", None),
    "guarded_debit": ("Verified", "witnessed", None),
    "guarded_fee": ("Verified", "witnessed", None),
    "impossible_limit": ("Verified", "proved_empty", None),
    "missing_fee": ("Refuted", "witnessed", 2),
    "unguarded_fee": ("Inconclusive", "witnessed", None),
    "unreachable_amount": ("Verified", "proved_empty", None),
}

# These known results are deliberately independent of either solver's witness.
# A rejected entry and an arithmetic fault are different observations.
MIN, MAX = -(1 << 31), (1 << 31) - 1
BOUNDARY = {
    "fee_limit_ordered": (
        (MIN, ("ok", MIN + 1)), (99, ("ok", 100)),
        (100, ("rejected", 1)), (MAX, ("rejected", 1)),
    ),
    "fee_limit_reversed": (
        (99, ("ok", 100)), (100, ("rejected", 1)),
        (MAX, ("fault", "Int32 overflow")),
    ),
    "fee_continuation_limit": (
        (-1, ("rejected", 1)), (0, ("ok", 0)), (99, ("ok", 99)),
        (100, ("ok", 100)), (MAX, ("ok", MAX)),
    ),
    "fee_split_ordered": ((99, ("ok", 99)), (100, ("ok", 100)), (MAX, ("ok", MAX))),
    "fee_split_reversed": ((99, ("ok", 99)), (MAX, ("fault", "Int32 overflow"))),
    "fee_split_positive": ((-1, ("ok", -1)), (0, ("ok", 0)), (1, ("failed_promise", 1))),
    "promise_ordered": ((MAX - 1, ("ok", MAX - 1)), (MAX, ("ok", MAX))),
    "promise_reversed": ((MAX - 1, ("ok", MAX - 1)), (MAX, ("fault", "Int32 overflow"))),
    "promise_second_fee_wrong": ((0, ("ok", 0)), (1, ("failed_promise", 2)), (2, ("ok", 2))),
    "promise_first_fee_fault_later": ((MAX, ("failed_promise", 1)),),
    "entry_second_band_wrong": ((-1, ("ok", -1)), (0, ("rejected", 1)), (100, ("failed_promise", 1))),
    "entry_later_rejection_fault_first": ((MAX, ("fault", "Int32 overflow")),),
    "bool_quote_opt_in": (
        ((False, MAX), ("ok", MAX)), ((True, 99), ("ok", 100)),
        ((True, MAX), ("rejected", 1)),
    ),
    "bool_quote_wrong": (((False, 7), ("ok", 7)), ((True, 7), ("failed_promise", 1))),
    "bool_quote_equality": (((True, False, 7), ("rejected", 1)), ((True, True, 7), ("ok", 7))),
    "record_quote": (
        ((Record.make("Quote", {"amount": MAX, "wantsFee": False}),), ("ok", MAX)),
        ((Record.make("Quote", {"amount": 99, "wantsFee": True}),), ("ok", 100)),
    ),
    "record_quote_two_inputs_wrong": (
        ((Record.make("Quote", {"amount": 7, "wantsFee": True}),
          Record.make("Quote", {"amount": 9, "wantsFee": False})), ("failed_promise", 1)),
    ),
    "enum_match_ordered": (
        ((Variant("Express", ()), MAX), ("ok", 50)),
        ((Variant("Economy", ()), 7), ("ok", 8)),
    ),
    "enum_match_fault": (
        ((Variant("Express", ()), MAX), ("fault", "Int32 overflow")),
        ((Variant("Economy", ()), 7), ("ok", 8)),
    ),
    "enum_match_wrong": (
        ((Variant("Express", ()), MAX), ("ok", 50)),
        ((Variant("Economy", ()), 7), ("failed_promise", 2)),
    ),
    "enum_input_echo": (
        ((True, Variant("Express", ())), ("ok", Variant("Express", ()))),
        ((False, Variant("Economy", ())), ("ok", Variant("Economy", ()))),
    ),
    "enum_input_quote": (
        ((Variant("Standard", ()), 7), ("ok", 7)),
        ((Variant("Economy", ()), 7), ("ok", 7)),
        ((Variant("Express", ()), 7), ("ok", 57)),
    ),
    "enum_input_quote_wrong": (
        ((Variant("Express", ()), 7), ("failed_promise", 1)),
        ((Variant("Economy", ()), 7), ("ok", 7)),
    ),
    "enum_quote": ((99, ("ok", Variant("Standard", ()))),
                   (100, ("ok", Variant("Express", ())))),
    "enum_quote_wrong": ((98, ("ok", Variant("Standard", ()))),
                         (99, ("failed_promise", 1)),
                         (100, ("ok", Variant("Express", ())))),
    "missing_fee": ((0, ("failed_promise", 2)), (MAX, ("rejected", 1))),
    "fee_sibling_unknown": (
        (MIN, ("fault", "Int32 overflow")), (0, ("ok", 0)), (1, ("ok", 1)),
    ),
}


def decode_witness_arg(value):
    if type(value) in (bool, int):
        return value
    if type(value) is dict and value.keys() == {"variant"}:
        tag = value["variant"]
        require(type(tag) is str and bool(tag), "Invalid encoded Rust choice")
        return Variant(tag, ())
    require(type(value) is dict and value.keys() == {"type", "fields"},
            "Invalid encoded Rust record")
    name, fields = value["type"], value["fields"]
    require(type(name) is str and type(fields) is dict and
            all(type(v) in (bool, int) for v in fields.values()),
            "Invalid typed fields in Rust witness")
    return Record.make(name, fields)


def observe_quote(checked, value):
    # The fixed, pure fixtures cannot forge an Err return: their bodies return
    # only Ok. A genuine failed promise additionally requires the root event.
    replay = _Replay(checked)
    result = replay.call("quote", list(value) if isinstance(value, tuple) else [value])
    if replay.clause is not None:
        require(result.name == "Err" and result.args == (f"EnsuresViolated: quote clause {replay.clause}",),
                f"Unexpected return after observed promise failure: {result}")
        return ("failed_promise", replay.clause)
    if result.name == "Ok" and len(result.args) == 1:
        return ("ok", result.args[0])
    if result.name == "Err" and len(result.args) == 1:
        error = result.args[0]
        if error == "RequiresViolated: quote clause 1":
            return ("rejected", 1)
        if error == "RuntimeFault: Int32 overflow":
            return ("fault", "Int32 overflow")
    raise SystemExit(f"Unexpected interpreter outcome for input {value}: {result}")


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def main():
    require(
        {path.stem for path in FIXTURES.glob("*.air")} == EXPECTED.keys(),
        "AIR fixtures and expected-result inventory differ",
    )
    result = subprocess.run(
        ["cargo", "test", "--offline", "--locked", "--manifest-path",
         "verifiers/rust/Cargo.toml", "--lib", "solver_air::tests::report_parity_fixtures",
         "--", "--exact", "--nocapture"],
        cwd=ROOT, text=True, stdout=subprocess.PIPE, check=True, timeout=180,
    )
    require(BOUNDARY.keys() <= EXPECTED.keys(), "Interpreter samples refer to missing fixtures")
    seen = set()
    observations = 0
    for line in result.stdout.splitlines():
        if not line.startswith(PREFIX):
            continue
        name, verdict, eligibility, clause, witness = json.loads(line[len(PREFIX):])
        require(name in EXPECTED and name not in seen, f"Unexpected Rust fixture row: {name}")
        seen.add(name)
        source = (FIXTURES / f"{name}.air").read_text(encoding="utf-8")
        checked, problem = check_contract(source)
        require(problem is None, f"{name}: {problem}")
        for value, expected in BOUNDARY.get(name, ()):
            actual = observe_quote(checked, value)
            require(actual == expected, f"{name} input {value}: interpreter={actual}, expected={expected}")
            observations += 1
        report = check_function(checked, "quote", budget=50_000)
        python = (report.verdict, report.eligibility, report.clause)
        rust = (verdict, eligibility, clause)
        require(python == rust == EXPECTED[name],
                f"{name}: Python={python}, Rust={rust}, expected={EXPECTED[name]}")
        if verdict == "Refuted":
            replay = _Replay(checked)
            replay.call("quote", [decode_witness_arg(value) for value in witness])
            require(replay.clause == clause, f"{name}: Rust witness did not replay in Python")
        else:
            require(witness is None, f"{name}: unexpected Rust counterexample")
    require(seen == EXPECTED.keys(), f"Missing Rust fixture rows: {EXPECTED.keys() - seen}")
    print(f"{len(seen)} shared AIR cases agree; Rust counterexamples replay in Python")
    print(f"{observations} independent interpreter boundary observations matched")


if __name__ == "__main__":
    main()
