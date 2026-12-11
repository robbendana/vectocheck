"""Compare the offline solvers on checked-in arithmetic rules, without a CLI."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
for _extra in (ROOT / "tools/vectocheck", ROOT / "verifiers/python", ROOT / "runtimes/python"):
    if str(_extra) not in sys.path:
        sys.path.insert(0, str(_extra))

from vectocheck.air import Record, Variant, check_contract
from vectocheck.policy_verifier import verify_policy_source
from vectocheck.proof_bundle import verify_proof_bundle
from vectocheck.solver import _Replay, check_function

FIXTURES = ROOT / "tests/fixtures/solver_parity"
ACCEPTANCE = ROOT / "tests/acceptance/v0_7"
PREFIX = "AIR_PARITY "
V07_PREFIX = "AIR_V07_PARITY "
ACCEPTANCE_ENTRIES = {
    "shipping_quote_ok": "quote",
    "shipping_quote_express_bug": "quote",
    "shipping_quote_boundary": "quote",
    "optional_eq_early_return": "quote",
    "optional_eq_early_return_bug": "quote",
    "intermediate_overflow": "quote",
    "vacuous_contradictory_entry": "quote",
    "unsupported_feature": "quote",
    "budget_exhausted": "quote",
    "bounded_approval_state": "step_guard",
}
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


def _cargo_cmd_and_env():
    env = os.environ.copy()
    path_parts = [p for p in env.get("PATH", "").split(os.pathsep) if p]
    cargo_bin = Path.home() / ".cargo" / "bin"
    if cargo_bin.is_dir() and str(cargo_bin) not in path_parts:
        path_parts.insert(0, str(cargo_bin))
    if os.name == "nt" and shutil.which("link.exe", path=os.pathsep.join(path_parts)) is None:
        mingw = Path(r"C:\msys64\mingw64\bin")
        if mingw.is_dir():
            if str(mingw) not in path_parts:
                path_parts.insert(0, str(mingw))
            env.setdefault("RUSTUP_TOOLCHAIN", "stable-x86_64-pc-windows-gnu")
            flags = env.get("RUSTFLAGS", "").strip()
            stack_flag = "-C link-arg=-Wl,--stack,8388608"
            if "--stack" not in flags:
                env["RUSTFLAGS"] = f"{flags} {stack_flag}".strip()
    env["PATH"] = os.pathsep.join(path_parts)
    cargo = shutil.which("cargo", path=env["PATH"]) or "cargo"
    return cargo, env


def decode_witness_arg(value):
    if type(value) in (bool, int):
        return value
    if type(value) is dict and "variant" in value and value.keys() <= {"variant", "args"}:
        tag = value["variant"]
        require(type(tag) is str and bool(tag), "Invalid encoded Rust variant")
        raw_args = value.get("args", ())
        require(type(raw_args) is list or raw_args == (), "Invalid encoded Rust variant args")
        return Variant(tag, tuple(decode_witness_arg(item) for item in raw_args))
    require(type(value) is dict and value.keys() == {"type", "fields"},
            "Invalid encoded Rust witness arg")
    name, fields = value["type"], value["fields"]
    require(type(name) is str and type(fields) is dict,
            "Invalid typed fields in Rust witness")
    return Record.make(name, {k: decode_witness_arg(v) for k, v in fields.items()})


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
    cargo, env = _cargo_cmd_and_env()
    result = subprocess.run(
        [cargo, "test", "--offline", "--locked", "--manifest-path",
         "verifiers/rust/Cargo.toml", "--lib", "solver_air::tests::report_parity_fixtures",
         "--", "--exact", "--nocapture"],
        cwd=ROOT, env=env, text=True, stdout=subprocess.PIPE, check=True, timeout=180,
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

    v07_res = subprocess.run(
        [cargo, "test", "--offline", "--locked", "--manifest-path",
         "verifiers/rust/Cargo.toml", "--lib", "solver_air::tests::report_v07_parity_fixtures",
         "--", "--exact", "--nocapture"],
        cwd=ROOT, env=env, text=True, stdout=subprocess.PIPE, check=True, timeout=180,
    )
    v07_expected = {("solver_parity", name, "quote") for name in EXPECTED} | {
        ("acceptance_v07", name, entry) for name, entry in ACCEPTANCE_ENTRIES.items()
    }
    v07_seen = set()
    for line in v07_res.stdout.splitlines():
        if not line.startswith(V07_PREFIX):
            continue
        suite, name, entry, verdict, eligibility, act_eligible, reason_code, clause, witness = json.loads(
            line[len(V07_PREFIX):]
        )
        key = (suite, name, entry)
        require(key in v07_expected and key not in v07_seen, f"Unexpected v0.7 parity row: {key}")
        v07_seen.add(key)
        base = FIXTURES if suite == "solver_parity" else ACCEPTANCE
        source = (base / f"{name}.air").read_text(encoding="utf-8")
        checked, problem = check_contract(source)
        require(problem is None, f"{suite}/{name}: {problem}")
        py_res = verify_policy_source(source, entry)
        require(
            (py_res.verdict, py_res.eligibility, py_res.activation_eligible, py_res.reason_code, py_res.failed_clause)
            == (verdict, eligibility, act_eligible, reason_code, clause),
            f"{suite}/{name}: Python={(py_res.verdict, py_res.eligibility, py_res.activation_eligible, py_res.reason_code, py_res.failed_clause)} "
            f"vs Rust={(verdict, eligibility, act_eligible, reason_code, clause)}",
        )
        if py_res.verdict == "Verified":
            chk = verify_proof_bundle(py_res.proof_bundle, source, entry, require_non_vacuous=False)
            require(chk.ok and chk.snapshot is not None, f"{suite}/{name}: bundle check failed: {chk.reason_code}")
            require(chk.snapshot.activation_eligible == act_eligible, f"{suite}/{name}: activation mismatch")
        elif py_res.verdict == "Refuted":
            require(witness is not None and clause is not None, f"{suite}/{name}: missing Rust witness")
            replay = _Replay(checked)
            replay.call(entry, [decode_witness_arg(v) for v in witness])
            require(replay.clause == clause, f"{suite}/{name}: Rust witness {witness} did not replay at clause {clause}")
        else:
            require(witness is None and not act_eligible, f"{suite}/{name}: unexpected witness/activation on Inconclusive")
    require(v07_seen == v07_expected, f"Missing v0.7 parity rows: {v07_expected - v07_seen}")
    print(f"{len(v07_seen)} v0.7 Python/Rust/Replay cases agree ({len(ACCEPTANCE_ENTRIES)} acceptance + {len(EXPECTED)} parity)")


if __name__ == "__main__":
    main()
