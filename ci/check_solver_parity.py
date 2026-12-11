"""Compare the offline solvers on checked-in arithmetic rules, without a CLI."""
import json
from pathlib import Path
import subprocess

from vectocheck.air import check_contract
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
    "early_amount": ("Inconclusive", "unknown", None),
    "guarded_debit": ("Verified", "witnessed", None),
    "guarded_fee": ("Verified", "witnessed", None),
    "impossible_limit": ("Verified", "proved_empty", None),
    "missing_fee": ("Refuted", "witnessed", 2),
    "unguarded_fee": ("Inconclusive", "witnessed", None),
    "unreachable_amount": ("Verified", "proved_empty", None),
}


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
    seen = set()
    for line in result.stdout.splitlines():
        if not line.startswith(PREFIX):
            continue
        name, verdict, eligibility, clause, witness = json.loads(line[len(PREFIX):])
        require(name in EXPECTED and name not in seen, f"Unexpected Rust fixture row: {name}")
        seen.add(name)
        source = (FIXTURES / f"{name}.air").read_text(encoding="utf-8")
        checked, problem = check_contract(source)
        require(problem is None, f"{name}: {problem}")
        report = check_function(checked, "quote", budget=50_000)
        python = (report.verdict, report.eligibility, report.clause)
        rust = (verdict, eligibility, clause)
        require(python == rust == EXPECTED[name],
                f"{name}: Python={python}, Rust={rust}, expected={EXPECTED[name]}")
        if verdict == "Refuted":
            replay = _Replay(checked)
            replay.call("quote", witness)
            require(replay.clause == clause, f"{name}: Rust witness did not replay in Python")
        else:
            require(witness is None, f"{name}: unexpected Rust counterexample")
    require(seen == EXPECTED.keys(), f"Missing Rust fixture rows: {EXPECTED.keys() - seen}")
    print(f"{len(seen)} shared AIR cases agree; Rust counterexamples replay in Python")


if __name__ == "__main__":
    main()
