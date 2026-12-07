# Contributing to VectoCheck

Thank you for helping make VectoCheck and VectoCheck stronger. Before opening a pull request, keep these core project rules in mind:

## Core Invariants

1. **Zero third-party dependencies:** Python packages keep `dependencies = []`, and the Rust crate has no external crates. Use standard libraries only (`python ci/check_zero_deps.py` enforces this).
2. **Specs are the source of truth:** Any change to what `.air` accepts or rejects starts in [`specs/grammar/vectocheck_v0_3.ebnf`](specs/grammar/vectocheck_v0_3.ebnf) and [`specs/proofs/FORMAL_DECIDABILITY_SPEC.md`](specs/proofs/FORMAL_DECIDABILITY_SPEC.md), followed by both static verifiers.
3. **Python and Rust lockstep parity:** Changes to verification rules or runtime semantics must go into both the Python implementation (`verifiers/python/`, `runtimes/python/`) and the Rust implementation (`verifiers/rust/src/lib.rs`, `verifiers/rust/src/runtime.rs`) in the same pull request. Both engines must produce identical verdicts, values, error codes, and fuel exhaustion behavior.
4. **Exploit vectors stay rejected:** Every new attack class fixed in the verifiers needs a corresponding fixture in `tests/fixtures/invalid_vectors/` and an entry in `tests/fixtures/invalid_vectors/EXPECTED.tsv`.
5. **The benchmark only moves forward:** Never edit `benchmark/BASELINE.json` by hand or weaken any benchmark case. Use `bin/vectocheck bench check` to verify there are no regressions.

## Running Checks Locally

Run the full verification suite before submitting a pull request:

```bash
ci/verify_all.sh
```

This runs the zero-dependency audit, both static verifiers against all valid and exploit vectors, Python and Rust unit tests, the adversarial red-team suite, the differential fuzzers, WebAssembly and native engine bindings, and the benchmark gate.

## Submitting Changes

1. Branch from `main` (do not push directly to `main` or `release`).
2. Keep pull requests focused, explain what changed in plain English, and include which checks you ran.
3. For AI-generated field reports on real projects, use the `vectocheck_report` tool or the [field-report issue template](.github/ISSUE_TEMPLATE/field-report.md).
