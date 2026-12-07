# AGENTS.md

Context for any AI coding assistant working in this repository.

## What this is
VectoCheck (`.air`) is a decidable, capability-safe IR for AI agent harnesses. The repo holds the spec, two static verifiers (Python, Rust), a Python runtime that interprets verified contracts, a local dashboard, and an adversarial red-team suite. See `README.md` for the layout and `docs/ARCHITECTURE.md` for the design.

## Source of truth
`specs/` defines the language. Code is subordinate to it. If a change alters what `.air` accepts or rejects, update `specs/grammar/vectocheck_v0_3.ebnf` and `specs/proofs/FORMAL_DECIDABILITY_SPEC.md` first, then both verifiers.

## Invariants you must not break
1. **Zero third-party dependencies.** Python packages keep `dependencies = []`. The Rust crate has no `[dependencies]`, `[dev-dependencies]` or `[build-dependencies]`. Use only the standard library. `ci/check_zero_deps.py` enforces this.
2. **No ambient authority.** Every capability a function uses, directly or through a callee, must appear in its `effects [...]`. Never add a code path that reaches a capability without it being passed in explicitly.
3. **Decidability.** No loops, no recursion (direct or mutual), no higher-order references to functions or capabilities. The call graph is a DAG.
4. **Totality.** Capabilities and functions return `Result[T, E]`. Runtime code returns `Err`, it does not raise past the harness boundary. A failed `requires`/`ensures` is an `Err` too.
5. **The contract is the program.** The runtime interprets the verified `.air` AST (`vectocheck_runtime.lang`). Do not add hand-written harness logic beside it; change `specs/contracts/agent_harness.air` instead. There is one front end (`verifiers/python/vectocheck_py`); never add a second parser or a regex check.
6. **Fail closed.** Every runtime branch writes to the audit log; an audit failure stops the episode. A write is audited before it happens.
7. **Python/Rust parity.** `verifiers/python` and `verifiers/rust` must accept the same inputs and reject the rest with the same error code. `verifiers/rust/src/lib.rs` is a line-for-line port; a change to one needs the matching change to the other. The differential fuzzer enforces this. The same holds for the two interpreters: `runtimes/python/vectocheck_runtime/lang/interpreter.py` and `verifiers/rust/src/runtime.rs` must return the same value (including every `Err` text), make the same capability calls and run out of fuel and depth at the same point. A new builtin or form goes into both in the same PR; `tests/redteam/fuzz/runtime_differential_fuzzer.py` enforces this for the native, WebAssembly and ctypes builds.
8. **Exploit vectors stay rejected.** Every file in `tests/fixtures/invalid_vectors/` must be rejected by both verifiers with the code listed for it in `EXPECTED.tsv`. Add a new vector and manifest line for each new attack class you fix. Files in `tests/fixtures/valid_vectors/` must stay accepted.

9. **The benchmark only goes up.** `benchmark/BASELINE.json` is the bar every new VectoCheck version must beat. `vectocheck bench check` must match it exactly. Raise it with `vectocheck bench record`, which refuses regressions and refuses a version bump that solves no open check. See `benchmark/README.md`.

## Never
- Weaken, skip or delete a test or exploit vector to make CI pass.
- Edit `benchmark/BASELINE.json` by hand, or weaken a benchmark task (its cases, planted bugs or expected verdicts) to make the gate pass.
- Add a dependency, even a "dev-only" one.
- Put adversarial payloads anywhere outside `tests/`.
- Commit secrets, API keys, `.jsonl` audit logs or vault contents.
- Push to the `release` branch, turn Vercel git deploys back on in `vercel.json`, or deploy to Vercel any other way. Vercel Hobby allows 100 deployments a day; releases are batched through the "Release to Vercel" workflow (see `docs/RELEASING.md`). Keep pushes to PR branches few: commit locally and push when a piece of work is ready.

## How to verify a change
Run everything with one command:

```bash
ci/verify_all.sh
```

It runs the zero-dependency audit, both verifiers against the canonical contract, the valid fixtures and every exploit vector (checking the expected error code), all Python unit tests, the red-team suite with the 250-iteration fuzzer, the Rust tests, the Python/Rust verifier differential fuzzer, and the runtime differential fuzzer against the native, WebAssembly and ctypes builds of the Rust engine, and finally the benchmark gate. Requires Python 3.11+, a Rust toolchain with the `wasm32-unknown-unknown` target (the script adds it with rustup if missing) and Node 18+.

CI runs the same checks in three workflows: `ci-verify`, `fuzz-adversarial` and `rust-zero-dep-audit`. All three must be green before merging.

## Working with the owner
The repo owner is not a full-time developer. Report results in plain English: what changed, what you ran, and whether it passed. Work on a branch and open a pull request; `main` is protected.
