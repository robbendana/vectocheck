# VectoCheck v0.7.0 Release Candidate Evidence Ledger

This document records verified build, packaging, functional, security, parity, benchmark, and demo evidence for release candidate **`solver/v0.7.0`** built on baseline commit `cb31188ea4b4d5cc38328937b7b7519935ad0402` and independently reviewed checkpoint `c9a69c50296a1b3a56f96a601ac76e171d45c146`.

- **Verified code commit:** `0144acf5666ef47977be5828324c13b0deb31c69` (contains release-gate fixes `313d883` + 0.7.0 vector refresh and `v0.8.0` open frontier task)
- **Proposed public surface:** Source checkout + standalone `vectocheck 0.7.0` Python wheel/sdist package (`dependencies = []`, Python `3.11+` for `vectocheck` CLI/Gateway; `3.10+` for verifier/runtime) + local Rust/Wasm engine builds. No hosted deployment, release tag, merge, or PyPI publish occurred.
- **Host environment:** Windows 11 (`10.0.26300-SP0`), AMD64, 12 CPUs, Python `3.12.10`, Rust GNU toolchain (`stable-x86_64-pc-windows-gnu`) + `wasm32-unknown-unknown`, Node.js (for WebAssembly conformance).

---

## 1. Release Artifacts & Hashes (`0144acf5666ef47977be5828324c13b0deb31c69`)

Python packages were built from repo-root [pyproject.toml](../pyproject.toml) and [MANIFEST.in](../MANIFEST.in) mapping `vectocheck`, `vectocheck.gateway`, `vectocheck_py`, `vectocheck_runtime`, and `vectocheck_runtime.lang` into isolated temporary `dist/` artifacts:

| Artifact | Size (bytes) | SHA-256 | Notes |
| :--- | ---: | :--- | :--- |
| `vectocheck-0.7.0-py3-none-any.whl` | `347,985` | `121F79BF8C849B8B9F0C9206D02153BF51237C7C85F7FBF6837EAD0A1065A3DB` | Standalone pure-stdlib wheel verified outside checkout (`--no-deps`) |
| `vectocheck-0.7.0.tar.gz` | `341,727` | `795C7C642F01DA2902EA36D6D18837CCEE1C21EB27B1D698D3E9F8D94AD10078` | PEP 517 source distribution verified outside checkout (`--no-deps`) |
| `runtimes/engine/dist/vectocheck_engine.dll` | `2,139,328` | `03313C8E6968C95155411F6140CECB48189CE3BA6C9A576FE75F193533EF0686` | Native Windows Rust C ABI shared library (`--locked --release`, gitignored) |
| `runtimes/engine/dist/vectocheck_engine.wasm` | `512,210` | `3C6691EAD4D3670B0C386DB2395E09BA2B05DE0456710567DE241DC1248492E4` | WebAssembly engine (`wasm32-unknown-unknown --locked --release`, gitignored) |
| `verifiers/rust/target/release/vectocheck-check.exe` | `2,482,796` | `B0F42257F9938B8FC7494A61A8F066459025AA70CB24278321000FC3EB088881` | Native Rust CLI verifier (`--offline --locked --release`, gitignored) |
| `verifiers/rust/target/release/vectocheck-run.exe` | `2,741,229` | `FD9736019522F17E5A3E3DB909977A59427FF5F2D8DB68E1B2DA799E2B54CCF5` | Native Rust execution runner (`--offline --locked --release`, gitignored) |

---

## 2. Clean-Install Verification Results (Release Gate 1)

Both `vectocheck-0.7.0-py3-none-any.whl` and `vectocheck-0.7.0.tar.gz` were installed with `--no-deps` into separate empty virtual environments with `PYTHONPATH` cleared and working directory set completely outside the checkout (`%TEMP%\vc_pkg_verify\smoke`).

- **`pip list --format=freeze` (both envs):** `pip==25.0.1` and `vectocheck==0.7.0` only (zero third-party runtime packages).
- **Commands verified passing in both clean environments:**
  - `vectocheck --version` -> `vectocheck 0.7.0` (exit `0`)
  - `python -c "import vectocheck, vectocheck.gateway, vectocheck_py, vectocheck_runtime, vectocheck_runtime.lang; print('imports ok:', vectocheck.__version__)"` -> `imports ok: 0.7.0` (exit `0`)
  - `vectocheck doctor` -> `VectoCheck 0.7.0: OK (Python 3.12, verifier and runtime load, installed package)` (exit `0`)
  - `vectocheck prove shipping_quote_ok.air --out ship_<kind>.proof.json --json` -> exit `0` (`Verified`)
  - `vectocheck prove shipping_quote_ok.air --verify-proof ship_<kind>.proof.json --require-non-vacuous --json` -> exit `0` (`PROOF_ACCEPTED`)
  - `vectocheck prove shipping_quote_express_bug.air --json` -> exit `1` (`Refuted`, clause `2`)
  - `vectocheck gateway prove vectocheck-gateway.json --json` -> exit `0` (`Verified`, `obligations=40`)
  - `vectocheck gateway check vectocheck-gateway.json` -> exit `0` (`Policy policy_a.air: verified (acceptance.gateway.refund 1.0.0), sha256 c16a58eb...`, `proof verified: scope=bounded-air-v0.7 engine=0.7.0 obligations=40 eligibility=witnessed`)
- **Package vs. checkout command scope:** Standalone `prove`, `gateway prove/check/run/serve`, and `doctor` run directly from the installed package. Commands that depend on repository trees (`vectocheck new` / `change` reading `specs/grammar/` and `examples/expense_approver/`, and `vectocheck bench` reading `benchmark/`) remain source-checkout features.

---

## 3. Release Gates 2 & 3 — File Identity, Input Limits, Startup, Reload, Restart & Rollback

### Exact File Identity & Pre-Decode Input Bounds
- Implemented unified `read_bounded_utf8_file` in [proof_bundle.py](../tools/vectocheck/vectocheck/proof_bundle.py) and wired across [cli.py](../tools/vectocheck/vectocheck/cli.py), [gateway/cli.py](../tools/vectocheck/vectocheck/gateway/cli.py), and [gateway/policy.py](../tools/vectocheck/vectocheck/gateway/policy.py).
- Reads strictly in binary (`"rb"`) mode with `stat.S_ISREG` checks and pre-decode read bounds (`max_bytes + 1`) — zero `\r\n` universal-newline normalization. Raw file SHA-256 matches `source_sha256` byte-for-byte (CRLF vs. LF mismatch is caught with `SOURCE_MISMATCH` / `POLICY_HASH_MISMATCH`).
- Explicit published byte limits:
  - `MAX_SOURCE_BYTES = 65_536` (`.air` files checked before UTF-8 decode; overruns fail closed with `BUDGET_EXHAUSTED`).
  - `MAX_PROOF_FILE_BYTES = 1_048_576` (raw `.proof.json` disk read cap checked before UTF-8 decode and JSON parsing; permits pretty-printed whitespace while rejecting multi-megabyte DoS files with `BUDGET_EXHAUSTED`).
  - `MAX_PROOF_BYTES = 524_288` (canonical compact UTF-8 JSON logical limit enforced by `verify_proof_bundle`; overruns fail closed with `BUDGET_EXHAUSTED`).

### Durable Policy Promotion, Failed Reloads, Restart & Rollback
- Implemented in [gateway/core.py](../tools/vectocheck/vectocheck/gateway/core.py) and [gateway/http_transport.py](../tools/vectocheck/vectocheck/gateway/http_transport.py):
  - Successful `reload_policy` / `POST /admin/reload` stages and `fsync`s `state_dir/active_policy.json` (`vectocheck-gateway-active/1`), logs `PolicyReloaded` first to `audit.jsonl`, then atomically replaces `active_policy.json` alongside `self.policy`. On `AUDIT_WRITE_FAILED`, staged state is removed cleanly and neither memory nor disk changes.
  - Process restart loads `active_policy.json`, re-verifies exact source/proof/hash (`load_verified_policy`), reports `activation_source: "promoted_state"` and `durable: true` on `GET /healthz` and `GatewayStarted`, and serves promoted Policy B (`2.0.0`) immediately without modifying boot config.
  - Failed reloads (stale proof `SOURCE_MISMATCH`, wrong version `VERSION_MISMATCH`, vacuous `VACUOUS_POLICY`, path traversal HTTP `400`, NUL paths) log `PolicyReloadRejected` fail closed and leave both active memory and `active_policy.json` unchanged.
  - Corrupted, schema-mismatched, escaping (`"../escape.air"`), missing-proof, or hash-mismatched `active_policy.json` refuses startup fail closed (`ACTIVE_STATE_CORRUPT` / `POLICY_HASH_MISMATCH`), logs `PolicyActivationRejected`, and never silently falls back to boot config.
  - Explicit rollback via `reload_policy(policy_a, proof_a)` atomically updates `active_policy.json` back to Policy A (`1.0.0`), verified to survive subsequent restarts.
  - In addition, unproved policies (`proof_required: false`) that explicitly declare `ensures` clauses are checked for falsification in `Policy.__init__` and rejected when `Refuted`, resolving `gateway-mail-and-payments::refuses/frontier_policy_ensures_broken.air` cleanly while keeping legacy no-`ensures` configs intact.

---

## 4. Verification Runs on Final Code SHA `0144acf5666ef47977be5828324c13b0deb31c69`

All checks below ran after commit `0144acf`:

| Check / Suite | Command | Exact Result |
| :--- | :--- | :--- |
| Locked acceptance fixtures unchanged | `git diff --stat c9a69c5..HEAD -- tests/acceptance/v0_7/` | Empty diff (0 modifications) |
| Zero-dependency supply-chain audit | `py -3.12 ci/check_zero_deps.py` | **Pass** — `10 manifests/lockfiles and 125 Python files declare zero third-party dependencies` |
| Rust release test suite (`--offline --locked`) | `cargo test --manifest-path verifiers/rust/Cargo.toml --offline --locked --release` | **Pass** — `81 passed, 0 failed, 0 ignored` (`41` lib, `5` `offline_int32_proof`, `18` `redteam_vectors`, `11` `runtime`, `6` `solver_kernel`) |
| Python <-> Rust parity verifier suite | `py -3.12 ci/check_solver_parity.py` | **Pass** — `50` Slice-1 cases, `65` boundary observations, `60` v0.7 Python/Rust/Replay cases (`10` acceptance + `50` parity) agree |
| `verifiers/python` unit suite | `py -3.12 -m unittest discover -s verifiers/python/tests` | **Pass** — `25 passed, 0 failed, 0 skipped` |
| `runtimes/python` unit suite | `py -3.12 -m unittest discover -s runtimes/python/tests` | **Pass** — `90 total: 86 passed, 0 failed, 4 skipped` (4 Windows symlink tests require `SeCreateSymbolicLinkPrivilege`) |
| `inspector/dashboard` unit suite | `py -3.12 -m unittest discover -s inspector/dashboard/tests` | **Pass** — `17 passed, 0 failed, 0 skipped` |
| `tools/vectocheck` full unit suite | `py -3.12 -m unittest discover -s tools/vectocheck/tests -v` | **Pass** — `390 total: 385 passed, 0 failed, 5 skipped` (2x `go not installed`, 3x `cargo not on default PATH`) |
| Native Rust export tests (Cargo on PATH) | `py -3.12 -m unittest test_native_tests test_round2_field_report -v` | **Pass** — `50 total: 48 passed, 0 failed, 2 skipped` (all 3 exported Rust tests compiled & passed; only `go not installed` x2 skipped) |
| Targeted policy & gateway activation suites | `py -3.12 -m unittest test_policy_verifier test_gateway_proof_activation -v` | **Pass** — `27 passed, 0 failed, 0 skipped` |
| Benchmark gate (all engines) | `py -3.12 -m vectocheck bench check` | **Pass** — `VectoCheck 0.7.0: 547 of 548 benchmark checks pass. Matches the recorded baseline exactly: no regressions.` (`1` open `v0.8.0` nonlinear gateway frontier) |
| Local performance harness | `py -3.12 tests/acceptance/v0_7/measure_perf.py` | **Pass** — observed medians: `1.09 ms` (`shipping_quote_ok`), `8.77 ms` (`policy_a`), `10.11 ms` cold start, `10.09 ms` reload, `3.92 ms` (`247.0 calls/sec`) over 1,000 `call_tool` calls (`0` solver invocations) |
| 90-second interview demo + reset | `py -3.12 tools/vectocheck/examples/interview_demo/run_demo.py` & `--reset` | **Pass** — live CLI refute/verify + HTTP gateway `409 SOURCE_MISMATCH` / `200 POLICY_ACTIVATED` / restart `v2.0.0`; `.demo_state` removed (`False`) |

### Distinct Prior Independent Verification (`c9a69c50296a1b3a56f96a601ac76e171d45c146`)
Prior independent review checked comparison `cb31188...c9a69c5` (5 commits, 34 files) with 13 Python correctness tests, 5 external Rust tests, `check_solver_parity.py`, offline release build, zero-deps audit, outside-checkout launcher smoke test, and synthetic local latency (~7 ms startup/reload), and identified the clean-packaging, binary pre-decode read limits, and durable promotion/restart gaps closed on `0144acf`.

---

## 5. Scope & Reason-Code Matrix Summary

- **Verdicts & exit codes (`vectocheck prove` / `vectocheck-check --prove`):** `Verified` (`VERIFIED_WITNESSED`, exit `0`; `VERIFIED_VACUOUS` / `proved_empty`, exit `0` or exit `1` with `--require-non-vacuous`), `Refuted` (`REFUTED_POSTCONDITION`, exit `1`), `Inconclusive` (`ARITHMETIC_RANGE_UNPROVED`, `BUDGET_EXHAUSTED`, `UNSUPPORTED_CONSTRUCT`, `BAD_AIR`, `ENTRY_NOT_FOUND`, `NOT_PURE_OR_NO_ENSURES`, `NO_NORMAL_RESULT`, `EXECUTION_FAULT_OBSERVED`, `UNRESOLVED_OBLIGATION`, `MISSING_TARGET`, exit `2`).
- **Bundle & activation codes (`proof_bundle.py`, `gateway/policy.py`, `gateway/core.py`):** `PROOF_ACCEPTED`, `SCHEMA_MISMATCH`, `VERSION_MISMATCH`, `SCOPE_MISMATCH`, `SOURCE_MISMATCH`, `SOURCE_HASH_MISMATCH`, `ENTRY_MISMATCH`, `MALFORMED_PROOF`, `PROOF_CHECK_FAILED`, `INVALID_ELIGIBILITY`, `INVALID_WITNESS`, `WITNESS_REPLAY_FAILED`, `VACUOUS_POLICY`, `BAD_CANDIDATE`, `POLICY_ACTIVATED`, `POLICY_UNREADABLE`, `POLICY_HASH_MISMATCH`, `PROOF_MISSING`, `PROOF_MALFORMED`, `POLICY_INVALID`, `AUDIT_WRITE_FAILED`, `ACTIVE_STATE_CORRUPT`, `ACTIVE_STATE_WRITE_FAILED`.
- **Supported common parity (`bounded-air-v0.7`) vs. Python extensions & exclusions:** documented in [POLICY_VERIFIER.md](POLICY_VERIFIER.md).

---

## 6. Interview Demo Artifacts

- Launcher: [run_demo.py](../tools/vectocheck/examples/interview_demo/run_demo.py)
- Presenter script: [PRESENTER_SCRIPT.md](../tools/vectocheck/examples/interview_demo/PRESENTER_SCRIPT.md)
- Visual capture: [demo_screenshot.png](../tools/vectocheck/examples/interview_demo/demo_screenshot.png)
- Demo artifacts demonstrate the real offline CLI and local mock-backend HTTP gateway against locked acceptance fixtures (`shipping_quote_*`, `gateway_refund_policy_*`) and are interview collateral, not standalone release certification.

---

## 7. Explicitly Unverified / Out of Scope for This Candidate

- **GitHub Actions CI push workflows:** Not triggered on these branch commits because `[skip ci]` is required on pushes to conserve Actions quota.
- **Linux clean-install execution:** `.whl` and `.tar.gz` clean installations were executed on Windows `3.12.10` (Linux runtime clean-install was not run locally in this session).
- **Host toolchain exclusions:** Go (`2` tests in `tools/vectocheck/tests`) was not installed on this machine; `4` POSIX symlink tests skipped cleanly under Windows privilege constraints.
- **Hosted / live services:** No PyPI release, PR merge to `main`, push to `release`, DNS change, Vercel deployment, or live Stripe/email backend calls were performed.
- **Beyond `bounded-air-v0.7`:** Universal Python/Rust parity outside the documented common subset, nonlinear arithmetic (`frontier_policy_nonlinear_ensures_broken.air`), unbounded strings, and unverified external application logic remain out of scope.
