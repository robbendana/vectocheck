# VectoCheck v0.7.0 Release Candidate Evidence Ledger

This document records verified build, packaging, functional, crash-recovery, security, parity, benchmark, and demo evidence for release candidate **`solver/v0.7.0`**, built on baseline commit `cb31188ea4b4d5cc38328937b7b7519935ad0402`, independently reviewed checkpoint `c9a69c50296a1b3a56f96a601ac76e171d45c146`, and prior candidate checkpoint `0144acf5666ef47977be5828324c13b0deb31c69` (`a5f299d60eb0f6c87269b68fbd5b3d547cc6d0de`).

- **Tested code commit:** `f33c25c16d3f2f9b8fa925e5f78604591c446ead` (`afb7544` durable two-phase promotion + recovery tests -> `2da26a6` `MAX_JSON_DEPTH=128` -> `f33c25c` shared `_json_guard` across gateway HTTP & hosted transports).
- **Ledger commit scope:** Committed as a **docs-only** follow-up commit touching **only** `docs/RELEASE_EVIDENCE_v0.7.0.md`; `git diff --stat f33c25c16d3f2f9b8fa925e5f78604591c446ead..HEAD` changes zero source, test, fixture, or packaging files.
- **Working tree status on verification:** Clean (`git status --short` empty); `git diff --stat c9a69c50296a1b3a56f96a601ac76e171d45c146..HEAD -- tests/acceptance/v0_7/` is empty (`0` modifications to locked acceptance fixtures).
- **Proposed public surface:** Source checkout + standalone `vectocheck 0.7.0` Python wheel/sdist (`dependencies = []`, Python `3.11+` for CLI/Gateway; `3.10+` for verifier/runtime) + local Rust/Wasm engine builds. No PR merge, tag, PyPI publish, DNS change, or live deployment occurred.
- **Verified environments:**
  - **Windows:** Windows 11 (`10.0.26300-SP0`), `AMD64`, `12` CPUs, Python `3.12.10`, Rust `cargo 1.99.1` GNU toolchain (`stable-x86_64-pc-windows-gnu`), Node.js `v24.18.0`.
  - **Linux:** WSL2 Debian GNU/Linux 13 (`trixie`), kernel `Linux RobsLaptop 6.18.33.2-microsoft-standard-WSL2 #1 SMP PREEMPT_DYNAMIC Thu Jun 18 21:54:43 UTC 2026 x86_64`, Python `3.13.5`, local `ext4` filesystem (`/tmp/vc_linux_verify`), unprivileged `vcuser`.

---

## 1. Release Artifacts & Checksums (`f33c25c16d3f2f9b8fa925e5f78604591c446ead`)

Python distributions were built cleanly from detached checkouts of `f33c25c` using repo-root [pyproject.toml](../pyproject.toml) and [MANIFEST.in](../MANIFEST.in) mapping `vectocheck` (including `_json_guard.py`), `vectocheck.gateway`, `vectocheck_py`, `vectocheck_runtime`, and `vectocheck_runtime.lang` into isolated temporary `dist/` folders:

| Artifact | Platform Built On | Size (bytes) | SHA-256 | Notes |
| :--- | :--- | ---: | :--- | :--- |
| `vectocheck-0.7.0-py3-none-any.whl` | Windows 11 (`3.12.10`) | `350,668` | `EC586F5154522B893E51E0C368E5DE8B0129F3E8744AB94584F0FA8B3CD8635E` | Pure-stdlib wheel clean-installed outside repo (`--no-deps`) |
| `vectocheck-0.7.0.tar.gz` | Windows 11 (`3.12.10`) | `343,812` | `67E3EC5BC03A7C706B25B5A162F8354FF5D61E53FAA19A05255D9543B661DBB8` | PEP 517 sdist clean-installed outside repo (`--no-deps`) |
| `vectocheck-0.7.0-py3-none-any.whl` | Debian 13 (`3.13.5`) | `350,624` | `4D3A187A3D71F35B598CA8F617CAC52BC8A3137B8661D9F2B5ECCFF3A90B9578` | Pure-stdlib wheel clean-installed outside repo (`--no-deps`) |
| `vectocheck-0.7.0.tar.gz` | Debian 13 (`3.13.5`) | `343,860` | `32202ADBE86D95AC3AB046F70A71C7BF1956FF3DFC6DDB5F44BFB24331E2408A` | PEP 517 sdist clean-installed outside repo (`--no-deps`) |
| `verifiers/rust/target/release/vectocheck-check.exe` | Windows 11 (Rust GNU) | `2,482,796` | `8583D0CEF45AEA6EC661C1148B3E5C7701B8AB2E9B0BA07BD67C2B1E5C0451D5` | Native Rust CLI (`--offline --locked --release`, 0 warnings on `f33c25c`, gitignored) |
| `verifiers/rust/target/release/vectocheck-run.exe` | Windows 11 (Rust GNU) | `2,741,229` | `7B409D0A3792AE448878BF00F29A9E778DDA4B56A842DD048D47D33AF25CBAF2` | Native Rust runner (`--offline --locked --release`, 0 warnings on `f33c25c`, gitignored) |
| `runtimes/engine/dist/vectocheck_engine.dll` | Windows 11 (Rust GNU) | `2,139,328` | `93DDEF069D2736484CAC02BAB9FA03C6F16A7E2A1B6D2CCE41AD49E29A2AFE35` | Native C ABI cdylib built at `afb7544` (`git diff afb7544..f33c25c -- verifiers/rust runtimes/engine` empty, gitignored) |
| `runtimes/engine/dist/vectocheck_engine.wasm` | Windows 11 (`wasm32`) | `512,210` | `3C6691EAD4D3670B0C386DB2395E09BA2B05DE0456710567DE241DC1248492E4` | WebAssembly module built at `afb7544` (`git diff afb7544..f33c25c -- verifiers/rust runtimes/engine` empty, gitignored) |

---

## 2. Clean-Install Verification (Windows 11 & Debian 13 Linux)

Both `.whl` and `.tar.gz` artifacts were installed into empty `venv` environments with `--no-deps`, `PYTHONPATH` unset, and working directories completely outside the repository (`%TEMP%\vc_win_clean\smoke` on Windows, `/tmp/vc_linux_verify/smoke` on Linux):

- **`pip list --format=freeze`:** Contains only `pip` (`25.0.1` Windows / `25.1.1` Linux) and `vectocheck==0.7.0` (zero third-party packages).
- **Commands verified passing in all 4 clean environments (Win `.whl`, Win `.tar.gz`, Linux `.whl`, Linux `.tar.gz`):**
  - `vectocheck --version` -> `vectocheck 0.7.0` (exit `0`)
  - `python -c "import vectocheck, vectocheck.gateway, vectocheck_py, vectocheck_runtime, vectocheck_runtime.lang; print('imports ok:', vectocheck.__version__)"` -> `imports ok: 0.7.0` (exit `0`)
  - `vectocheck doctor` -> `OK` in installed-package mode (exit `0`)
  - `vectocheck prove shipping_quote_ok.air --out ... --json` -> exit `0` (`Verified` / `VERIFIED_WITNESSED`, `4` obligations)
  - `vectocheck prove shipping_quote_ok.air --verify-proof ... --require-non-vacuous --json` -> exit `0` (`PROOF_ACCEPTED`)
  - `vectocheck prove shipping_quote_express_bug.air --json` -> exit `1` (`Refuted` / `REFUTED_POSTCONDITION`, clause `2`, Express witness replayed)
  - `vectocheck prove vacuous_contradictory_entry.air --require-non-vacuous --json` -> exit `1` (`VERIFIED_VACUOUS`, `eligibility=proved_empty`, `activation_eligible=false`)
  - `vectocheck prove unsupported_feature.air --json` -> exit `2` (`Inconclusive` / `UNSUPPORTED_CONSTRUCT`)
  - `vectocheck prove budget_exhausted.air --json` -> exit `2` (`Inconclusive` / `BUDGET_EXHAUSTED`)
  - `vectocheck gateway prove vectocheck-gateway.json --json` -> exit `0` (`Verified`, `obligations=40` on `gateway_refund_policy_a.air`)
  - `vectocheck gateway check vectocheck-gateway.json` -> exit `0` (`proof verified: scope=bounded-air-v0.7 engine=0.7.0 obligations=40 eligibility=witnessed`)
- **Linux checkout launcher:** `bin/vectocheck --version` and `bin/vectocheck doctor` passed (`exit 0`) from the clean Linux clone (`/tmp/vc_linux_verify/src`).
- **Installed package vs. source-checkout command scope:** Standalone `doctor`, `prove`, and `gateway prove/check/run/serve` work directly from the installed package. Commands requiring checked-out repository trees (`vectocheck bench` needing `benchmark/BASELINE.json`, `vectocheck new`/`change`/`vectocheck_guide` needing `examples/expense_approver/app.air`, and default `vectocheck skills`) remain checkout-scoped: running `vectocheck bench check` outside a repo exited `1` (`0 of 0 benchmark checks pass`) and `vectocheck new ... --exchange ...` exited `2` (`No such file or directory ... examples/expense_approver/app.air`) on both Windows and Linux.

---

## 3. Crash-Recoverable Durable Promotion, File Identity & Cross-Python HTTP Hardening

### Two-Phase Durable Promotion Protocol ([gateway/core.py](../tools/vectocheck/vectocheck/gateway/core.py))
- **`reload_policy` / `POST /admin/reload` protocol:**
  1. Validates candidate AIR and proof bundle completely via `load_verified_policy` (failing fast before touching disk or memory on `SOURCE_MISMATCH`, `VERSION_MISMATCH`, `VACUOUS_POLICY`, path traversal HTTP `400`, or NUL paths).
  2. Acquires `active_policy.lock` (`_FileLock`) and writes + `fsync`s `state_dir/active_policy.json` (`commit_state: "pending_audit"`, `promotion_id`, validated `previous_state`) via `.tmp` + `os.replace` + POSIX directory `fsync` (`_fsync_dir_best_effort`). Any lock or disk-write failure returns explicit `ACTIVE_STATE_WRITE_FAILED` (HTTP `409`), unlinks `.tmp`, keeps the prior policy active in memory and on disk, never records `PolicyReloaded`, and logs `PolicyReloadRejected` when the audit log is writable.
  3. Appends + `fsync`s `PolicyReloaded` (tagged with `promotion_id`) to `audit.jsonl`. If `AUDIT_WRITE_FAILED` occurs, `_restore_active_state` restores `previous_state` (or removes `active_policy.json` when reverting to `boot_config`), keeps the prior policy active, and returns `AUDIT_WRITE_FAILED` (`409`).
  4. Writes `commit_state: "committed"` (dropping `previous_state`) best-effort and swaps `self.policy`.
- **Startup reconciliation (`Gateway.__init__` -> `_load_and_recover_active_state`):**
  - After `HashChainedAuditLog` verifies `audit.jsonl`, inspects `active_policy.json`. If `commit_state == "pending_audit"`:
    - Matching `PolicyReloaded(promotion_id)` present in `audit.jsonl` -> **rolls forward** (`PolicyPromotionRecovered`, `outcome="rolled_forward"`), finalizes `committed`, verifies candidate via `load_verified_policy`.
    - No matching `PolicyReloaded(promotion_id)` -> **rolls back** (`PolicyPromotionRecovered`, `outcome="rolled_back"`) to `previous_state` (or deletes un-audited pending state to revert to `boot_config`) and verifies restored policy.
  - Tampered/missing/invalid `pending_audit` fields (`promotion_id`, schema, hash, escaping path) fail closed with `ACTIVE_STATE_CORRUPT`.
- **Filesystem durability scope:** Guaranteed on local filesystems with atomic `rename(2)`/`os.replace` + `fsync`/`FlushFileBuffers` (Linux ext4/xfs, Windows NTFS). Explicitly excludes NFS without synchronous metadata guarantees and ephemeral serverless `/tmp` (e.g., Vercel lambdas use immutable `boot_config`).

### Bounded File Identity & HTTP JSON Nesting Guard ([proof_bundle.py](../tools/vectocheck/vectocheck/proof_bundle.py), [_json_guard.py](../tools/vectocheck/vectocheck/_json_guard.py))
- Unified `read_bounded_utf8_file` reads `.air`, `.proof.json`, and `active_policy.json` in binary mode (`"rb"`) with `stat.S_ISREG` and pre-decode byte caps (`MAX_SOURCE_BYTES = 65_536`, `MAX_PROOF_FILE_BYTES = 1_048_576`, logical `MAX_PROOF_BYTES = 524_288`), preserving exact UTF-8/CRLF vs. LF SHA-256 identity.
- Extracted shared [_json_guard.py](../tools/vectocheck/vectocheck/_json_guard.py) (`MAX_JSON_DEPTH = 128`, string-escape-aware depth check + duplicate-key and `NaN`/`Infinity` rejection) for both [gateway/http_transport.py](../tools/vectocheck/vectocheck/gateway/http_transport.py) and [hosted.py](../tools/vectocheck/vectocheck/hosted.py) after Linux Python `3.13.5` testing caught that CPython `3.13` `json.loads` no longer raises `RecursionError` at nesting depth `6,000`.
- **Compatibility notes ([POLICY_VERIFIER.md](POLICY_VERIFIER.md), [GATEWAY.md](GATEWAY.md)):** Unproved configs (`proof_required: false`, legacy default) still run offline falsification when the policy declares explicit `ensures` clauses (`Policy.__init__`), rejecting `Refuted` contracts while keeping `Inconclusive` and no-`ensures` configs backward-compatible. Known nonlinear arithmetic (`*`, `/`, `%`, non-constant `x + y`, tracked by `v0.8.0` open frontier `frontier_policy_nonlinear_ensures_broken.air`) stays explicitly outside `bounded-air-v0.7`.

---

## 4. Verification Runs on Final Code SHA `f33c25c16d3f2f9b8fa925e5f78604591c446ead`

### Track A — Windows 11 (`10.0.26300-SP0`, Python `3.12.10`, GNU Rust `cargo 1.99.1`)

| Check / Suite | Command / Scope | Exact Result |
| :--- | :--- | :--- |
| Locked fixtures unchanged | `git diff --stat c9a69c5..HEAD -- tests/acceptance/v0_7/` | **Pass** — Empty diff (`0` modifications) |
| Zero-dependency audit | `py -3.12 ci/check_zero_deps.py` | **Pass** — `10 manifests/lockfiles and 126 Python files declare zero third-party dependencies` |
| Rust locked release build | `RUSTFLAGS="-D warnings ..." cargo build --offline --locked --release --all-targets` | **Pass** — `0` warnings (`vectocheck-check.exe`, `vectocheck-run.exe`) |
| Rust release test suite | `cargo test --manifest-path verifiers/rust/Cargo.toml --offline --locked --release` | **Pass** — `81 passed, 0 failed, 0 ignored` (`41` lib, `5` `offline_int32_proof`, `18` `redteam_vectors`, `11` `runtime`, `6` `solver_kernel`) |
| Python <-> Rust parity | `py -3.12 ci/check_solver_parity.py` | **Pass** — `50` Slice-1 cases, `65` boundary observations, `60` v0.7 Python/Rust/Replay cases (`10` acceptance + `50` parity) agree |
| `verifiers/python/tests` | `py -3.12 -m unittest discover -s tests` | **Pass** — `25 passed, 0 failed, 0 skipped` |
| `runtimes/python/tests` | `py -3.12 -m unittest discover -s tests` | **Pass** — `90 total: 86 passed, 0 failed, 4 skipped` (Windows symlink `SeCreateSymbolicLinkPrivilege` requirement) |
| `inspector/dashboard/tests` | `py -3.12 -m unittest discover -s tests` | **Pass** — `17 passed, 0 failed, 0 skipped` |
| `tools/vectocheck/tests` | `py -3.12 -m unittest discover -s tests` (`RUSTUP_TOOLCHAIN=stable-x86_64-pc-windows-gnu`) | **Pass** — `392 total: 390 passed, 0 failed, 2 skipped` (`test_native_tests...test_go`, `test_round2_field_report...test_go` skipped: `go` not installed; all Rust export & gateway suites passed) |
| Benchmark gate | `py -3.12 -m vectocheck bench check` | **Pass** — `VectoCheck 0.7.0: 547 of 548 benchmark checks pass. Matches the recorded baseline exactly: no regressions.` (`1` open `v0.8.0` nonlinear frontier) |
| Local performance harness | `py -3.12 tests/acceptance/v0_7/measure_perf.py` | **Pass** — medians: `1.00 ms` (`shipping_quote_ok`), `8.47 ms` (`policy_a`), `9.87 ms` cold start, `21.04 ms` reload, `3.34 ms` (`292.8 calls/sec`) over `1,000` `call_tool` calls (`0` solver calls) |
| Clean detached packaging + smoke | Detached `vc_win_clean`: `.whl` & `.tar.gz` `--no-deps`, `PYTHONPATH=""` | **Pass** — both `.whl` and `.tar.gz` passed all CLI/import/doctor/prove/gateway checks; `bench check` outside repo exit `1`; `new` exit `2` |
| 90-second interview demo | `py -3.12 .../interview_demo/run_demo.py` & `--reset` in clean checkout | **Pass** — matched `PRESENTER_SCRIPT.md`; `.demo_state` removed |

### Track B — Linux (`WSL2 Debian GNU/Linux 13 trixie`, Kernel `6.18.33.2`, Python `3.13.5`, `ext4`, `vcuser`)

| Check / Suite | Command / Scope | Exact Result |
| :--- | :--- | :--- |
| Zero-dependency audit | `python3 ci/check_zero_deps.py` | **Pass** — `OK: 10 manifests/lockfiles and 126 Python files declare zero third-party dependencies` |
| `verifiers/python/tests` | `python3 -m unittest discover -s tests` | **Pass** — `25 passed, 0 failed, 0 skipped` |
| `runtimes/python/tests` | `python3 -m unittest discover -s tests` | **Pass** — `90 passed, 0 failed, 0 skipped` (**all** POSIX symlink tests pass cleanly on `ext4`) |
| `inspector/dashboard/tests` | `python3 -m unittest discover -s tests` | **Pass** — `17 passed, 0 failed, 0 skipped` |
| `tools/vectocheck/tests` (11 core suites) | `policy_verifier`, `gateway_proof_activation`, `gateway`, `hosted`, `v04_tooling`, `proof_certificate`, `checked_arithmetic`, `rule_checks`, `runtime`, `bench`, `solver` | **Pass** — `170 passed, 0 failed, 0 skipped` (`16+13+38+16+14+10+4+14+13+19+13`); Rust/Go-invoking test modules skipped on Linux container (no Cargo/Go installed there) |
| Clean packaging + smoke + `bin/vectocheck` | Isolated `/tmp/vc_linux_verify`: `.whl` & `.tar.gz` `--no-deps`, `PYTHONPATH=""` | **Pass** — both `.whl` and `.tar.gz` passed all CLI/import/doctor/prove/gateway checks (`exit 0/1/2` exact); checkout `bin/vectocheck` passed; outside-repo `bench`/`new` exited `1`/`2` |
| Installed-wheel gateway lifecycle & real POSIX recovery (`vcuser`) | `/tmp/vc_linux_verify/venv_whl/bin/python` outside repo on `ext4` | **Pass** — Policy A allows `$400` (`0` solver calls on `call_tool`); stale proof rejected `SOURCE_MISMATCH`; real POSIX `0444 active_policy.tmp` -> `ACTIVE_STATE_WRITE_FAILED` + `.tmp` unlinked + A kept live + `PolicyReloadRejected`; follow-up promote B -> `$400` pending; real POSIX `chmod 0555 .state` on durable B -> `ACTIVE_STATE_WRITE_FAILED` preserving durable B bytes; restart loads B (`promoted_state`); crash before `PolicyReloaded` rolls back on startup (`rolled_back`); crash before Phase 3 clear rolls forward (`rolled_forward`); explicit rollback A + restart loads A |
| 90-second interview demo | `python3 .../interview_demo/run_demo.py` & `--reset` in clean Linux clone | **Pass** — matched `PRESENTER_SCRIPT.md`; `.demo_state` removed |

---

## 5. Independent 3-Reviewer Read-Only Audit on `f33c25c16d3f2f9b8fa925e5f78604591c446ead`

Three isolated read-only reviewers verified Candidate SHA `f33c25c16d3f2f9b8fa925e5f78604591c446ead` directly with clean repository status before and after inspection:

1. **Failure & Recovery Reviewer (`0253dc5b`) — PASS (`67 / 67` passed):** Verified two-phase ordering (`pending_audit` -> `PolicyReloaded(promotion_id)` -> `committed`), `.tmp` cleanup, tampered `pending_audit` `ACTIVE_STATE_CORRUPT`, non-wedging reloads, HTTP `/admin/reload` path/hash hardening, and `_json_guard.MAX_JSON_DEPTH = 128` across `test_gateway_proof_activation` (`13/13`), `test_gateway` (`38/38`), and `test_hosted` (`16/16`). Recorded two low-probability multi-fault edge-case observations for future hardening (partial `.head` anchor failure after `audit.jsonl` append syncs 1-ahead event on restart while failing closed via `_unanchored_tail = True` live; compound `AUDIT_WRITE_FAILED` + swallowed rollback `OSError` followed by same-process reload reads on-disk `pending_audit` unless restarted — still proof-checked by `load_verified_policy`).
2. **Packaging & Parity Reviewer (`5f1fb9e3`) — PASS:** Audited [pyproject.toml](../pyproject.toml), [MANIFEST.in](../MANIFEST.in), [bin/vectocheck](../bin/vectocheck), [doctor.py](../tools/vectocheck/vectocheck/doctor.py), `ci/check_zero_deps.py` (`10`/`126`), cold `--offline --locked --release` Rust build/test (`81/81`, `0` warnings), `ci/check_solver_parity.py` (`50`/`65`/`60`), and isolated `--no-deps` wheel/sdist installs including `_json_guard` boundary (`depth=128` accepted, `depth=129` `ValueError`). Noted non-blocking `project.license` TOML deprecation warning (`2027-Feb-18` deadline).
3. **Acceptance & Docs Reviewer (`e97504ec`) — PASS:** Confirmed `tests/acceptance/v0_7/` diff from `c9a69c5` empty, verified every locked acceptance fixture verdict (`shipping_quote_ok`, `shipping_quote_express_bug`, `shipping_quote_boundary`, `intermediate_overflow`, `optional_eq_early_return`, `optional_eq_early_return_bug`, `vacuous_contradictory_entry`, `unsupported_feature`, `budget_exhausted`, `bounded_approval_state`, `gateway_refund_policy_a/b`), `bench check` (`547/548`), `check_solver_parity` (`50`/`65`/`60`), detached `interview_demo` CLI/HTTP/`--html`/`--reset`, visually verified [demo_screenshot.png](../tools/vectocheck/examples/interview_demo/demo_screenshot.png), and confirmed [POLICY_VERIFIER.md](POLICY_VERIFIER.md) & [GATEWAY.md](GATEWAY.md) accuracy.

---

## 6. Explicitly Unverified / Out of Scope for This Candidate

- **Hosted GitHub Actions CI workflows:** Intentionally not triggered (`[skip ci]` required on commits to conserve finite Actions minutes through Dec 31, 2026); equivalent checks above ran cleanly from isolated local Windows 11 and WSL2 Debian 13 environments.
- **Toolchains absent on tested hosts:** Go (`2` skipped tests on Windows in `tools/vectocheck/tests`) was not installed; Rust/Cargo and Node.js were not installed inside the WSL2 Debian container (Rust builds/tests, `check_solver_parity.py`, and Windows native DLL/WASM artifacts were verified on Windows; cross-platform Python wheel/sdist, POSIX symlinks, POSIX file/dir write failures, crash recovery, and interview demo were verified natively on Debian 13).
- **Hosted / live services:** No PyPI upload, GitHub Release, PR merge to `main`, push to `release`, Vercel deploy, DNS change, or live Stripe/email backend calls were performed.
- **Beyond `bounded-air-v0.7` & local FS:** Universal Python/Rust parity outside the documented common subset, nonlinear arithmetic (`frontier_policy_nonlinear_ensures_broken.air`), NFS without sync guarantees, and ephemeral `/tmp` serverless disks remain out of scope.
