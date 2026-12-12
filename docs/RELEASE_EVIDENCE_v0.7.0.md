# VectoCheck v0.7.0 Release Candidate Evidence Ledger

This document records verified build, packaging, functional, crash-recovery, security, parity, benchmark, and demo evidence for release candidate **`solver/v0.7.0`**, built on baseline commit `cb31188ea4b4d5cc38328937b7b7519935ad0402`, independently reviewed checkpoint `c9a69c50296a1b3a56f96a601ac76e171d45c146`, and prior checkpoints `0144acf5666ef47977be5828324c13b0deb31c69` (`a5f299d60eb0f6c87269b68fbd5b3d547cc6d0de`) and `f33c25c16d3f2f9b8fa925e5f78604591c446ead` (`982bc9de9022157f2a12ac5d01fb152ea41672b0`).

- **Tested code commit:** `b9f7a49e09dd8d8521cdde4bf9d4ae72c4a3151b` (`1f5a3c3f399f3092e3441bb7356554c6427501e6` Case 1 & Case 2 recovery fixes + deferred audit anchor sync + regression tests + docs -> `b9f7a49e09dd8d8521cdde4bf9d4ae72c4a3151b` review hardening).
- **Ledger commit scope:** Committed as a **docs-only** follow-up commit touching **only** `docs/RELEASE_EVIDENCE_v0.7.0.md`; `git diff --stat b9f7a49e09dd8d8521cdde4bf9d4ae72c4a3151b..HEAD` changes zero source, test, fixture, or packaging files.
- **Working tree status on verification:** Clean (`git status --short` empty); `git diff --stat c9a69c50296a1b3a56f96a601ac76e171d45c146..HEAD -- tests/acceptance/v0_7/` is empty (`0` modifications to locked acceptance fixtures).
- **Proposed public surface:** Source checkout + standalone `vectocheck 0.7.0` Python wheel/sdist (`dependencies = []`, Python `3.11+` for CLI/Gateway; `3.10+` for verifier/runtime) + local Rust/Wasm engine builds. No PR merge, tag, PyPI publish, DNS change, or live deployment occurred.
- **Verified environments:**
  - **Windows:** Windows 11, Python `3.12`, Rust GNU toolchain (`stable-x86_64-pc-windows-gnu`), Node.js (local repo CI environment).
  - **Linux:** WSL2 Debian GNU/Linux 13 (`trixie`), kernel `6.18.33.2-microsoft-standard-WSL2`, Python `3.13.5`, local `ext4` filesystem (`/tmp/vc_linux_verify`), unprivileged `vcuser`.

---

## 1. Release Artifacts & Checksums (`b9f7a49e09dd8d8521cdde4bf9d4ae72c4a3151b`)

Python distributions were built cleanly from detached checkouts of `b9f7a49` using repo-root [pyproject.toml](../pyproject.toml) and [MANIFEST.in](../MANIFEST.in) mapping `vectocheck` (including `_json_guard.py`), `vectocheck.gateway`, `vectocheck_py`, `vectocheck_runtime`, and `vectocheck_runtime.lang` into isolated temporary folders:

| Artifact | Platform Built On | Size (bytes) | SHA-256 | Notes |
| :--- | :--- | ---: | :--- | :--- |
| `vectocheck-0.7.0-py3-none-any.whl` | Windows 11 (`3.12`) | `352,457` | `2C851984931ADFE2D0955669B25B0269D31F31229A1AEFB0DB357E6B5547DBE6` | Pure-stdlib wheel clean-installed outside repo (`--no-deps`) |
| `vectocheck-0.7.0.tar.gz` | Windows 11 (`3.12`) | `345,760` | `4147645C3FDC8A1F3F5F2B518980FD103CA08E9B72213D3D2F8D38BBA06926BF` | PEP 517 sdist clean-installed outside repo (`--no-deps`) |
| `vectocheck-0.7.0-py3-none-any.whl` | Debian 13 (`3.13.5`) | `352,415` | `0D3A898144FA7CE4EF57F6F2CA452849D89595A80EF9F23AA33C01F58EB7D96D` | Pure-stdlib wheel clean-installed outside repo (`--no-deps`) |
| `vectocheck-0.7.0.tar.gz` | Debian 13 (`3.13.5`) | `345,693` | `C177E42C61CF9520E7216B2B96B513236B80643BDF6BD26CF1394437E81EC4A0` | PEP 517 sdist clean-installed outside repo (`--no-deps`) |
| `verifiers/rust/target/release/vectocheck-check.exe` | Windows 11 (Rust GNU) | `2,482,796` | `8583D0CEF45AEA6EC661C1148B3E5C7701B8AB2E9B0BA07BD67C2B1E5C0451D5` | Native Rust CLI (`--offline --locked --release`, `0` warnings on `b9f7a49`, gitignored) |
| `verifiers/rust/target/release/vectocheck-run.exe` | Windows 11 (Rust GNU) | `2,741,229` | `7B409D0A3792AE448878BF00F29A9E778DDA4B56A842DD048D47D33AF25CBAF2` | Native Rust runner (`--offline --locked --release`, `0` warnings on `b9f7a49`, gitignored) |
| `runtimes/engine/dist/vectocheck_engine.dll` | Windows 11 (Rust GNU) | `2,139,328` | `93DDEF069D2736484CAC02BAB9FA03C6F16A7E2A1B6D2CCE41AD49E29A2AFE35` | Native C ABI cdylib (Rust sources unchanged since `afb7544`, gitignored) |
| `runtimes/engine/dist/vectocheck_engine.wasm` | Windows 11 (`wasm32`) | `512,210` | `3C6691EAD4D3670B0C386DB2395E09BA2B05DE0456710567DE241DC1248492E4` | WebAssembly module (Rust sources unchanged since `afb7544`, gitignored) |

---

## 2. Clean-Install Verification (Windows 11 & Debian 13 Linux)

Both `.whl` and `.tar.gz` artifacts were installed into empty `venv` environments with `--no-deps`, `PYTHONPATH` unset, and working directories completely outside the repository (`%TEMP%\vc_win_clean`, `/tmp/vc_linux_verify` on `ext4`):

- **`pip list` (Linux `vcuser`):** Contains only `pip==25.1.1` and `vectocheck==0.7.0` (zero third-party packages; Windows clean installs similarly `--no-deps` with zero third-party packages).
- **Commands verified passing in all 4 clean environments (Win `.whl`, Win `.tar.gz`, Linux `.whl`, Linux `.tar.gz`):**
  - `vectocheck --version` -> `0.7.0` (exit `0`)
  - Five package imports (`import vectocheck, vectocheck.gateway, vectocheck_py, vectocheck_runtime, vectocheck_runtime.lang`) -> exit `0`
  - `vectocheck doctor` -> exit `0`
  - `vectocheck prove` on locked shipping & boundary cases (`Verified` exit `0`, `Refuted` exit `1`, `Inconclusive` exit `2`) + `--verify-proof`
  - `vectocheck gateway prove` (exit `0`) and `vectocheck gateway check` (exit `0`)
- **Linux checkout launcher:** `bin/vectocheck` passed in the clean Linux source checkout.
- **Installed package vs. source-checkout command scope:** Standalone `doctor`, `prove`, and `gateway prove/check` run directly from the installed package outside a repo. Commands requiring checked-out repository trees (`vectocheck bench check` needing `benchmark/BASELINE.json`, `vectocheck new` needing `examples/expense_approver/app.air`) remain checkout-scoped: running `vectocheck bench check` outside a repo exited `1` and `vectocheck new` exited `2` on both Windows and Linux.

---

## 3. Case 1 & Case 2 Recovery Closure, File Identity & Cross-Python HTTP Hardening

### Deferred Audit Anchor Sync ([agent_harness.py](../runtimes/python/vectocheck_runtime/agent_harness.py))
- `HashChainedAuditLog` adds `defer_anchor_sync: bool = False`, `_recovered_unanchored_seq: int | None = None`, read-only properties `unanchored_tail` & `recovered_unanchored_seq`, and `sync_unanchored_tail()`.
- When `defer_anchor_sync=True` and `.head` is `1` event behind `audit.jsonl`, `__init__` sets `_unanchored_tail = True` and `_recovered_unanchored_seq = len(events) - 1` without mutating `.head` until `sync_unanchored_tail()` succeeds; `sync_unanchored_tail()` enforces `_recovered_unanchored_seq == len(events) - 1` so runtime anchor failures cannot be bypassed.

### Two-Phase Promotion & Fail-Closed Recovery ([gateway/core.py](../tools/vectocheck/vectocheck/gateway/core.py), [http_transport.py](../tools/vectocheck/vectocheck/gateway/http_transport.py))
- **Recovery gate & health reporting:** `ReloadResult` and `_failed_reload_result` expose `recovery_required: bool = False`. `Gateway` opens `HashChainedAuditLog(..., defer_anchor_sync=True)`, tracks `_recovery_required`, `_recovery_reason`, and `_recovery_promotion_id`, and rejects `_call()`, `decide_approval()` (holding `with self._lock:` across check + `approvals.decide` + `audit`), and `reload_policy()` with `RECOVERY_REQUIRED` whenever recovery is required. `http_transport.py` returns HTTP `503` on `/healthz` when `recovery_required=True` and HTTP `503` on `_post_approval` if `RuntimeError` occurs.
- **Case 1 closed (Audit event written, `.head` checkpoint save fails):** On Phase 2 failure in `reload_policy`, checks `unanchored_tail and not was_unanchored`. Instead of allowing a restart to roll forward into candidate B, `reload_policy` writes `commit_state="recovery_required"` (with `recovery_cause`) best-effort, preserves recovery evidence on disk, and raises `RECOVERY_REQUIRED`. On startup, `_load_and_recover_active_state` only rolls forward when `pending_audit` matches an anchored `PolicyReloaded(promotion_id, policy_sha256, policy_version)` (`not unanchored_commit`); when `unanchored_commit` is present, startup persists `recovery_required` fail-closed (`ACTIVE_STATE_WRITE_FAILED`) **before** `_finish_audit_anchor_sync()` advances `.head` (preventing silent promotion across a faulted Restart #1 into Restart #2), verifies exact `prev_pol` / `boot_pol` via `load_verified_policy` before updating or removing `active_policy.json`, and logs verified versions plus `superseded_audit_seq` in `PolicyPromotionRecovered`.
- **Case 2 closed (Audit write fails AND restoring `active_policy.json` fails):** On `AUDIT_WRITE_FAILED`, if `_restore_active_state` raises `OSError`, `reload_policy` does **not** swallow the error or falsely report that the active policy is unchanged on disk; it preserves `pending_audit` + `previous_state` evidence on disk, activates `RECOVERY_REQUIRED` (`recovery_required=True`), and blocks tool calls, approval decisions, and further reloads until startup reconciliation verifies exact previous/boot policy & proof via `load_verified_policy` and logs `PolicyPromotionRecovered`.
- **Regression tests added:** `runtimes/python/tests/test_agent_harness.py` (`unanchored_tail` / `recovered_unanchored_seq` / `defer_anchor_sync`) and `tools/vectocheck/tests/test_gateway_proof_activation.py` (`test_audit_checkpoint_failure_requires_recovery_and_rolls_back_on_restart` including multi-restart Restart #1 fault -> Restart #2 rollback, `test_audit_and_restore_double_failure_requires_recovery_and_blocks_until_reconciled`, and `test_crash_between_state_write_and_audit_recovers_deterministically`), plus [GATEWAY.md](GATEWAY.md) and [POLICY_VERIFIER.md](POLICY_VERIFIER.md) recovery and compatibility documentation.
- **Preserved input bounds, JSON depth & compatibility guarantees:** Binary bounded UTF-8 file identity (`MAX_SOURCE_BYTES = 65_536`, `MAX_PROOF_FILE_BYTES = 1_048_576`, `MAX_PROOF_BYTES = 524_288`), shared `_json_guard` (`MAX_JSON_DEPTH = 128`) across gateway HTTP and hosted transports, local ext4/xfs/NTFS filesystem scope (excluding NFS without sync guarantees and ephemeral serverless `/tmp`), `proof_required: false` legacy `ensures` falsification compatibility, and explicit `v0.8.0` nonlinear arithmetic frontier non-claims remain unchanged from `f33c25c`.

---

## 4. Verification Runs on Final Code SHA `b9f7a49e09dd8d8521cdde4bf9d4ae72c4a3151b`

### Track A — Windows 11 (`Python 3.12`, GNU Rust `stable-x86_64-pc-windows-gnu`)

| Check / Suite | Command / Scope | Exact Result |
| :--- | :--- | :--- |
| Locked fixtures unchanged | `git diff --stat c9a69c50296a1b3a56f96a601ac76e171d45c146..HEAD -- tests/acceptance/v0_7/` | **Pass** — Empty diff (`0` modifications) |
| Zero-dependency audit | `py -3.12 ci/check_zero_deps.py` | **Pass** — `OK: 10 manifests/lockfiles and 126 Python files declare zero third-party dependencies` |
| Rust locked release build | `RUSTUP_TOOLCHAIN="stable-x86_64-pc-windows-gnu"` `RUSTFLAGS="-D warnings -C link-arg=-Wl,--stack,8388608"` `cargo build --offline --locked --release --all-targets` | **Pass** — `0` warnings (`vectocheck-check.exe`, `vectocheck-run.exe`) |
| Rust release test suite | `cargo test --offline --locked --release` | **Pass** — `81 passed, 0 failed, 0 ignored` (`41` lib, `5` `offline_int32_proof`, `18` `redteam_vectors`, `11` `runtime`, `6` `solver_kernel`) |
| Python <-> Rust parity | `py -3.12 ci/check_solver_parity.py` | **Pass** — `50` shared cases, `65` boundary observations, `60` v0.7 cases (`10` acceptance + `50` parity) agree |
| `verifiers/python/tests` | `py -3.12 -m unittest discover -s tests` | **Pass** — `25 passed, 0 failed, 0 skipped` |
| `runtimes/python/tests` | `py -3.12 -m unittest discover -s tests` | **Pass** — `90 total: 86 passed, 0 failed, 4 skipped` (Windows symlink/FIFO privilege requirement; `test_agent_harness.py`: `52 total: 48 passed, 0 failed, 4 skipped`) |
| `inspector/dashboard/tests` | `py -3.12 -m unittest discover -s tests` | **Pass** — `17 passed, 0 failed, 0 skipped` |
| `tools/vectocheck/tests` | `py -3.12 -m unittest discover -s tests` (`RUSTUP_TOOLCHAIN=stable-x86_64-pc-windows-gnu`) | **Pass** — `394 total: 392 passed, 0 failed, 2 skipped` (`go not installed`; includes `test_gateway_proof_activation` `15/15`, `test_gateway` `38/38`, `test_hosted` `16/16`) |
| Benchmark gate | `py -3.12 -m vectocheck bench check` | **Pass** — `VectoCheck 0.7.0: 547 of 548 benchmark checks pass. Matches the recorded baseline exactly: no regressions.` (`1` open `v0.8.0` nonlinear frontier) |
| Local performance harness | `py -3.12 tests/acceptance/v0_7/measure_perf.py` | **Pass** — medians: `0.98 ms` (`shipping_quote_ok`), `8.56 ms` (`policy_a`), `10.56 ms` cold start, `22.74 ms` reload, `3.64 ms` (`271.7 calls/sec`, `3680.63 ms` total across `1,000` calls, `0` solver calls) |
| Clean detached packaging + smoke | Detached `%TEMP%\vc_win_clean`: `.whl` & `.tar.gz` `--no-deps`, `PYTHONPATH` unset | **Pass** — both `.whl` and `.tar.gz` passed `--version`, 5 imports, `doctor`, `prove` (`0`/`1`/`2`), `gateway prove`/`check`; outside-repo `bench check` exit `1`, `new` exit `2` |
| 90-second interview demo | `interview_demo` + `--reset` in clean checkout | **Pass** — matched `PRESENTER_SCRIPT.md`; `.demo_state` cleaned up |

### Track B — Linux (`WSL2 Debian GNU/Linux 13 trixie`, Kernel `6.18.33.2-microsoft-standard-WSL2`, Python `3.13.5`, `ext4`, `vcuser`)

| Check / Suite | Command / Scope | Exact Result |
| :--- | :--- | :--- |
| Zero-dependency audit | `python3 ci/check_zero_deps.py` | **Pass** — `OK: 10 manifests/lockfiles and 126 Python files declare zero third-party dependencies` |
| `verifiers/python/tests` | `python3 -m unittest discover -s tests` | **Pass** — `25 passed, 0 failed, 0 skipped` |
| `runtimes/python/tests` | `python3 -m unittest discover -s tests` | **Pass** — `90 passed, 0 failed, 0 skipped` (`0` skips; all POSIX symlink/FIFO checks pass on `ext4`) |
| `inspector/dashboard/tests` | `python3 -m unittest discover -s tests` | **Pass** — `17 passed, 0 failed, 0 skipped` |
| `tools/vectocheck/tests` (`11` core suites) | `policy_verifier`, `gateway_proof_activation`, `gateway`, `hosted`, `v04_tooling`, `proof_certificate`, `checked_arithmetic`, `rule_checks`, `runtime`, `bench`, `solver` | **Pass** — `172 passed, 0 failed, 0 skipped` (`16+15+38+16+14+10+4+14+13+19+13`); Rust/Go-invoking test suites skipped on Linux container (no Cargo/Go installed there) |
| Clean packaging + smoke + `bin/vectocheck` | Isolated `/tmp/vc_linux_verify`: `.whl` & `.tar.gz` `--no-deps`, `PYTHONPATH` unset | **Pass** — both `.whl` and `.tar.gz` passed all CLI/import/doctor/prove/gateway checks; `bin/vectocheck` passed in checkout; outside-repo `bench check` exit `1`, `new` exit `2` |
| Installed-wheel gateway lifecycle & real POSIX recovery (`vcuser`) | Clean wheel outside repo on `ext4` | **Pass** — Case 1 & Case 2 recovery, real POSIX `0444`/unprivileged `chmod 0555` write failures, crash rollback/forward, explicit rollback, and `0` solver calls on `call_tool` all passed (`LINUX_LIFECYCLE_AND_POSIX_RECOVERY: OK`) |
| 90-second interview demo | Clean Linux checkout demo + `--reset` | **Pass** — passed (`CLEANUP_OK`) |

---

## 5. Independent Read-Only Audit on `b9f7a49e09dd8d8521cdde4bf9d4ae72c4a3151b`

Building on the prior 3-reviewer audit on `f33c25c` (`0253dc5b`, `5f1fb9e3`, `e97504ec`) whose two multi-fault edge-case observations prompted Case 1 and Case 2, two isolated read-only auditors verified Candidate SHA `b9f7a49e09dd8d8521cdde4bf9d4ae72c4a3151b` directly with clean repository status:

1. **Case 1 & Case 2 Recovery Auditor (`ad5d91fa`) — PASS:** Verified Probes A, B, C, and D across [agent_harness.py](../runtimes/python/vectocheck_runtime/agent_harness.py), [gateway/core.py](../tools/vectocheck/vectocheck/gateway/core.py), and [http_transport.py](../tools/vectocheck/vectocheck/gateway/http_transport.py) plus regression runs of `test_agent_harness` (`52 total: 48 passed, 0 failed, 4 skipped` Windows symlinks), `test_gateway_proof_activation` (`15/15`), `test_gateway` (`38/38`), and `test_hosted` (`16/16`). Confirmed all previously flagged Case 1/Case 2 gaps and multi-fault edge cases are resolved.
2. **Parity, Packaging & Acceptance Auditor (`3eb32d02`) — PASS:** Independently ran `81/81` Rust tests (`0` warnings), `50`/`65`/`60` Python/Rust parity, `10`/`126` zero-deps audit, `547/548` benchmark gate, `.whl`/`.tar.gz` clean installs, `25/25` `verifiers/python/tests`, `86/90` `runtimes/python/tests` (`4` Windows symlink skips), `17/17` `inspector/dashboard/tests`, `85/85` targeted checks, and confirmed `tests/acceptance/v0_7/` locked fixtures remain untouched.

---

## 6. Explicitly Unverified / Out of Scope for This Candidate

- **Hosted GitHub Actions CI workflows:** Intentionally not triggered (`[skip ci]` required on commits to conserve finite Actions minutes through Dec 31, 2026); equivalent checks above ran cleanly from isolated local Windows 11 and WSL2 Debian 13 environments.
- **Toolchains absent on tested hosts:** Go (`2` skipped tests on Windows in `tools/vectocheck/tests`) was not installed; Rust/Cargo and Go were not installed inside the WSL2 Debian container (Rust builds/tests, `check_solver_parity.py`, and Windows native DLL/WASM artifacts were verified on Windows; cross-platform Python wheel/sdist, POSIX symlinks, real POSIX `0444`/`0555` file/dir write failures, crash recovery, and interview demo were verified natively on Debian 13).
- **Hosted / live services:** No PyPI upload, GitHub Release, PR merge to `main`, push to `release`, Vercel deploy, DNS change, or live Stripe/email backend calls were performed.
- **Beyond `bounded-air-v0.7` & local FS:** Universal Python/Rust parity outside the documented common subset, nonlinear arithmetic (`frontier_policy_nonlinear_ensures_broken.air`), NFS without sync guarantees, and ephemeral `/tmp` serverless disks remain out of scope.
