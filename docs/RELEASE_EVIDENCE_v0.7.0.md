# VectoCheck v0.7.0 Release Candidate Evidence Ledger

This document records verified build, packaging, functional, crash-recovery, security, parity, benchmark, and isolated reference rehearsal evidence for release candidate **`solver/v0.7.0`**, built on baseline commit `cb31188ea4b4d5cc38328937b7b7519935ad0402`, independently reviewed checkpoint `c9a69c50296a1b3a56f96a601ac76e171d45c146`, and prior checkpoints `0144acf5666ef47977be5828324c13b0deb31c69` (`a5f299d60eb0f6c87269b68fbd5b3d547cc6d0de`), `f33c25c16d3f2f9b8fa925e5f78604591c446ead` (`982bc9de9022157f2a12ac5d01fb152ea41672b0`), `b9f7a49e09dd8d8521cdde4bf9d4ae72c4a3151b` (`396bf87d103ca8235f72de60569593c07c8d5a10`), and `742048c82d8a9dd6992342b5e15847a097060a1f`.

- **Tested code commit:** `ad1548307fc2aa13b7a4558add918b527fd6527c` (includes `742048c82d8a9dd6992342b5e15847a097060a1f`, which latches `RECOVERY_REQUIRED` on any uncertain audit write across reloads, tool actions, or approvals, plus `ad15483`, which closes the concurrent `reload_policy` lock re-check race and `_scan()` uncertain-audit-write reporting in `call_tool`).
- **Ledger commit scope:** Committed as a **docs-only** follow-up commit touching **only** `docs/RELEASE_EVIDENCE_v0.7.0.md`; `git diff --stat ad1548307fc2aa13b7a4558add918b527fd6527c..HEAD` changes zero source, test, fixture, or packaging files.
- **Working tree status on verification:** Clean (`git status --short` empty); `git diff --stat c9a69c50296a1b3a56f96a601ac76e171d45c146..HEAD -- tests/acceptance/v0_7/` is empty (`0` modifications to locked acceptance fixtures).
- **Proposed public surface & target labeling:** Source checkout + standalone `vectocheck 0.7.0` Python wheel/sdist (`dependencies = []`, Python `3.11+` for CLI/Gateway; `3.10+` for verifier/runtime) + local Rust/Wasm engine builds. No target deployment host/OS/volume specification was supplied, so pre-deployment checks below are an **Isolated Reference Rehearsal (Target Deployment Environment Unspecified)**. No PR merge, tag, PyPI publish, DNS change, or live deployment occurred.
- **Verified environments:**
  - **Windows:** Windows 11 (`Windows-11-10.0.26300-SP0`), `NTFS`, Python `3.12.10`, Cargo/rustc `1.100.1` (`stable-x86_64-pc-windows-gnu`), Node.js `v24.18.0`.
  - **Linux:** WSL2 Debian GNU/Linux 13 (`trixie`), kernel `6.18.33.2-microsoft-standard-WSL2`, Python `3.13.5`, local `ext4` filesystem (`/home/vcuser/vc_staging_rehearsal`), unprivileged `vcuser` (`uid=1000`).

---

## 1. Release Artifacts & Checksums (`ad1548307fc2aa13b7a4558add918b527fd6527c`)

Python distributions were built offline cleanly from detached checkouts of `ad1548307fc2aa13b7a4558add918b527fd6527c` using repo-root [pyproject.toml](../pyproject.toml) and [MANIFEST.in](../MANIFEST.in) mapping `vectocheck`, `vectocheck.gateway`, `vectocheck_py`, `vectocheck_runtime`, and `vectocheck_runtime.lang`:

| Artifact | Platform Built On | Size (bytes) | SHA-256 | Notes |
| :--- | :--- | ---: | :--- | :--- |
| `vectocheck-0.7.0-py3-none-any.whl` | Windows 11 (`3.12.10`) | `352,946` | `124350F60DDC9E58A7AD50A90FE5684C746480EBFD5A79C551C75D78E407DBE7` | Pure-stdlib wheel clean-installed outside repo (`--no-deps`) |
| `vectocheck-0.7.0.tar.gz` | Windows 11 (`3.12.10`) | `346,058` | `412916B6A3C1F40EFAC825A38C49A9F6266305A34853B38025496C180A293A20` | PEP 517 sdist clean-installed outside repo (`--no-deps`) |
| `vectocheck-0.7.0-py3-none-any.whl` | Debian 13 (`3.13.5`) | `352,947` | `F0B9D714EA951DCA0E9BD77C09071859568A4E853FD96DA4E5553019C9F02FF4` | Pure-stdlib wheel clean-installed outside repo (`--no-deps`) |
| `vectocheck-0.7.0.tar.gz` | Debian 13 (`3.13.5`) | `346,195` | `385E45EC371B61D9ED4D3211F7EACC28BAC8A06D27EFD1771D917522DC5B01E6` | PEP 517 sdist clean-installed outside repo (`--no-deps`) |
| `verifiers/rust/target/release/vectocheck-check.exe` | Windows 11 (Rust GNU) | `2,482,796` | `8583D0CEF45AEA6EC661C1148B3E5C7701B8AB2E9B0BA07BD67C2B1E5C0451D5` | Native Rust CLI (`--offline --locked --release`, `0` warnings, gitignored) |
| `verifiers/rust/target/release/vectocheck-run.exe` | Windows 11 (Rust GNU) | `2,741,229` | `7B409D0A3792AE448878BF00F29A9E778DDA4B56A842DD048D47D33AF25CBAF2` | Native Rust runner (`--offline --locked --release`, `0` warnings, gitignored) |
| `runtimes/engine/dist/vectocheck_engine.dll` | Windows 11 (Rust GNU) | `2,139,328` | `93DDEF069D2736484CAC02BAB9FA03C6F16A7E2A1B6D2CCE41AD49E29A2AFE35` | Native C ABI cdylib (built locally, gitignored) |
| `runtimes/engine/dist/vectocheck_engine.wasm` | Windows 11 (`wasm32`) | `512,210` | `3C6691EAD4D3670B0C386DB2395E09BA2B05DE0456710567DE241DC1248492E4` | WebAssembly module (`wasm32-unknown-unknown`, gitignored) |

---

## 2. Clean-Install Verification (Windows 11 & Debian 13 Linux)

Both `.whl` and `.tar.gz` artifacts were installed into empty `venv` environments with `--no-deps`, `PYTHONPATH` unset, and working directories completely outside the repository (`%TEMP%\vc_staging_win`, `/home/vcuser/vc_staging_rehearsal` on `ext4`):

- **`pip list --format=freeze`:** Contains only `pip` (`25.0.1` Windows / `25.1.1` Linux) and `vectocheck==0.7.0` (zero third-party runtime packages).
- **Commands verified passing in all 4 clean environments (Win `.whl`, Win `.tar.gz`, Linux `.whl`, Linux `.tar.gz`):**
  - `vectocheck --version` -> `vectocheck 0.7.0` (exit `0`)
  - Five package imports (`import vectocheck, vectocheck.gateway, vectocheck_py, vectocheck_runtime, vectocheck_runtime.lang`) -> `0.7.0` (exit `0`)
  - `vectocheck doctor` -> `OK` in installed-package mode (exit `0`)
  - `vectocheck prove shipping_quote_ok.air --out ... --json` -> exit `0` (`Verified` / `VERIFIED_WITNESSED`, `4` obligations) and `--verify-proof ... --require-non-vacuous` -> exit `0` (`PROOF_ACCEPTED`)
  - `vectocheck prove shipping_quote_express_bug.air --json` -> exit `1` (`Refuted` / `REFUTED_POSTCONDITION`, clause `2`, witness `[{"variant": "Express"}]` observed on root ensures violation)
  - `vectocheck prove unsupported_feature.air --json` -> exit `2` (`Inconclusive` / `UNSUPPORTED_CONSTRUCT`)
  - `vectocheck prove budget_exhausted.air --json` -> exit `2` (`Inconclusive` / `BUDGET_EXHAUSTED`)
  - `vectocheck prove vacuous_contradictory_entry.air --require-non-vacuous --json` -> exit `1` (`Verified` / `VERIFIED_VACUOUS`, `proved_empty`, `activation_eligible=false`) + vacuous gateway policy refused by both `vectocheck gateway check` (`VACUOUS_POLICY`, exit `2`) and `vectocheck gateway prove` (`ok: false`, exit `1`)
  - `vectocheck gateway prove` (`40` obligations, `witnessed`, exit `0`) and `vectocheck gateway check` (exit `0`) on `gateway_refund_policy_a.air` (`sha256 c16a58eb10fa5668441ab687aa550df123dc76221061a58ba6390a8b326b452a`)
- **Linux checkout launcher:** `bin/vectocheck --version` (`vectocheck 0.7.0`) and `bin/vectocheck doctor` (`OK`) passed in the clean detached Linux checkout.

---

## 3. Uncertain-Audit-Write Hardening & Concurrent Recovery (`742048c` + `ad15483`)

### Audit Persistence Lockout ([agent_harness.py](../runtimes/python/vectocheck_runtime/agent_harness.py))
- `HashChainedAuditLog` separates pre-open `OSError` (`AuditPersistenceIOError`, `0` bytes written) from post-open `write`/`fsync`/`close` `OSError` (`AuditPersistenceUncertainIOError`, sets `_write_uncertain = True`).
- Exposes read-only properties `write_uncertain` and `audit_write_uncertain` (`_write_uncertain or _unanchored_tail`), blocks any further `append()` (`Err("AuditLogWriteUncertain")`) or live `sync_unanchored_tail()` while uncertain, and keeps `defer_anchor_sync=True` / `_recovered_unanchored_seq == len(events) - 1` protections for startup reconciliation.

### Gateway `RECOVERY_REQUIRED` Gate ([gateway/core.py](../tools/vectocheck/vectocheck/gateway/core.py), [http_transport.py](../tools/vectocheck/vectocheck/gateway/http_transport.py))
- `Gateway.audit()` checks `audit_log.audit_write_uncertain` under `self._lock`; any uncertain audit write (partial `os.write`, `fsync`/`close` failure, or `.head` checkpoint failure) across `reload_policy` (Phase 2 or `PolicyReloadRejected`), `_call`, `_approve`, `_forward`, `call_tool` (including `_scan()` failure paths), or `decide_approval` immediately calls `_enter_recovery_required(...)`.
- `reload_policy()` re-checks `if self._recovery_required:` immediately after acquiring `self._lock`, preventing a concurrent reload waiting on the lock from overwriting a `RECOVERY_REQUIRED` gate entered while it waited.
- While `_recovery_required` is `True`, `/healthz` returns HTTP `503` (`ok: false`, `recovery_required: true`), `call_tool()` returns `RECOVERY_REQUIRED`, `decide_approval()` rejects further approvals (`409` on retry, `503` on initial uncertain approval audit failure), and `reload_policy()` returns `409 RECOVERY_REQUIRED` (`recovery_required: true`).
- On Phase 2 failure in `reload_policy`: uncertain writes (`audit_checkpoint_failed` or `audit_write_uncertain`) persist `commit_state="recovery_required"` best-effort while preserving `previous_state`, never roll forward to Candidate B on restart, and keep `PolicyPromotionRecovered(outcome="rolled_back", superseded_audit_seq=...)` on clean startup reconciliation after verifying the exact prior/boot policy & proof via `load_verified_policy`. Pre-write `AUDIT_WRITE_FAILED` + failed `_restore_active_state` likewise enters `RECOVERY_REQUIRED` with `pending_audit` evidence preserved on disk.
- **Regression tests & docs:** `test_uncertain_write_fsync_and_partial_write_lock_out_appends` in [test_agent_harness.py](../runtimes/python/tests/test_agent_harness.py), `test_uncertain_audit_writes_across_reload_call_and_approval_require_recovery` (including concurrent reload race and `_scan()` audit failure assertions in `ad15483`) in [test_gateway_proof_activation.py](../tools/vectocheck/tests/test_gateway_proof_activation.py), [GATEWAY.md](GATEWAY.md), and [POLICY_VERIFIER.md](POLICY_VERIFIER.md).

---

## 4. Verification Runs on Final Code SHA `ad1548307fc2aa13b7a4558add918b527fd6527c`

### Track A — Windows 11 (`Python 3.12.10`, `NTFS`, GNU Rust `1.100.1`, Node `v24.18.0`)

| Check / Suite | Command / Scope | Exact Result |
| :--- | :--- | :--- |
| Locked fixtures unchanged | `git diff --stat c9a69c50296a1b3a56f96a601ac76e171d45c146..HEAD -- tests/acceptance/v0_7/` | **Pass** — Empty diff (`0` modifications) |
| Zero-dependency audit | `py -3.12 ci/check_zero_deps.py` | **Pass** — `OK: 10 manifests/lockfiles and 126 Python files declare zero third-party dependencies` |
| Rust locked release build | `RUSTFLAGS="-D warnings ..." cargo build --offline --locked --release --all-targets` | **Pass** — `0` warnings (`vectocheck-check.exe`, `vectocheck-run.exe`) |
| Rust release test suite | `cargo test --offline --locked --release` | **Pass** — `81 passed, 0 failed, 0 ignored` (`41` lib, `5` `offline_int32_proof`, `18` `redteam_vectors`, `11` `runtime`, `6` `solver_kernel`) |
| Python <-> Rust parity | `py -3.12 ci/check_solver_parity.py` | **Pass** — `50` shared cases, `65` boundary observations, `60` v0.7 cases (`10` acceptance + `50` parity) agree |
| `verifiers/python/tests` | `py -3.12 -m unittest discover -s verifiers/python/tests` | **Pass** — `25 passed, 0 failed, 0 skipped` |
| `runtimes/python/tests` | `py -3.12 -m unittest discover -s runtimes/python/tests` | **Pass** — `91 total: 87 passed, 0 failed, 4 skipped` (Windows symlink/FIFO privilege requirement) |
| `inspector/dashboard/tests` | `py -3.12 -m unittest discover -s inspector/dashboard/tests` | **Pass** — `17 passed, 0 failed, 0 skipped` |
| `tools/vectocheck/tests` | `py -3.12 -m unittest discover -s tools/vectocheck/tests -t tools/vectocheck/tests` | **Pass** — `395 total: 393 passed, 0 failed, 2 skipped` (`go` not installed; all `16/16` in `test_gateway_proof_activation`, `38/38` in `test_gateway`, `16/16` in `test_hosted`) |
| Benchmark gate | `py -3.12 -m vectocheck bench check` | **Pass** — `VectoCheck 0.7.0: 547 of 548 benchmark checks pass. Matches the recorded baseline exactly: no regressions.` (`1` open `v0.8.0` nonlinear frontier) |
| Clean detached packaging + smoke | `%TEMP%\vc_staging_win`: `.whl` & `.tar.gz` `--no-deps`, `PYTHONPATH` unset | **Pass** — both `.whl` and `.tar.gz` (`pip==25.0.1`, `vectocheck==0.7.0`) passed all CLI/import/doctor/prove/vacuous-refusal/gateway checks |

### Track B — Linux Reference Host (`WSL2 Debian GNU/Linux 13 trixie`, Kernel `6.18.33.2-microsoft-standard-WSL2`, `Python 3.13.5`, `ext4`, `vcuser`)

| Check / Suite | Command / Scope | Exact Result |
| :--- | :--- | :--- |
| Zero-dependency audit | `python3 ci/check_zero_deps.py` | **Pass** — `OK: 10 manifests/lockfiles and 126 Python files declare zero third-party dependencies` |
| `verifiers/python/tests` | `python3 -m unittest discover -s verifiers/python/tests` | **Pass** — `25 passed, 0 failed, 0 skipped` |
| `runtimes/python/tests` | `python3 -m unittest discover -s runtimes/python/tests` | **Pass** — `91 passed, 0 failed, 0 skipped` (`0` skips; all POSIX symlink/FIFO checks pass on `ext4`) |
| `inspector/dashboard/tests` | `python3 -m unittest discover -s inspector/dashboard/tests` | **Pass** — `17 passed, 0 failed, 0 skipped` |
| `tools/vectocheck/tests` (`11` core suites) | `policy_verifier`, `gateway_proof_activation`, `gateway`, `hosted`, `v04_tooling`, `proof_certificate`, `checked_arithmetic`, `rule_checks`, `runtime`, `bench`, `solver` | **Pass** — `173 passed, 0 failed, 0 skipped` (`16+16+38+16+14+10+4+14+13+19+13`); Rust/Go-invoking test modules not run in Debian container (no Cargo/Go installed there) |
| Clean packaging + smoke + `bin/vectocheck` | Isolated `/home/vcuser/vc_staging_rehearsal`: `.whl` & `.tar.gz` `--no-deps`, `PYTHONPATH` unset | **Pass** — both `.whl` and `.tar.gz` (`pip==25.1.1`, `vectocheck==0.7.0`) passed all CLI/import/doctor/prove/vacuous-refusal/gateway checks; checkout `bin/vectocheck` passed |
| Installed-wheel HTTP staging lifecycle (`vectocheck gateway serve`, `ext4`) | `venv_whl/bin/vectocheck gateway serve` + `gateway audit` across 4 real subprocess launches | **Pass** (`STEP3_LIFECYCLE_OK`) — Boot A (`c16a58eb...`, `1.0.0`, `boot_config`, `durable=false`) allows `$400` (`mock_count=1`); stale B (`409 SOURCE_MISMATCH`) leaves A live (`mock_count=2`) & Restart #1 keeps A (`mock_count=3`); fresh B (`5537373b...`, `2.0.0`) activates (`200 POLICY_ACTIVATED`, `promoted_state`, `durable=true`) & holds `$400` `pending` (`mock_count=3`); Restart #2 persists B (`mock_count=3`); explicit rollback A (`200`, `promoted_state`, `durable=true`) & Restart #3 keep A (`mock_count=5`); `gateway audit` exits `0` (`Audit log intact: 21 events, hash chain verified`); `zero_solver_calls_completed: 27`, `solver_invocations: 0` |
| Storage fault & uncertain-audit recovery rehearsal (`ext4`) | Faults 1a (`tmp` read-only `ACTIVE_STATE_WRITE_FAILED`), 1b (`chmod 0555` `.state` -> `RECOVERY_REQUIRED`), 2 (checkpoint `.head` EIO -> Restart #1 `chmod 0555` `exit 1` -> Restart #2 `rolled_back` `superseded_audit_seq: 3`), 3 (`fsync` EIO `audit_write_uncertain`), 4 (`open` EIO + `unlink` `EACCES` `audit_not_recorded`), 5a/5b (call `fsync` & approval `.head` -> `RECOVERY_REQUIRED`), 6a/6b/6c (partial `os.write` `exit 1`, tampered `policy_a.proof.json` `exit 2`, corrupt `active_policy.json` `exit 2`) | **Pass** (`STEP4_RECOVERY_ALL_OK`) — Every uncertain-audit or double-write failure enters `RECOVERY_REQUIRED` immediately (`/healthz` `503`, calls/approvals/reloads stopped), interrupted recovery keeps `.head` & `audit.jsonl` untouched (`exit 1`), recoverable faults converge cleanly to verified Policy A and accept follow-up Policy B reload, and unrecoverable corruption stays unavailable |

---

## 5. Rollback & Recovery Procedure (Operator Quick Reference)

- **Normal rollback (gateway healthy):** Submit `POST /admin/reload` pointing `policy_path` and `proof_path` to the previously proven Policy A bundle; once HTTP `200` returns with `durable: true` and `/healthz` reports `policy_sha256` matching A, subsequent restarts persist A via `active_policy.json`.
- **Reconciliation after `RECOVERY_REQUIRED` (`/healthz` HTTP `503`):** Do not delete `audit.jsonl` or `active_policy.json` blindly. Restore directory/filesystem writability or inspect preserved `.state/active_policy.json` (`pending_audit` / `commit_state`) and `.head` checkpoint, verify the target policy & `.proof.json` with `vectocheck gateway check`, and restart the gateway on local POSIX/NTFS durable storage; startup automatically reconciles unanchored tails or verified previous state and refuses to start (`exit 1`/`2`) if log integrity or proof identity cannot be established.

---

## 6. Isolated Reference Rehearsal Boundary & Explicitly Unverified Scope

- **Target deployment environment unspecified:** No target production OS, Python runtime, host ingress, or persistent-volume configuration was specified in the repository or request (the existing `deploy/vercel/vectocheck-gateway.json` config is an ephemeral serverless demo without persistent durable state). Do not equate this isolated reference rehearsal with live verification on an unspecified target host.
- **Hosted GitHub Actions CI workflows:** Intentionally not triggered (`[skip ci]` required on commits to conserve finite Actions minutes through Dec 31, 2026); equivalent checks ran cleanly on Windows 11 and WSL2 Debian 13.
- **Absent toolchains & out-of-scope paths:** Go (`2` skipped tests on Windows) was not installed; Rust/Cargo and Go were absent inside the Debian 13 container; `4` symlink/FIFO tests skipped on Windows (`91/91` passed on Linux `ext4`); no PR merge, tag, PyPI publish, DNS change, or live external MCP/payment calls occurred; NFS without sync guarantees, ephemeral `/tmp`, and nonlinear arithmetic (`v0.8.0` open frontier) remain outside `v0.7.0` scope.
