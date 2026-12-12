# VectoCheck v0.7.0 Release Candidate Evidence Ledger

This document records verified build, packaging, functional, crash-recovery, security, parity, benchmark, and isolated reference rehearsal evidence for release candidate **`solver/v0.7.0`**, built on baseline commit `cb31188ea4b4d5cc38328937b7b7519935ad0402`, independently reviewed checkpoint `c9a69c50296a1b3a56f96a601ac76e171d45c146`, and prior checkpoints `0144acf5666ef47977be5828324c13b0deb31c69` (`a5f299d60eb0f6c87269b68fbd5b3d547cc6d0de`), `f33c25c16d3f2f9b8fa925e5f78604591c446ead` (`982bc9de9022157f2a12ac5d01fb152ea41672b0`), and `b9f7a49e09dd8d8521cdde4bf9d4ae72c4a3151b` (`396bf87d103ca8235f72de60569593c07c8d5a10`).

- **Tested code commit:** `742048c82d8a9dd6992342b5e15847a097060a1f` (extends `b9f7a49` so **any** uncertain audit write — partial `os.write`, post-open `write`/`fsync`/`close` I/O failure, or `.head` checkpoint failure across reloads, tool actions, or approvals — immediately latches `RECOVERY_REQUIRED`, switches `/healthz` to HTTP `503`, pauses new tool actions/approvals/reloads until reconciled, and refuses to start when log or policy/proof verification cannot succeed).
- **Ledger commit scope:** Committed as a **docs-only** follow-up commit touching **only** `docs/RELEASE_EVIDENCE_v0.7.0.md`; `git diff --stat 742048c82d8a9dd6992342b5e15847a097060a1f..HEAD` changes zero source, test, fixture, or packaging files.
- **Working tree status on verification:** Clean (`git status --short` empty); `git diff --stat c9a69c50296a1b3a56f96a601ac76e171d45c146..HEAD -- tests/acceptance/v0_7/` is empty (`0` modifications to locked acceptance fixtures).
- **Proposed public surface & target labeling:** Source checkout + standalone `vectocheck 0.7.0` Python wheel/sdist (`dependencies = []`, Python `3.11+` for CLI/Gateway; `3.10+` for verifier/runtime) + local Rust/Wasm engine builds. No target deployment host/OS/volume specification was supplied, so pre-deployment checks below are an **isolated reference rehearsal** (`target deployment environment unspecified`). No PR merge, tag, PyPI publish, DNS change, or live deployment occurred.
- **Verified environments:**
  - **Windows:** Windows 11 (`Windows-11-10.0.26300-SP0`), `NTFS`, Python `3.12.10`, Rust GNU toolchain (`stable-x86_64-pc-windows-gnu`), Node.js `v24.18.0`.
  - **Linux:** WSL2 Debian GNU/Linux 13 (`trixie`), kernel `6.18.33.2-microsoft-standard-WSL2`, Python `3.13.5`, local `ext4` filesystem (`/home/vcuser/vc_staging_rehearsal`), unprivileged `vcuser` (`uid=1000`).

---

## 1. Release Artifacts & Checksums (`742048c82d8a9dd6992342b5e15847a097060a1f`)

Python distributions were built offline cleanly from detached checkouts of `742048c` using repo-root [pyproject.toml](../pyproject.toml) and [MANIFEST.in](../MANIFEST.in) mapping `vectocheck`, `vectocheck.gateway`, `vectocheck_py`, `vectocheck_runtime`, and `vectocheck_runtime.lang`:

| Artifact | Platform Built On | Size (bytes) | SHA-256 | Notes |
| :--- | :--- | ---: | :--- | :--- |
| `vectocheck-0.7.0-py3-none-any.whl` | Windows 11 (`3.12.10`) | `352,907` | `82722A5687A21BF7E4736C7767075A123674CBF1D6188205EBAD50E343637220` | Pure-stdlib wheel clean-installed outside repo (`--no-deps`) |
| `vectocheck-0.7.0.tar.gz` | Windows 11 (`3.12.10`) | `346,004` | `D1BD89DEA2AEDF01973E111C37AD871E3A5C539672F89E31D785F60AC2B7F00D` | PEP 517 sdist clean-installed outside repo (`--no-deps`) |
| `vectocheck-0.7.0-py3-none-any.whl` | Debian 13 (`3.13.5`) | `352,909` | `EA70FA7CAD2FB60A790A682869EB3C5BE0F239F3A6CBDA8B620000A16BF370D4` | Pure-stdlib wheel clean-installed outside repo (`--no-deps`) |
| `vectocheck-0.7.0.tar.gz` | Debian 13 (`3.13.5`) | `346,173` | `93CB0B926504045E591AF84E412291166906B33B28D2AB00FE5566A1AFBC0EB2` | PEP 517 sdist clean-installed outside repo (`--no-deps`) |
| `verifiers/rust/target/release/vectocheck-check.exe` | Windows 11 (Rust GNU) | `2,482,796` | `8583D0CEF45AEA6EC661C1148B3E5C7701B8AB2E9B0BA07BD67C2B1E5C0451D5` | Native Rust CLI (`--offline --locked --release`, `0` warnings on `742048c`, gitignored) |
| `verifiers/rust/target/release/vectocheck-run.exe` | Windows 11 (Rust GNU) | `2,741,229` | `7B409D0A3792AE448878BF00F29A9E778DDA4B56A842DD048D47D33AF25CBAF2` | Native Rust runner (`--offline --locked --release`, `0` warnings on `742048c`, gitignored) |
| `runtimes/engine/dist/vectocheck_engine.dll` | Windows 11 (Rust GNU) | `2,139,328` | `93DDEF069D2736484CAC02BAB9FA03C6F16A7E2A1B6D2CCE41AD49E29A2AFE35` | Native C ABI cdylib (Rust sources unchanged since `afb7544`, gitignored) |
| `runtimes/engine/dist/vectocheck_engine.wasm` | Windows 11 (`wasm32`) | `512,210` | `3C6691EAD4D3670B0C386DB2395E09BA2B05DE0456710567DE241DC1248492E4` | WebAssembly module (Rust sources unchanged since `afb7544`, gitignored) |

---

## 2. Clean-Install Verification (Windows 11 & Debian 13 Linux)

Both `.whl` and `.tar.gz` artifacts were installed into empty `venv` environments with `--no-deps`, `PYTHONPATH` unset, and working directories completely outside the repository (`%TEMP%\vc_staging_win`, `/home/vcuser/vc_staging_rehearsal` on `ext4`):

- **`pip list --format=freeze`:** Contains only `pip` (`25.0.1` Windows / `25.1.1` Linux) and `vectocheck==0.7.0` (zero third-party runtime packages).
- **Commands verified passing in all 4 clean environments (Win `.whl`, Win `.tar.gz`, Linux `.whl`, Linux `.tar.gz`):**
  - `vectocheck --version` -> `vectocheck 0.7.0` (exit `0`)
  - Five package imports (`import vectocheck, vectocheck.gateway, vectocheck_py, vectocheck_runtime, vectocheck_runtime.lang`) -> `0.7.0` (exit `0`)
  - `vectocheck doctor` -> `OK` in installed-package mode (exit `0`)
  - `vectocheck prove shipping_quote_ok.air --out ... --json` -> exit `0` (`Verified` / `VERIFIED_WITNESSED`, `4` obligations) and `--verify-proof ... --require-non-vacuous` -> exit `0` (`PROOF_ACCEPTED`)
  - `vectocheck prove shipping_quote_express_bug.air --json` -> exit `1` (`Refuted` / `REFUTED_POSTCONDITION`, clause `2`, witness `[{"variant": "Express"}]` replayed)
  - `vectocheck prove unsupported_feature.air --json` -> exit `2` (`Inconclusive` / `UNSUPPORTED_CONSTRUCT`)
  - `vectocheck prove budget_exhausted.air --json` -> exit `2` (`Inconclusive` / `BUDGET_EXHAUSTED`)
  - `vectocheck prove vacuous_contradictory_entry.air --require-non-vacuous --json` -> exit `1` (`Verified` / `VERIFIED_VACUOUS`, `proved_empty`, `activation_eligible=false`) + vacuous gateway policy refused by both `vectocheck gateway check` (`VACUOUS_POLICY`, exit `2`) and `vectocheck gateway prove` (`ok: false`, exit `1`)
  - `vectocheck gateway prove` (`40` obligations, `witnessed`, exit `0`) and `vectocheck gateway check` (exit `0`) on `gateway_refund_policy_a.air`
- **Linux checkout launcher:** `bin/vectocheck --version` and `bin/vectocheck doctor` passed in the clean detached Linux checkout.

---

## 3. Uncertain-Audit-Write Hardening & Recovery Architecture (`742048c`)

### Audit Persistence Lockout ([agent_harness.py](../runtimes/python/vectocheck_runtime/agent_harness.py))
- `HashChainedAuditLog` separates pre-open `OSError` (`AuditPersistenceIOError`, `0` bytes written) from post-open `write`/`fsync`/`close` `OSError` (`AuditPersistenceUncertainIOError`, sets `_write_uncertain = True`).
- Exposes read-only properties `write_uncertain` and `audit_write_uncertain` (`_write_uncertain or _unanchored_tail`), blocks any further `append()` (`Err("AuditLogWriteUncertain")`) or live `sync_unanchored_tail()` while uncertain, and keeps `defer_anchor_sync=True` / `_recovered_unanchored_seq == len(events) - 1` protections for startup reconciliation.

### Gateway `RECOVERY_REQUIRED` Gate ([gateway/core.py](../tools/vectocheck/vectocheck/gateway/core.py), [http_transport.py](../tools/vectocheck/vectocheck/gateway/http_transport.py))
- `Gateway.audit()` checks `audit_log.audit_write_uncertain` under `self._lock`; any uncertain audit write (partial `os.write`, `fsync`/`close` failure, or `.head` checkpoint failure) across `reload_policy` (Phase 2 or `PolicyReloadRejected`), `_call`, `_approve`, `_forward`, or `decide_approval` immediately calls `_enter_recovery_required(...)`.
- While `_recovery_required` is `True`, `/healthz` returns HTTP `503` (`ok: false`, `recovery_required: true`), `_call()` returns `RECOVERY_REQUIRED`, `decide_approval()` rejects further approvals (`409` on retry, `503` on initial uncertain approval audit failure), and `reload_policy()` returns `409 RECOVERY_REQUIRED` (`recovery_required: true`).
- On Phase 2 failure in `reload_policy`: uncertain writes (`audit_checkpoint_failed` or `audit_write_uncertain`) persist `commit_state="recovery_required"` best-effort while preserving `previous_state`, never roll forward to Candidate B on restart, and keep `PolicyPromotionRecovered(outcome="rolled_back", superseded_audit_seq=...)` on clean startup reconciliation after verifying the exact prior/boot policy & proof via `load_verified_policy`. Pre-write `AUDIT_WRITE_FAILED` + failed `_restore_active_state` likewise enters `RECOVERY_REQUIRED` with `pending_audit` evidence preserved on disk.
- **Regression tests & docs updated in `742048c`:** `test_uncertain_write_fsync_and_partial_write_lock_out_appends` in [test_agent_harness.py](../runtimes/python/tests/test_agent_harness.py), `test_uncertain_audit_writes_across_reload_call_and_approval_require_recovery` in [test_gateway_proof_activation.py](../tools/vectocheck/tests/test_gateway_proof_activation.py), [GATEWAY.md](GATEWAY.md), and [POLICY_VERIFIER.md](POLICY_VERIFIER.md).

---

## 4. Verification Runs on Final Code SHA `742048c82d8a9dd6992342b5e15847a097060a1f`

### Track A — Windows 11 (`Python 3.12.10`, `NTFS`, GNU Rust `stable-x86_64-pc-windows-gnu`)

| Check / Suite | Command / Scope | Exact Result |
| :--- | :--- | :--- |
| Locked fixtures unchanged | `git diff --stat c9a69c50296a1b3a56f96a601ac76e171d45c146..HEAD -- tests/acceptance/v0_7/` | **Pass** — Empty diff (`0` modifications) |
| Zero-dependency audit | `py -3.12 ci/check_zero_deps.py` | **Pass** — `OK: 10 manifests/lockfiles and 126 Python files declare zero third-party dependencies` |
| Rust locked release build | `RUSTFLAGS="-D warnings ..." cargo build --offline --locked --release --all-targets` | **Pass** — `0` warnings (`vectocheck-check.exe`, `vectocheck-run.exe`) |
| Rust release test suite | `cargo test --offline --locked --release` | **Pass** — `81 passed, 0 failed, 0 ignored` (`41` lib, `5` `offline_int32_proof`, `18` `redteam_vectors`, `11` `runtime`, `6` `solver_kernel`) |
| Python <-> Rust parity | `py -3.12 ci/check_solver_parity.py` | **Pass** — `50` shared cases, `65` boundary observations, `60` v0.7 cases (`10` acceptance + `50` parity) agree |
| `verifiers/python/tests` | `py -3.12 -m unittest discover -s verifiers/python/tests` | **Pass** — `25 passed, 0 failed, 0 skipped` |
| `runtimes/python/tests` | `py -3.12 -m unittest discover -s runtimes/python/tests` | **Pass** — `91 total: 87 passed, 0 failed, 4 skipped` (Windows symlink/FIFO privilege requirement) |
| `inspector/dashboard/tests` | `py -3.12 -m unittest discover -s inspector/dashboard/tests` | **Pass** — `17 passed, 0 failed, 0 skipped` (note: first combined run hit one transient loopback `WinError 10053` socket abort on oversized `Content-Length`, passed `17/17` on rerun and in clean `win_step2_full.log`) |
| `tools/vectocheck/tests` | `py -3.12 -m unittest discover -s tools/vectocheck/tests -t tools/vectocheck/tests` | **Pass** — `395 total: 393 passed, 0 failed, 2 skipped` (`go not installed`; includes `test_gateway_proof_activation` `16/16`, `test_gateway` `38/38`, `test_hosted` `16/16`) |
| Benchmark gate | `py -3.12 -m vectocheck bench check` | **Pass** — `VectoCheck 0.7.0: 547 of 548 benchmark checks pass. Matches the recorded baseline exactly: no regressions.` (`1` open `v0.8.0` nonlinear frontier) |
| Clean detached packaging + smoke | `%TEMP%\vc_staging_win`: `.whl` & `.tar.gz` `--no-deps`, `PYTHONPATH` unset | **Pass** — both `.whl` and `.tar.gz` (`pip==25.0.1`, `vectocheck==0.7.0`) passed all CLI/import/doctor/prove/vacuous-refusal/gateway checks |

### Track B — Linux Reference Host (`WSL2 Debian GNU/Linux 13 trixie`, Kernel `6.18.33.2-microsoft-standard-WSL2`, `Python 3.13.5`, `ext4`, `vcuser`)

| Check / Suite | Command / Scope | Exact Result |
| :--- | :--- | :--- |
| Zero-dependency audit | `python3 ci/check_zero_deps.py` | **Pass** — `OK: 10 manifests/lockfiles and 126 Python files declare zero third-party dependencies` |
| `verifiers/python/tests` | `python3 -m unittest discover -s verifiers/python/tests` | **Pass** — `25 passed, 0 failed, 0 skipped` |
| `runtimes/python/tests` | `python3 -m unittest discover -s runtimes/python/tests` | **Pass** — `91 passed, 0 failed, 0 skipped` (`0` skips; all POSIX symlink/FIFO checks pass on `ext4`) |
| `inspector/dashboard/tests` | `python3 -m unittest discover -s inspector/dashboard/tests` | **Pass** — `17 passed, 0 failed, 0 skipped` |
| `tools/vectocheck/tests` (`11` core suites) | `policy_verifier`, `gateway_proof_activation`, `gateway`, `hosted`, `v04_tooling`, `proof_certificate`, `checked_arithmetic`, `rule_checks`, `runtime`, `bench`, `solver` | **Pass** — `173 passed, 0 failed, 0 skipped` (`16+16+38+16+14+10+4+14+13+19+13`); Rust/Go-invoking test modules skipped on Debian container (no Cargo/Go installed there) |
| Clean packaging + smoke + `bin/vectocheck` | Isolated `/home/vcuser/vc_staging_rehearsal`: `.whl` & `.tar.gz` `--no-deps`, `PYTHONPATH` unset | **Pass** — both `.whl` and `.tar.gz` (`pip==25.1.1`, `vectocheck==0.7.0`) passed all CLI/import/doctor/prove/vacuous-refusal/gateway checks; checkout `bin/vectocheck` passed |
| Installed-wheel HTTP staging lifecycle (`vectocheck gateway serve`, `ext4`) | `venv_whl/bin/vectocheck gateway serve` + `gateway audit` across 4 real server launches | **Pass** (`STEP3_LIFECYCLE_OK`) — Boot A (`c16a58eb...`, v1.0.0) allows `$400` (`mock_count=1`); stale B (`409 SOURCE_MISMATCH`) leaves A live (`mock_count=2`) & persists across Restart #1 (`mock_count=3`); fresh B (`5537373b...`, v2.0.0) activates (`200`, `promoted_state`, `durable=true`) & holds `$400` pending (`mock_count=3`); Restart #2 persists B (`mock_count=3`); rollback A (`200`) & Restart #3 keep A (`mock_count=5`); `gateway audit` verifies `21` events; `27` ordinary `call_tool` calls invoke solver `0` times |
| Storage fault & uncertain-audit recovery rehearsal (`ext4`) | Faults 1a, 1b, 2 (checkpoint + Restart #1 `chmod 0555` + Restart #2), 3 (`fsync` reload), 4 (audit+restore double failure), 5a/5b (call `fsync` & approval `.head`), 6a/6b/6c (unrecoverable refusals) | **Pass** (`STEP4_RECOVERY_ALL_OK`) — live `RECOVERY_REQUIRED` (`503 /healthz`, blocks calls/approvals/reloads), Interrupted Restart #1 exits `1` leaving `.head` & `audit.jsonl` untouched, Restart #2 & Faults 3/4/5a/5b converge cleanly to verified Policy A with accurate `PolicyPromotionRecovered` events & working follow-up B reload, and Faults 6a/6b/6c stay unavailable (`exit 1/2/2`) |

---

## 5. Pre-Deployment Staging Reference Rehearsal & Explicitly Unverified Scope

- **Pre-deployment staging scope:** Verified against `742048c82d8a9dd6992342b5e15847a097060a1f` as an **isolated reference rehearsal** across Windows 11 (`Python 3.12.10`, `NTFS`) and WSL2 Debian GNU/Linux 13 (`Python 3.13.5`, local `ext4`), using synthetic policies (`gateway_refund_policy_a/b.air`), a local stdio mock payment server, in-memory random bearer/HMAC keys, and controlled local I/O fault injection.
- **Target deployment environment unspecified:** No target production OS, Python runtime, host ingress, or persistent-volume configuration was specified in the repository or request (the existing `deploy/vercel/vectocheck-gateway.json` config is an ephemeral serverless demo without persistent durable state). Do not equate this isolated reference rehearsal with live verification on an unspecified target host.
- **Hosted GitHub Actions CI workflows:** Intentionally not triggered (`[skip ci]` required on commits to conserve finite Actions minutes through Dec 31, 2026); equivalent checks ran cleanly on Windows 11 and WSL2 Debian 13.
- **Absent toolchains & out-of-scope paths:** Go (`2` skipped tests on Windows) was not installed; Rust/Cargo and Go were absent inside the Debian 13 container; no PR merge, tag, PyPI publish, DNS change, or live external MCP/payment calls occurred; NFS without sync guarantees, ephemeral `/tmp`, and nonlinear arithmetic (`v0.8.0` open frontier) remain outside `v0.7.0` scope.
