# VectoCheck AIR Policy Verifier (`v0.7.0`)

In plain English: VectoCheck checks policy rules **before they ever run on a live tool call**, using zero third-party solver packages. When a rule is within scope and passes, it produces a self-contained receipt (`vectocheck-proof/1`) that the gateway re-checks independently before turning the rule on. When a rule has a bug, it finds a real input example, replays it through the actual AIR interpreter to confirm the bug happens, and refuses activation. When a rule goes beyond what the bounded checker can prove cleanly (or runs out of budget), it says `Inconclusive` and refuses to gamble.

## Two Tracks

| Track | Role | Entry Points | Dependency Footprint |
| :--- | :--- | :--- | :--- |
| **Track 1 — Offline Verifier** | Prove rules, find and replay concrete counterexamples, emit `vectocheck-proof/1` bundles | `vectocheck prove`, `vectocheck-check --prove`, Python `vectocheck.policy_verifier`, Rust `vectocheck_validator::verify_policy` & `Int32ReturnProof` | Python & Rust standard libraries only (`ci/check_zero_deps.py`) |
| **Track 2 — Live Gateway Activation** | Independently verify `vectocheck-proof/1` before starting or reloading, swap atomically, keep old policy on failure | `vectocheck gateway prove`, `vectocheck gateway check`, `proof_required: true`, `Gateway.reload_policy`, `POST /admin/reload` | No prover/solver work ever runs during `call_tool` |

## Independent `vectocheck-proof/1` Verification & Activation Contract

The gateway never trusts a `Verified` claim at face value (`verify_proof_bundle` does not import `policy_verifier` or `solver`). To be accepted into runtime (`CheckedProofSnapshot`), every check below must pass:

1. **Schema, Version, & Scope:** `schema == "vectocheck-proof/1"`, `engine_version == "0.7.0"` (matched against `proof_engine_version` in gateway config), and `scope == "bounded-air-v0.7"`.
2. **Exact-Source & Entry Binding:** All CLI and loader file reads operate in binary UTF-8 mode (`read_bounded_utf8_file`) with zero `\r\n` newline normalization and enforce raw read caps before decoding or JSON parsing (`MAX_SOURCE_BYTES = 65_536` for `.air`, `MAX_PROOF_FILE_BYTES = 1_048_576` for `.proof.json` disk files). Bundle `source` bytes match the candidate `.air` bytes byte-for-byte, `source_sha256` matches SHA-256 of those exact raw bytes (CRLF and LF are distinct), and `entry` matches the target function (default `"decide"` for gateway). Runtime `Policy` is built directly from `CheckedProofSnapshot.source`, not by re-reading disk later.
3. **Zero-Trust Obligation Replay:** `proof_bundle.extract_obligations` re-parses the exact source bytes independently, derives every `ensures`, `range`, and call obligation from the AST, and checks that the bundle's `certificate` closes every single obligation key using negative-cycle difference-constraint checking and string/choice finite case splits.
4. **Non-Vacuous Activation Witness:** Under `require_non_vacuous=True` (enforced whenever gateway `"proof_required": true`), `proved_empty` (`VERIFIED_VACUOUS`) rules are refused (`VACUOUS_POLICY`). An admitted input witness (`admitted_witness`) must replay cleanly through the real AIR interpreter (`_Replay`) to a normal `Ok(...)` value with zero postcondition violations.

In Rust, `Int32ReturnProof::try_prove_non_vacuous(source, entry)` enforces the same non-vacuous requirement before returning a `CheckedInt32Return` snapshot (covering the Slice-1 positive-literal single-conditional `Int32` subset), and `verify_policy(source, entry, budget)` covers the common `bounded-air-v0.7` parity subset, setting `activation_eligible: true` only when a replayed normal `Ok(...)` witness succeeds.

## Supported Scope & Explicit Non-Claims

The offline checker targets pure AIR functions (`effects []` with at least one `ensures` clause). The table below distinguishes the **Common Python + Rust parity scope** from **Python-only extensions** (`Inconclusive / UNSUPPORTED_CONSTRUCT` in Rust):

| Feature | Common Python + Rust Parity (`bounded-air-v0.7`) | Python Verifier Extensions (`Inconclusive` in Rust) |
| :--- | :--- | :--- |
| Scalars & `Result` | `Int32` (`+`/`-` with constants; checked intermediate & return ranges), `Bool`, `Result[Int32 \| Bool \| Enum, String]` (`Ok` return values as variables/literals/`+`/`-` terms) | Scalar `String` (`==`, `!=`), `const` declarations, computed `Bool` value returns (`Ok(x > 0)`) |
| Bounded Algebraic Types | Nullary `Union` (`<= 8` variants); `Option[Int32 \| Bool \| Enum]` (`opt == None`, `match` with `None` / `Some(bind\|_)` / `_`); one-level `Record` (`<= 8` fields, `<= 32` modeled slots) | `Option` `== Some(...)` / `Option == Option`, literal `Some(lit)` patterns, payload `Union` equality/matching |
| Gateway Call Probes | — | `Map[String, String]` via `get_or(map, "key", default)` and `parse_int(get_or(map, "key", ""))` |
| Pure Helper Inlining | — | DAG calls up to depth `MAX_HELPER_DEPTH` (`4`), including `?` propagation (`let x = helper(...)?`), `requires`, and `ensures` |
| Control Flow & Formulas | `if`/`else`, `match` statements and `match` boolean conditions (inside `requires`/`if`/`ensures`), `let`, early `return`, `and`/`or`/`not` | Value-producing `match` expressions (`let v = match ...`), `with` record updates |

Note on witness JSON encoding: Python counterexample/witness bundles serialize records as `{"record": "<Name>", "fields": {...}}`, whereas the Rust CLI `--prove` witness serializer emits `{"type": "<Name>", "fields": {...}}`; `ci/check_solver_parity.py` decodes both cleanly for AIR replay.

**Explicit resource caps (`proof_bundle.py`):** `MAX_SOURCE_BYTES = 65_536` (enforced before UTF-8 decode on `.air` files), `MAX_PROOF_FILE_BYTES = 1_048_576` (raw on-disk UTF-8 `.proof.json` read limit enforced before decoding or JSON parsing, allowing pretty-printed whitespace), `MAX_PROOF_BYTES = 524_288` (canonical compact UTF-8 JSON logical bundle cap checked in `verify_proof_bundle`), `MAX_ENTRY_BYTES = 256`, `MAX_PARAMS = 16`, `MAX_SLOTS = 32`, `MAX_RECORD_FIELDS = 8`, `MAX_ENUM_VARIANTS = 8`, `MAX_NESTING_DEPTH = 48`, `MAX_ROUTE_DECISIONS = 48`, `MAX_CONDITION_ROUTES = 64`, `MAX_TOTAL_PATHS = 256`, `MAX_OBLIGATIONS = 512`, `DEFAULT_BUDGET = 100_000` (`MAX_BUDGET = 1_000_000`). Both raw-file and logical byte overruns fail closed with `BUDGET_EXHAUSTED`.

**Explicit non-claims:**
* Bounded arithmetic only: nonlinear arithmetic (`*`, `/`, `%`, non-constant `x + y`) returns `Inconclusive` (`UNSUPPORTED_CONSTRUCT`), except when dead on a proved-unreachable branch or bypassed by a sibling branch with a confirmed counterexample.
* Bounded **local** state only: a rule like `bounded_approval_state.air` proves properties of the explicit arguments/state passed to a single call (`step in 0..10`), not multi-session or external database history.
* Single-call string probes only: dynamic string concatenation, unbounded loops, recursion (forbidden in AIR), and third-party SMT solvers (Z3/CVC5) are out of scope.

## Verdicts & Reason Codes

Offline CLI exit codes (`vectocheck prove` and `vectocheck-check --prove`): `0` = `Verified` (`1` when rejected by `--require-non-vacuous`), `1` = `Refuted`, `2` = `Inconclusive` (or I/O / usage error). Note `vectocheck gateway prove` also exits `1` if the file does not implement the gateway `decide(call: GatewayCall) -> Result[Verdict, String]` interface.

| Verdict | Code | Meaning |
| :--- | :--- | :--- |
| `Verified` | `VERIFIED_WITNESSED` | All obligations proved and an admitted input replayed to `Ok(...)` (`activation_eligible: true`) |
| `Verified` | `VERIFIED_VACUOUS` | `requires` preconditions are contradictory (`proved_empty`); offline analysis passes, live gateway activation blocked (`activation_eligible: false`) |
| `Refuted` | `REFUTED_POSTCONDITION` | Concrete counterexample broke an `ensures` clause when replayed in the real AIR interpreter |
| `Inconclusive` | `ARITHMETIC_RANGE_UNPROVED` | Intermediate or return `Int32` arithmetic (`+`/`-`) was not proved within `[-2147483648, 2147483647]` |
| `Inconclusive` | `BUDGET_EXHAUSTED` | Route, slot, path, proof byte, or work budget limit was reached before closure |
| `Inconclusive` | `UNSUPPORTED_CONSTRUCT` | Construct (e.g., `*`, multi-argument enum return, dynamic string equality) is outside `bounded-air-v0.7` |
| `Inconclusive` | `BAD_AIR` | Source failed AIR syntax/static verification (`vectocheck-check`) |
| `Inconclusive` | `ENTRY_NOT_FOUND` | Requested function name is not declared in the `.air` module |
| `Inconclusive` | `NOT_PURE_OR_NO_ENSURES` | Target has effects (`effects [...]`) or no `ensures` clauses |
| `Inconclusive` | `NO_NORMAL_RESULT` | All obligations passed on empty/error branches without finding a replayed `Ok(...)` witness |
| `Inconclusive` | `EXECUTION_FAULT_OBSERVED` / `UNRESOLVED_OBLIGATION` | Replay hit a runtime fault (other than overflow range check) or unclosed obligation |

**Proof checker & gateway reload rejection codes:** `PROOF_ACCEPTED`, `SCHEMA_MISMATCH`, `VERSION_MISMATCH`, `SCOPE_MISMATCH`, `SOURCE_MISMATCH`, `SOURCE_HASH_MISMATCH`, `ENTRY_MISMATCH`, `MALFORMED_PROOF`, `PROOF_CHECK_FAILED`, `INVALID_ELIGIBILITY`, `INVALID_WITNESS`, `WITNESS_REPLAY_FAILED`, `VACUOUS_POLICY`, `BAD_CANDIDATE`, `POLICY_ACTIVATED`, `POLICY_MISSING` / `POLICY_UNREADABLE`, `POLICY_HASH_MISMATCH`, `PROOF_MISSING`, `PROOF_MALFORMED`, `POLICY_INVALID`, `AUDIT_WRITE_FAILED`, `RECOVERY_REQUIRED`, `ACTIVE_STATE_CORRUPT`, `ACTIVE_STATE_WRITE_FAILED`.

## End-to-End Walkthrough (Change -> Replay -> Fix -> Reload -> Rollback)

1. **Test an edit before loading it (`vectocheck prove`):** Suppose you change the express shipping rule in [shipping_quote_express_bug.air](../tests/acceptance/v0_7/shipping_quote_express_bug.air) so `Express` returns `Ok(1400)` while the promise still says `ensures tier != Express or result == Ok(1500)`. Running:
   ```bash
   python -m vectocheck prove tests/acceptance/v0_7/shipping_quote_express_bug.air --entry quote
   ```
   exits `1` (`Refuted`, `REFUTED_POSTCONDITION`), names clause `2`, and replays `[{"variant": "Express"}]` in the real interpreter to show `Err('EnsuresViolated: quote clause 2')`.
2. **Fix and generate a proof bundle (`shipping_quote_ok.air` / `gateway_refund_policy_b.air`):** Once `Express` returns `Ok(1500)` (or gateway threshold changes cleanly to `30,000` cents with matching `ensures` in [gateway_refund_policy_b.air](../tests/acceptance/v0_7/gateway_refund_policy_b.air)), run:
   ```bash
   python -m vectocheck prove tests/acceptance/v0_7/gateway_refund_policy_b.air --entry decide --out policy_b.proof.json --require-non-vacuous
   ```
   or, with a gateway config file:
   ```bash
   python -m vectocheck gateway prove vectocheck-gateway.json --out policy_a.proof.json
   ```
3. **Note on `vectocheck export-tests`:** `vectocheck export-tests` emits conventional host-language regression tests from recorded examples so external Python/Node/Go apps stay aligned with a contract. It does **not** prove universal `ensures` compliance across all inputs and is distinct from `vectocheck prove` / `vectocheck-proof/1`, which check the AIR contract itself.
4. **Atomic reload, two-phase durable promotion & recovery:** When a running gateway swaps from Policy A (`50,000` ask threshold) to Policy B (`30,000` ask threshold) via `Gateway.reload_policy(...)` or `POST /admin/reload`:
   * If Candidate B is paired with Policy A's stale proof bundle, `load_verified_policy` rejects it (`SOURCE_MISMATCH`), logs `PolicyReloadRejected` fail-closed, leaves Policy A and `active_policy.json` intact (`40,000` cents stays `allow`), and preserves pending approvals.
   * Once Candidate B is paired with `policy_b.proof.json`, the gateway executes a two-phase durable commit on local POSIX (`rename`/`fsync` + dir `fsync`) or Windows NTFS (`os.replace`/`FlushFileBuffers`): Phase 1 writes `active_policy.json` (`vectocheck-gateway-active/1`) in `pending_audit` state with a unique `promotion_id` and `previous_state` (on lock/write/`fsync`/`os.replace` failure, `PolicyReloaded` is never written, `.tmp` is removed, `ACTIVE_STATE_WRITE_FAILED` is returned, and old policy stays active now and across restarts); Phase 2 records `PolicyReloaded(promotion_id)` in `audit.jsonl` (if writing `PolicyReloaded` fails cleanly before touching the log, `active_policy.json` rolls back on `AUDIT_WRITE_FAILED`, or enters `RECOVERY_REQUIRED` if restoring `active_policy.json` also fails; any uncertain audit write — partial write, `fsync`/`close` failure, or `.head` checkpoint failure across reloads, tool actions, or approvals — immediately marks `RECOVERY_REQUIRED`, flips `/healthz` to HTTP `503`, blocks new tool actions, approvals, and reloads until reconciliation, and never silently rolls forward on restart). Phase 3 finalizes `commit_state: "committed"` and swaps `self.policy` (`40,000` cents becomes `ask`). If the process stops between Phase 1 and Phase 3, startup reconciles `pending_audit`/`recovery_required` against `audit.jsonl` (verifying the exact active or previous policy and proof before resuming, or refusing to start if verification fails) and logs `PolicyPromotionRecovered` (`rolled_forward` only when `pending_audit` matches an anchored `PolicyReloaded(promotion_id)`, or `rolled_back` otherwise). Tampered state fails closed (`ACTIVE_STATE_CORRUPT` / `POLICY_HASH_MISMATCH`).
   * Rolling back is reloading Policy A with `policy_a.proof.json` under the same verified gate, atomically updating `active_policy.json` back to Policy A so future restarts stay on A. Network filesystems without atomic rename/`fsync` guarantees and ephemeral serverless `/tmp` directories are excluded from multi-restart durability claims.

## Packaging & Standalone CLI Installation (`v0.7.0`)

Repo-root `pyproject.toml` (`version = "0.7.0"`, `dependencies = []`) packages all five modules (`vectocheck`, `vectocheck.gateway`, `vectocheck_py`, `vectocheck_runtime`, `vectocheck_runtime.lang`) with the `vectocheck` console script. Clean `.whl` and `.tar.gz` installs outside a checkout support `vectocheck --version`, `doctor`, `prove`, and `gateway prove` / `gateway check` / `run` / `serve`. Checkout-scoped authoring and repository evaluation commands (`vectocheck new`, `vectocheck change`, `vectocheck bench`) expect a source checkout containing `specs/`, `examples/expense_approver/`, and `benchmark/`.

See [tools/vectocheck/examples/interview_demo/PRESENTER_SCRIPT.md](../tools/vectocheck/examples/interview_demo/PRESENTER_SCRIPT.md) for a repeatable 90-second local demo using the locked shipping and refund fixtures (`python tools/vectocheck/examples/interview_demo/run_demo.py`).

## Migrating an Existing Gateway (`proof_required: false` -> `true`)

Existing gateway configs remain backward-compatible because `proof_required` defaults to `false`:

1. Keep your working `vectocheck-gateway.json` and check that your policy is pure (`effects []`), has `ensures` clauses within `bounded-air-v0.7`, and has at least one admitted `Ok(...)` input.
2. Generate the proof bundle: `vectocheck gateway prove vectocheck-gateway.json --out policy.proof.json`.
3. Update `vectocheck-gateway.json`:
   ```json
   "proof_required": true,
   "proof": "policy.proof.json",
   "proof_engine_version": "0.7.0",
   "proof_entry": "decide"
   ```
4. Pre-flight check: `vectocheck gateway check vectocheck-gateway.json`.

## Measured Local Performance (`tests/acceptance/v0_7/measure_perf.py`)

Measured on `Windows-11-10.0.26300-SP0`, `AMD64`, `12` CPUs, Python `3.12.10` (`python tests/acceptance/v0_7/measure_perf.py`):

| Operation / Fixture | Runs | Median (ms) | P95 (ms) | Outcome |
| :--- | ---: | ---: | ---: | :--- |
| `verify_policy_source` — `shipping_quote_ok.air:quote` | 15 | 1.84 | 3.49 | `Verified` (`VERIFIED_WITNESSED`) |
| `verify_policy_source` — `shipping_quote_boundary.air:quote` | 15 | 4.16 | 5.76 | `Verified` (`VERIFIED_WITNESSED`) |
| `verify_policy_source` — `optional_eq_early_return.air:quote` | 15 | 4.04 | 5.01 | `Verified` (`VERIFIED_WITNESSED`) |
| `verify_policy_source` — `bounded_approval_state.air:step_guard` | 15 | 4.39 | 5.49 | `Verified` (`VERIFIED_WITNESSED`) |
| `verify_policy_source` — `gateway_refund_policy_a.air:decide` | 10 | 14.07 | 15.94 | `Verified` (`VERIFIED_WITNESSED`) |
| `verify_policy_source` — `gateway_refund_policy_b.air:decide` | 10 | 16.76 | 21.73 | `Verified` (`VERIFIED_WITNESSED`) |
| `verify_policy_source` — `budget_exhausted.air:quote` | 10 | 0.71 | 1.02 | `Inconclusive` (`BUDGET_EXHAUSTED`, fails closed) |
| `verify_proof_bundle` (`require_non_vacuous=True`) — `bounded_approval_state.air` | 15 | 1.65 | 2.04 | `PROOF_ACCEPTED` |
| `verify_proof_bundle` (`require_non_vacuous=True`) — `gateway_refund_policy_a.air` | 15 | 4.55 | 5.54 | `PROOF_ACCEPTED` |
| `Gateway` cold start (`proof_required=True`, stub MCP client) | 5 | 14.61 | 17.87 | Active `Policy` built from `CheckedProofSnapshot` |
| `Gateway.reload_policy` (`proof_required=True`, A <-> B swap) | 10 | 11.91 | 21.63 | `POLICY_ACTIVATED` + audit append |
| `Gateway.call_tool` x 1,000 (offline verifier/checker monkey-patched to raise) | 1000 | 5.81 | 6.69 | `5,746.84 ms` total (**174.0 calls/sec**), `0` solver invocations |

## Benchmark Baseline (`benchmark/`) Comparison

| Metric | Recorded Scope | Observed Result | Source |
| :--- | :--- | :--- | :--- |
| Full benchmark suite (`benchmark/README.md`) | 11 tasks, 548 total checks (no third-party solvers, native/wasm/ctypes engines) | **`547 / 548` passing baseline on `v0.7.0`** (solves `frontier_policy_ensures_broken.air` while opening `1` `v0.8.0` nonlinear gateway frontier check) | [benchmark/README.md](../benchmark/README.md) |
| Python <-> Rust verifier parity (`ci/check_solver_parity.py`) | Slice-1 50 arithmetic/enum/record cases + 65 interpreter boundaries + v0.7 60-case Track 1 parity | `50 / 50` Slice-1 agree + `65 / 65` boundaries match + `60 / 60` (`50` parity + `10` acceptance) Python/Rust/Replay agree | `python ci/check_solver_parity.py` |
| Direct Z3 / external SMT comparison | Not claimed | Deliberately zero external solvers (`ci/check_zero_deps.py`) | [ci/check_zero_deps.py](../ci/check_zero_deps.py) |

Note: `Policy.__init__` automatically refutes unproved gateway policies only when the policy explicitly declares non-empty `ensures` clauses that fail offline verification (`Refuted`), preserving full backward compatibility (`proof_required=False`) for legacy policies without `ensures`. See [RELEASE_EVIDENCE_v0.7.0.md](RELEASE_EVIDENCE_v0.7.0.md) for the full release gate ledger.

## Acceptance Matrix & Evidence (`tests/acceptance/v0_7/ACCEPTANCE_MANIFEST.json`)

| Case ID | Fixture / Entry | Expected Verdict / Gate Behavior | Verified By |
| :--- | :--- | :--- | :--- |
| `shipping_standard_express_ok` | `shipping_quote_ok.air` (`quote`) | `Verified` (`VERIFIED_WITNESSED`, `activation_eligible=true`), `vectocheck-proof/1` accepted | `test_policy_verifier.py`, `ci/check_solver_parity.py`, `offline_int32_proof.rs`, `vectocheck prove`, `vectocheck-check --prove` |
| `shipping_express_1400_bug` | `shipping_quote_express_bug.air` (`quote`) | `Refuted` (`REFUTED_POSTCONDITION`, clause `2`, witness `[{"variant":"Express"}]` replayed) | `test_policy_verifier.py`, `ci/check_solver_parity.py`, `offline_int32_proof.rs`, `vectocheck prove`, `vectocheck-check --prove` |
| `shipping_boundary_quote` | `shipping_quote_boundary.air` (`quote`) | `Verified` (`VERIFIED_WITNESSED`, `activation_eligible=true`) | `test_policy_verifier.py`, `ci/check_solver_parity.py`, `offline_int32_proof.rs` |
| `gateway_refund_policy_a` | `gateway_refund_policy_a.air` (`decide`) | `Verified` (`VERIFIED_WITNESSED`); gateway allows `< 50000`, holds `>= 50000` for human approval | `test_policy_verifier.py`, `test_gateway_proof_activation.py` |
| `gateway_refund_policy_b_stale_proof` | `gateway_refund_policy_b.air` + `a.proof.json` (`decide`) | Stale bundle rejected (`SOURCE_MISMATCH`); reload refused (`PolicyReloadRejected`), A stays active, cold start activates nothing | `test_gateway_proof_activation.py` |
| `gateway_refund_policy_b_fresh_proof` | `gateway_refund_policy_b.air` (`decide`) | Fresh proof activates atomically (`PolicyReloaded`); `40000` becomes `ask`; rollback + concurrency + `/admin/reload` verified | `test_gateway_proof_activation.py` |
| `intermediate_overflow_not_verified` | `intermediate_overflow.air` (`quote`) | `Inconclusive` (`ARITHMETIC_RANGE_UNPROVED`, `activation_eligible=false`) | `test_policy_verifier.py`, `ci/check_solver_parity.py`, `offline_int32_proof.rs` |
| `optional_eq_early_return_ok` | `optional_eq_early_return.air` (`quote`) | `Verified` (`VERIFIED_WITNESSED`, `activation_eligible=true`) on `Option[Int32]` + `match` | `test_policy_verifier.py`, `ci/check_solver_parity.py`, `offline_int32_proof.rs` |
| `optional_eq_early_return_bug` | `optional_eq_early_return_bug.air` (`quote`) | `Refuted` (`REFUTED_POSTCONDITION`, clause `1`) on `Some(c)` for `c < 500` | `test_policy_verifier.py`, `ci/check_solver_parity.py`, `offline_int32_proof.rs` |
| `vacuous_contradictory_entry` | `vacuous_contradictory_entry.air` (`quote`) | `Verified` (`VERIFIED_VACUOUS`, `eligibility=proved_empty`, `activation_eligible=false`); rejected by `--require-non-vacuous` / gateway / `try_prove_non_vacuous` | `test_policy_verifier.py`, `test_gateway_proof_activation.py`, `ci/check_solver_parity.py`, `offline_int32_proof.rs` |
| `unsupported_multiplication` | `unsupported_feature.air` (`quote`) | `Inconclusive` (`UNSUPPORTED_CONSTRUCT`, `activation_eligible=false`) | `test_policy_verifier.py`, `ci/check_solver_parity.py`, `offline_int32_proof.rs` |
| `budget_exhausted_routes` | `budget_exhausted.air` (`quote`) | `Inconclusive` (`BUDGET_EXHAUSTED`, `activation_eligible=false`) | `test_policy_verifier.py`, `ci/check_solver_parity.py`, `offline_int32_proof.rs` |
| `bounded_approval_local_state` | `bounded_approval_state.air` (`step_guard`) | `Verified` (`VERIFIED_WITNESSED`, `activation_eligible=true`), bounded local state model | `test_policy_verifier.py`, `ci/check_solver_parity.py`, `offline_int32_proof.rs` |
