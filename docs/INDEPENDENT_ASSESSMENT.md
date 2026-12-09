# VectoCheck: Independent Second Assessment and Hardening Record

This is a second, independent assessment of VectoCheck. It started from `docs/VECTOCHECK_ASSESSMENT.md` (the first assessment), re-tested its findings against the code instead of taking them on trust, looked for what it missed, and then fixed what it found. Everything described as fixed here is in this change and covered by a test.

## 1. Verdict

**The idea is sound and worth keeping. The v0.2 implementation did not deliver it. The v0.3 implementation in this change does, within the limits listed in section 6.**

The first assessment's central finding was right, and it was the most important fact about the project: the `.air` contract was verified and then ignored. A hand-written Python function did the work, so "verified" said nothing about what ran. I confirmed it directly: the dashboard completed a full search-and-write episode under a contract whose only statement was a call to the model.

The first assessment also underestimated one thing. It treated the v0.2 regex verifiers as weak but patched. They were not patchable. After its fixes I still found seven distinct ways to get a program past **both** verifiers that broke the core guarantees (section 3.1). The cause was structural: rules were applied to pieces of text, and any text the patterns did not recognise was skipped. The only real fix was to stop matching text.

So this change makes three structural moves:

1. **One front end.** Both verifiers are now a lexer, a recursive-descent parser and an AST checker. The Rust verifier is a line-for-line port of the Python one. The whole file must parse; nothing is skipped.
2. **The contract is the program.** The runtime interprets the verified AST. The hand-written `execute_step` is deleted. The canonical contract (`specs/contracts/agent_harness.air`) now contains the whole harness, including tool dispatch, approval and auditing.
3. **Agreement is measured, not claimed.** CI checks that Python and Rust return the same verdict *and the same error code* on every fixture and on 3,000 mutated programs per run. During this work the two verifiers were run against each other on 43,000 mutated programs with zero disagreements.

## 2. What I checked in the first assessment

| First assessment's claim | My result |
| --- | --- |
| The runtime never reads the `.air` contract | Confirmed. Fixed: the runtime now interprets it. |
| The v0.2 grammar has no productions for expressions, patterns, strings | Confirmed. Fixed: `specs/grammar/vectocheck_v0_3.ebnf` defines every production. |
| The canonical contract references undeclared types and names | Confirmed (`TraceEvent`, `HarnessState`, `ToolCall` and others were never declared). Fixed: every name resolves or the contract is rejected. |
| The "O(1) evaluation" claim is false (exponential call trees) | Confirmed. Fixed: call-tree bound in the checker, spec text corrected. |
| Its 7 new exploit vectors close the verifier gaps | **Not sufficient.** Seven more bypasses existed after them (3.1). |
| Its v0.3 draft interpreter is total (never raises) | Mostly. Found unmetered work and crash inputs (3.3). Fixed. |
| Audit log is tamper-evident | **No.** Truncation, deletion and full rewrite were all undetected (3.4). Fixed. |
| Failed contract checks should be errors, not exceptions | Agreed. Fixed: `requires`/`ensures` failures are `Err` values; the old test that expected an exception now asserts an `Err` and that nothing ran. |

## 3. What I found that the first assessment missed

### 3.1 Verifier bypasses (accepted by both v0.2 verifiers, after the first assessment's fixes)

| # | Attack | What it broke | Vector |
| --- | --- | --- | --- |
| 1 | Call a three-part capability (`net.http.get`) from a function with `effects []` | No ambient authority | `multi_segment_cap_call.air` |
| 2 | Bind a three-part capability to a variable | No capability aliasing | `multi_segment_cap_alias.air` |
| 3 | Put a capability call inside a refinement type's `where` clause | Effects outside `effects [...]` | `refinement_effect_smuggle.air` |
| 4 | `type T = Record` followed by a function: the function body was read as the record | Hides a whole function from every check | `type_decl_swallows_fn.air` |
| 5 | A function on the same line as a `type` or `cap` declaration | Same | `type_line_swallows_fn.air`, `cap_line_swallows_fn.air` |
| 6 | Mutual recursion written as method calls (`x.f()`) | Termination | `method_call_recursion.air` |
| 7 | Reaching an effectful function through method-call syntax from an effect-free one | Effect propagation | `method_call_effect_escalation.air` |

Also accepted by v0.2 and now rejected: calls to names that do not exist (`system("rm -rf /")`), undeclared constructors, a function with a path that never returns, and `audit.log(event)` without `?`, which silently ignored a failed audit write.

### 3.2 Verifier robustness (could crash or hang a verifier)

Deeply nested patterns, type arguments, long operator chains, long `.field` or `?` chains and long `else if` chains each recursed without limit, and an integer literal with thousands of digits raised an unhandled exception. All are now bounded by one nesting budget of 64 and an Int32 literal range, and return a normal error code. `foré` was read as the forbidden word `for` followed by junk, giving the wrong error; fixed in both verifiers.

### 3.3 Runtime and interpreter

- **Unaudited writes.** `kb.write` happened before its audit event, so a write could land and the log never show it if the audit then failed. The log never recorded what was written. Now the contract logs `WriteApproved` with the SHA-256 of the body *before* writing.
- **Unmetered work.** The interpreter's step budget did not count structural comparisons or type checks, so a small shared value could cost exponential time. Both are now metered.
- **Slow search as a denial of service.** A note that repeats a word thousands of times made every search for that word take about two seconds inside SQLite. Search excerpts are now built with a bounded scan.
- **Host robustness.** A named pipe placed in the vault could hang reads forever; database errors could escape as exceptions; SQLite connections were leaked. Fixed.

### 3.4 Audit log

The log was a SHA-256 chain with no key and no record of its own length. Anyone who could write the file could delete the tail, empty it, delete it, or rewrite all of it with fresh hashes, and verification still passed. A symlinked log path was followed. Now:

- optional HMAC key (the agent never holds it), so the chain cannot be rebuilt without the key;
- a head anchor file with the event count and last hash, so truncation, emptying and deletion are detected, and the log refuses to start a fresh history over a missing file;
- a hook to export each new head elsewhere, and matching checks on verification, for the one remaining case (section 6);
- symlinked log and anchor paths are refused.

### 3.5 Network guard (SSRF)

- In the default mode (private addresses allowed, for local models) several cloud metadata services were reachable because they are not link-local: Alibaba `100.100.100.200`, Azure `168.63.129.16`, Oracle `192.0.0.192`, AWS and GCP over IPv6.
- IPv6 wrappers (NAT64, 6to4, Teredo, IPv4-compatible) could carry a blocked IPv4 address through.
- The URL was validated, then the HTTP library resolved the name again, so a hostile DNS server could answer safely the first time and with a metadata address the second (DNS rebinding). Environment proxy settings were honoured.
- Strict mode allowed carrier-grade NAT space (`100.64.0.0/10`).

Now the client resolves once, vets every address, and connects only to a vetted address, with the certificate still checked against the host name. Proxies are ignored and redirects are never followed.

### 3.6 Dashboard

- The "human approval gate" was a checkbox that was ticked by default and approved every write in the run. It is now unticked by default, labelled as blanket pre-authorisation, and the choice is written to the audit log.
- The audit log lived in memory for one request, so "audit chain valid" could never be false. It is now a persistent file next to the vault.
- A non-ASCII token header crashed the request handler. Fixed.

## 4. What the hardened contract guarantees

For any model output and any behaviour of the host capabilities, one step of `specs/contracts/agent_harness.air`:

- uses a tool only if it is in `allowed_tools` and the contract implements it;
- writes only after `approve.mutation` returns exactly `true`, and only after the approval and content hash are in the audit log;
- cannot change `allowed_tools`, `max_steps` or `goal`, and advances `step` by exactly one;
- records every outcome, and stops if a record cannot be written;
- returns `Ok` or `Err`. It never raises.

The property fuzzer checks these against a host whose capabilities return garbage or raise at random. To confirm the fuzzer can actually see a violation, I removed the approval check and then the allow-list check from a copy of the contract; it caught both.

## 5. How it is tested (v0.3 hardening snapshot)

| Check | Before (v0.2) | At v0.3 |
| --- | --- | --- |
| Exploit vectors, each with an expected error code, both verifiers | 12 (verdict only) | 31 (verdict and code; 54 today) |
| Valid programs both verifiers must accept | 1 (the canonical contract) | 3 (5 today) |
| Python verifier tests | 12 | 18 |
| Rust verifier tests | 5 | 12 |
| Runtime tests | 26 | 60 |
| Dashboard tests | 5 | 11 |
| Property fuzzer probes per run | 1,000 | 1,250, including the hostile-host probe |
| Differential fuzzer | 600 samples, verdict only | 3,000 samples, verdict and error code |

No existing test or vector was removed to make anything pass. Tests that asserted v0.2 behaviour which this change deliberately replaces were rewritten to assert the stricter behaviour (for example: a contract violation is now an `Err` with nothing executed, where it used to be an exception).

## 6. What was open at v0.3, and status as of v0.6.0

These are real limits recorded at v0.3, alongside their resolution status on `v0.6.0`:

1. **Types checked at run time vs. statically (Resolved in `v0.6.0`: `E_TYPE_MISMATCH`).** Both the Python (`verifiers/python/vectocheck_py/checker.py`) and Rust (`verifiers/rust/src/lib.rs`) verifiers now run a lockstep static expression type-checking pass (`check_types`), catching mismatched returns, operator operands, `.field`/`with` records, list/map/option/result constructors, and builtin calls up front (closing `gateway-mail-and-payments::refuses/policy_type_error.air`, and expanding `tests/fixtures/invalid_vectors/` to 71 vectors).
2. **Statements have no terminator (Open by design).** `a` on one line followed by `(b)` on the next is the call `a(b)`. Both verifiers and both interpreters agree, so it is not a bypass, though it can surprise an author.
3. **Dashboard approval prompt granularity (Resolved in `v0.6.0`: per-write approval UI).** `inspector/dashboard/vectocheck_dashboard/dashboard_server.py` now supports interactive per-write review (`review_writes` + `POST /api/approve`), pausing `approve.mutation(title, body)` cleanly, recording `ApprovalRequested` / `ApprovalDecided` on the hash-chained audit log, and showing the operator the exact `title`, `body`, and `body_sha256` before any write runs, while keeping headless pre-authorization off by default.
4. **Rolling back the audit log and its anchor together (Open).** Rolling back both files to an older genuine pair cannot be detected from the same directory. Closing it needs the head stored somewhere the agent cannot write; the hooks exist, a destination does not.
5. **Rust execution engine (Resolved since v0.3.1).** Rust no longer only verifies. `verifiers/rust/src/runtime.rs` (`vectocheck-run`), the WebAssembly build (`runtimes/engine/dist/vectocheck_engine.wasm`), and the Python ctypes library (`runtimes/engine/python`) now execute verified contracts with identical results, `Err` text, fuel accounting, and depth bounds, verified on every CI run by `tests/redteam/fuzz/runtime_differential_fuzzer.py`.
6. **The host is trusted (Open by design).** The vault, the network client and the approval function are ordinary Python. VectoCheck bounds what the contract and the model can ask for; it does not sandbox the host.
7. **The formal spec is prose (Open).** `FORMAL_DECIDABILITY_SPEC.md` states the termination and effect arguments; nothing has been machine-checked.

### Additional `v0.6.0` hardening completed

* **Property-based `ensures` checking (Resolved in `v0.6.0`: `X_ENSURES_VIOLATED`):** `tools/vectocheck/vectocheck/falsify.py` synthesizes edge inputs outside `examples.json` for pure `ensures` functions (`not fn.effects`), closing `vectobots-connector-approval::bug/ensures-broken-off-examples`. (Gateway policy `ensures` falsification remains open as the `v0.7.0` frontier check `gateway-mail-and-payments::refuses/frontier_policy_ensures_broken.air`.)

## 7. How to reproduce

```bash
ci/verify_all.sh
```

To see the bypasses from section 3.1 against the old verifiers, check out the commit before this change and run either verifier on the corresponding file in `tests/fixtures/invalid_vectors/`.
