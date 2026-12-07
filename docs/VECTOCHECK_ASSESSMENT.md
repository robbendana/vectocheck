# VectoCheck: Implementation Assessment and Review Brief

> **Status.** This is the first assessment, kept as written. Its recommended next steps have since been carried out and its findings independently re-tested: see `docs/INDEPENDENT_ASSESSMENT.md`. Paths it mentions under `docs/proposals/` and `runtimes/python/vectocheck_runtime/lang/{lexer,parser,checker}.py` have moved to `specs/` and `verifiers/python/vectocheck_py/`; the v0.2 grammar file is now `specs/grammar/vectocheck_v0_3.ebnf`.


Written 2026-11-27 against `main` at `3b64d11`. The PR that adds this file also contains
fixes for some of the findings. This brief is meant to work on its own for a reviewer, human
or model, who has not seen the repository before.

## 1. What VectoCheck is

VectoCheck (`.air`) is a small contract language for AI agent harnesses. An `.air` module
declares:

- **capabilities** (`cap kb.write : (String, String) -> Result[Unit, String]`): the only side
  effects the agent can have
- **types**: refinements (`StepBudget = Int32 where self >= 1 and self <= 20`), records and unions
- **functions** with `effects [...]`, `requires` and `ensures` clauses, and a loop-free body

It makes three main claims:

1. **Decidability.** There are no loops and no recursion, so the call graph is a DAG.
2. **No ambient authority.** A function can use a capability only if it lists it in `effects`,
   directly or through any callee.
3. **Totality and fail-closed behaviour.** Everything returns `Result`, every branch writes to
   a hash-chained audit log, and a failed audit stops the episode.

## 2. Where things are

| Path | What it is |
| --- | --- |
| `specs/grammar/vectocheck_v0_2.ebnf` | v0.2 grammar. Incomplete: it has no productions for expressions, patterns, predicates, identifiers or strings. |
| `specs/proofs/FORMAL_DECIDABILITY_SPEC.md` | Prose statement of the invariants. Section 5 was added by this PR. |
| `specs/contracts/agent_harness.air` | The canonical two-function contract. |
| `verifiers/python/vectocheck_py/air_verifier.py` | Python static verifier, built on regexes and a top-level cursor. |
| `verifiers/rust/src/lib.rs` | Rust static verifier. Its README claims 1:1 parity with Python. |
| `runtimes/python/vectocheck_runtime/agent_harness.py` | Hand-written Python harness: vault (Markdown plus SQLite FTS5), hash-chained audit log, SSRF-checked LLM client. **It does not read `.air` files.** |
| `runtimes/python/vectocheck_runtime/lang/` | **New in this PR.** v0.3 draft reference implementation: lexer, parser, checker, interpreter and host bindings. |
| `docs/proposals/` | **New.** The v0.3 draft grammar, and a typed version of the canonical contract that runs. |
| `inspector/dashboard/` | Loopback dashboard. It verifies the `.air` file, then runs the hand-written runtime. |
| `tests/fixtures/invalid_vectors/` | Exploit vectors that both verifiers must reject. There were 5; this PR adds 7. |
| `tests/redteam/` | End-to-end tests, the property fuzzer, and the new differential fuzzer. |
| `ci/verify_all.sh` | Runs every check. CI runs the same checks in the three required workflows. |

## 3. Overall verdict

The ideas are good and the details of the threat model are well chosen: bool-is-int
confusion, dangling symlinks, FTS5 injection, DNS rebinding and fail-closed audit. But **the
central guarantee is not true of the code that runs**. The `.air` contract is checked and then
set aside. The runtime is a separate hand-written Python program that does different things.
The verifiers also scan text with regexes instead of parsing it, so they accept programs that
the grammar does not define. In short, the repository gives you a well-hardened Python agent
harness plus a document that resembles it, not a verified IR.

The fix is straightforward: make the contract the program. That means a real parser, a
checker over the AST, and an interpreter that runs `execute_step` from the `.air` file with
host-provided capabilities. This PR builds a working Python version of exactly that, so the
gap is now measurable.

## 4. Findings

Each finding has a severity and a status. Severity is High (breaks a headline guarantee),
Medium (weakens a guarantee or a claim is false), or Low. Status says whether this PR
**fixed** it or left it **open**.

### 4.1 Spec and design

1. **High, open by design (addressed by the reference implementation).** The verified
   contract is not what executes. `agent_harness.py` reimplements the harness by hand, and the
   two disagree:
   - The `.air` `dispatch_verified` calls `kb.list`, `kb.search`, `approve.mutation` and
     `kb.write(state.goal, state.goal)` on every tool call. The runtime dispatches by tool name.
   - `approve.mutation` receives `(tool_name, goal)` in `.air` but `(title, body)` in the runtime.
   - `llm.reason` receives `(goal, allowed_tools)` in `.air`, but the runtime sends a prompt
     that includes context chunks. That context is the main prompt-injection channel, and the
     spec does not model it.

   The dashboard shows "verified_module" next to results that come from code the verifier
   never saw.
2. **High, open.** The grammar is incomplete. `expr`, `predicate_expr`, `pattern`,
   `identifier`, `string_lit` and `type_ident` are never defined, and the `with` record update
   is not in the grammar. Without these, "the spec is the source of truth" cannot be enforced.
   `docs/proposals/vectocheck_v0_3_draft.ebnf` is one way to complete it.
3. **Medium, open.** The canonical contract does not type-check against itself. `TraceEvent`
   and the constructors `DeniedByHuman`, `Completed`, `Blocked` and `ToolExecuted` are never
   declared. Once `TraceEvent` is declared, the reference checker accepts it.
4. **Medium, open.** `?` defeats fail-closed auditing. In the canonical contract,
   `let wrote = kb.write(...) ?` returns `Err` without any audit event. The language has no way
   to state or check "every branch audits". The typed proposal uses explicit `match` instead,
   and the new host driver writes a `StepFailed` event for any failed step.
5. **Medium, open.** The "O(1) per step" claim is false. A DAG of 64 functions that each call
   the next one twice gives a call tree of about 2^63 calls. That terminates, but it is not
   tractable. The reference checker adds a worst-case call-tree bound
   (`E_CALL_TREE_TOO_LARGE`, limit 4,096).
6. **Low, open.** The proof document says that on `Ok` the runtime proves
   `allowed_tools` is immutable. The canonical `ensures` clauses do not state that, and
   `dispatch_verified`'s clause only checks `step`. The typed proposal states all three
   postconditions on every function.

### 4.2 Static verifiers (v0.2)

7. **High, fixed (both verifiers).** Whitespace around `.` hid capability calls. `kb .write("a","b")`
   inside `effects []` passed both verifiers. Vector: `dotted_whitespace_cap.air`.
8. **High, fixed (Rust).** The Rust verifier found functions by searching for `"\nfn "`. An
   indented function, or `fn` followed by a tab, was never parsed, so its capability calls
   were never checked. Vector: `indented_fn_smuggle.air`.
9. **High, fixed (both).** `requires` and `ensures` were never scanned. A capability call or a
   recursive call inside a contract passed, and the runtime evaluates contracts. There is a
   new error code, `E_EFFECT_IN_CONTRACT`. Vectors: `contract_effect_smuggle.air` and
   `contract_recursion.air`.
10. **High, fixed.** Parity between the verifiers was not real. A new seeded differential
    fuzzer (`tests/redteam/fuzz/differential_fuzzer.py`) found **140 accept/reject mismatches
    in 600 mutations on `main`**, and **0 in 4,500 on this branch** across 4 seeds. Rust was
    missing `E_UNDECLARED_CAP_CALL`, `E_UNEXPECTED_TOPLEVEL_TOKEN`, `E_DUPLICATE_PARAM`,
    `E_DUPLICATE_EFFECT`, `E_DUPLICATE_TYPE`, `E_FN_NAME_SHADOWING` and the check for `let`
    away from the start of a line. The two verifiers also disagreed on Unicode identifiers.
    Code outside strings and comments must now be printable ASCII (`E_NON_ASCII_CODE`). The
    fuzzer now runs in `ci/verify_all.sh` and in `ci-verify`.
11. **High, open (structural).** Both regex verifiers still accept programs that have no
    defined meaning:
    - calls to unknown functions, such as `system("rm -rf /")` or `fold(...)`
    - method-call syntax, such as `state.helper()`, which also hides a call-graph edge
    - calls into undeclared namespaces through a local, as in `let net = x; net.fetch(...)`
    - bodies that are pure garbage, such as `@@@ ###`
    - unknown types
    - bodies that return the wrong type

    If an interpreter ever gives meaning to any of these, for example a higher-order `fold`
    builtin, recursion and loops come back. This cannot be patched with more regexes. The
    verifiers need to be built on a real parser. The reference checker rejects every one of these.

### 4.3 Runtime

12. **High, fixed.** There was an SSRF bypass to cloud metadata in the default configuration.
    `http://0xa9fea9fe/` and `http://0251.0376.0251.0376/` both mean 169.254.169.254.
    `ipaddress` rejects these spellings, so they were treated as hostnames, and DNS was not
    resolved in the default configuration. glibc resolves them to the metadata address. Now
    every legacy IPv4 spelling is refused, and DNS is always resolved at call time.
    *Still open:* the address is resolved once by the check and again by `urllib`, so DNS
    rebinding between the two is possible. The fix is to connect to the vetted IP.
13. **Medium, open.** The audit log can be truncated or forged. Deleting the tail of the
    `.jsonl` file leaves a valid chain, and an attacker who can write the file can rebuild the
    whole chain from scratch. Both were verified. Fixes: pin the head hash (or sequence
    number) outside the file, or use an HMAC with a key the agent cannot read.
14. **Medium, open.** The runtime breaks invariant 4 (totality) and invariant 5 (every branch
    audits):
    - `require` and `ensure` raise `ContractViolation` with no audit event. A test asserts this
      behaviour, so changing it is a decision for the owner.
    - A host capability that raises an exception, such as an `OSError` from `kb_list`,
      escapes `execute_step`.
    - `InvalidFinalAnswerType` and `InvalidAgentAction` return `Err` without an audit event.

    The reference interpreter turns all of these into `Err`.
15. **Low, open.** `LocalKnowledgeBase` leaks SQLite connections. `with sqlite3.connect(...)`
    commits but does not close the connection, which produces `ResourceWarning`s in tests.
16. **Low, open.** The property fuzzer is weaker than its description. The ".air mutation"
    half applies 5 fixed mutations, 50 times each, so it covers 5 distinct `.air` probes, not
    1,000.

## 5. What this PR builds: the v0.3 draft reference implementation

The code is in `runtimes/python/vectocheck_runtime/lang/`, about 1,800 lines with zero
dependencies. Tests are in `runtimes/python/tests/test_air_lang.py` (19 tests).

- **Lexer.** Every byte belongs to exactly one token, comment or whitespace run. It enforces
  the ASCII code surface, single-line strings, the forbidden keywords and the 256 KiB limit.
- **Parser.** Recursive descent with a nesting limit. It does not depend on newlines.
- **Checker (on the AST).** It checks:
  - every name and callee resolves to a local, a fn, a declared capability, a constructor or
    one of 8 pure builtins
  - no method calls, and no functions or capabilities used as values
  - effects declared for every capability call, plus transitive effects across the DAG
  - pure contracts and refinements
  - exhaustive `match`, and every path ends in `return` (no unreachable code)
  - every type exists, and arities match
  - the worst-case call tree stays within the bound
- **Interpreter.** `Interpreter.call()` never raises. Contract violations, type violations,
  Int32 overflow, fuel exhaustion, host exceptions and badly shaped host results all become
  `Err`. It also checks at run time:
  - every argument, return value and capability result against its declared type, including
    refinements (`StepBudget`)
  - that each capability is in the current frame's `effects`
- **Host.** `make_harness_bindings()` connects the existing hardened vault, audit log and
  reasoner to the contract's capabilities. `run_air_episode()` runs `execute_step` from the
  `.air` file for at most 20 transitions and writes a `StepFailed` event for any failed step.
- **Demo contract.** `docs/proposals/agent_harness_typed.air` runs end to end: search, then
  approved write, then final answer. Its audit chain is valid, a prompt-injected `shell.exec`
  is blocked and audited, human denial and tool errors are audited, and the step budget holds.

Not done yet:

- static typing of expressions (types are checked at run time instead)
- a Rust port
- making this checker the CI gate in place of the regex verifiers
- moving the dashboard onto the interpreter

## 6. Recommended next steps, in order

1. **Adopt the v0.3 grammar** (or a revision of it) into `specs/`, and declare `TraceEvent` in
   the canonical contract.
2. **Port the AST checker to Rust** with no dependencies, then replace both regex verifiers
   with it. Keep the differential fuzzer, pointed at the two AST checkers. Because both would
   implement one grammar, parity holds by construction.
3. **Run contracts, do not transliterate them.** Move the dashboard and red-team suite onto
   `run_air_episode`, then retire the hand-written `execute_step` or demote it to a test oracle.
4. **Anchor the audit log** (finding 13), and make the runtime total (finding 14).
5. **Add static expression typing.** It is a small step, since the type system has no
   polymorphism beyond the built-in generics.
6. **Model the prompt-injection surface in the spec.** Context chunks flow from tool output
   into `llm.reason`. That is the real threat path, and the contract should make it explicit.

## 7. What an independent reviewer should check

- **The bypass claims.** Run `git stash` or check out `3b64d11`, then run both verifiers on
  each new vector. On `main`, `dotted_whitespace_cap`, `contract_*` and the others are accepted.
  Then run the differential fuzzer against the old binaries:
  `python3 tests/redteam/fuzz/differential_fuzzer.py <old vectocheck-check> 600`.
- **Whether the parity fixes over-reject.** Do the verifiers now reject anything legitimate?
  In particular, check the ASCII-only rule and that contracts may still use `len(...)` and
  `contains(...)`.
- **Holes in the reference checker.** It is new code. Fuzz it, and look in particular at:
  - scoping in nested `match` arms
  - `?` inside arguments to nested calls
  - the exhaustiveness rules (they are deliberately conservative)
  - whether the call-tree bound counts `?` paths correctly (it counts call sites, so it is an
    upper bound)
- **Whether the interpreter's dynamic effect check is truly unreachable** after static checking.
- **The SSRF fix.** Look at IPv6 zone IDs, trailing dots, and IDNA hostnames.
- **The design-level claims in Section 4.1.** Are they fair? In particular, is "the runtime
  should interpret the contract" the right direction, or should the `.air` file be compiled
  into the Python harness instead?

## 8. How to reproduce

```bash
ci/verify_all.sh                                      # everything; all green on this branch
cd runtimes/python && python3 -m unittest tests.test_air_lang -v
PYTHONPATH=verifiers/python python3 tests/redteam/fuzz/differential_fuzzer.py \
    verifiers/rust/target/debug/vectocheck-check 1500 1
```
