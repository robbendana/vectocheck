# VectoCheck v0.4 — Formal Protocol & Decidability Specification

Normative together with `specs/grammar/vectocheck_v0_3.ebnf`. The canonical program is `specs/contracts/agent_harness.air`.

## 1. Architectural Purpose
`VectoCheck` (`.air`) is a **non-Turing-complete, capability-gated language** for agent harnesses. The model's output is treated as untrusted input: it can only select among actions that the contract dispatches, with the capabilities the contract declares, inside pre/post-condition barriers.

v0.3 changes what the contract *is*. In v0.2 the `.air` file was checked and then set aside while a hand-written Python function did the work, so the verified text and the executed code could differ. In v0.3 **the verified AST is the program**: the runtime interprets it. A contract that does not verify, or that declares a capability the host cannot supply, runs nothing.

## 2. One front end
A module is valid only if the entire file parses under the grammar (lexer, then recursive-descent parser) and the resulting AST passes the static rules. No rule is evaluated on source text. The Python verifier, the Rust verifier and the runtime therefore agree on what the program is, and CI holds the two verifiers to the **same error code** on every exploit vector and on tens of thousands of fuzzed mutations (`tests/redteam/fuzz/differential_fuzzer.py`).

## 3. Decidability & Termination
Every valid module $M = (C, T, F)$ satisfies:
1. **No iteration constructs.** The grammar has none, and the words `while`, `for`, `loop`, `goto`, `eval`, `exec` are rejected by the lexer (`E_TURING_LOOP_FORBIDDEN`).
2. **Acyclic call graph.** $G = (F, E)$ with $(u, v) \in E$ iff a call to $v$ appears in the body of $u$. Because callees are syntactically restricted to module functions, declared capabilities, constructors and builtins (grammar rule 4), and functions and capabilities are never values (rule 5), $E$ is exactly the set of calls that can happen. $G$ must have no cycle (`E_DIRECT_RECURSION_FORBIDDEN`, `E_MUTUAL_RECURSION_FORBIDDEN`). Contracts and refinements cannot add edges (rule 8).
3. **Bounded call tree.** Acyclic is not the same as small: 14 functions that each call the next twice make $2^{13}$ calls. Let $w(f) = \sum_{\text{call sites in } f} (1 + w(\text{callee}))$, with $w = 0$ for capabilities, counting every syntactic call site. The verifier requires $w(f) \le 4096$ for all $f$ (`E_CALL_TREE_TOO_LARGE`).
4. **Bounded iteration (v0.4).** `map`, `filter`, `all` and `any` iterate over a list value, and a list holds at most 1,024 items. They are special forms, not functions: the `x => body` part is grammar, never a value, so the language stays first-order. A body may not call a capability or an effectful function (`E_EFFECT_IN_LIST_OP`) or use `?` (`E_TRY_IN_LIST_OP`), so effects still happen only at syntactic call sites the effect analysis sees. A pure function called inside $k$ nested bodies counts $1024^k$ times in $w(f)$, so the call-tree bound of item 3 still holds for every possible input.
5. **Bounded syntax.** Source is at most 262,144 bytes, at most 64 functions, nesting depth at most 64 (`E_NESTING_TOO_DEEP`), integer literals within Int32.

Each function body is a finite loop-free tree, so one evaluation of an entry function performs at most a number of AST steps bounded by the source size times $(1 + w)$. This replaces the v0.2 claim of "$O(1)$", which the call-tree counterexample showed to be false. The interpreter additionally meters every evaluation step, structural comparison and type check against a fuel budget and returns `Err` when it runs out, so values whose size is not bounded by the source (lists and strings returned by capabilities) cannot stall it either. Lists are capped at 1,024 items and strings at 262,144 characters. Recursion is bounded too: at most 256 nested function calls, blocks, statements, expressions, type checks and structural-equality steps may be open at once (`MAX_EVAL_DEPTH`); beyond that the call returns `Err("RuntimeFault: evaluation too deep")`. Fuel, the depth bound and every `Err` text are part of the runtime semantics: the Python interpreter and the Rust/WebAssembly engine charge one unit of fuel at the same points and must agree on every result (`tests/redteam/fuzz/runtime_differential_fuzzer.py`).

**Fuel costs (v0.4, normative for every interpreter).** Each expression evaluation, statement, function call, type-conformance node and structural-equality node costs 1, as in v0.3. In addition: a list op costs 1 per item before that item's body is evaluated (all/any stop early, so later items cost nothing); `split`, `words` and `words_plain` cost 1 per item of the result, charged after it is built; `json_parse` costs 1 per Json node produced, charged only when parsing succeeds; `json_path` costs 1 per path segment; Json conformance costs 1 per Json node visited. A record literal's construction is checked like a `with` result. A reference to a v0.4.1 constant costs what evaluating its literal costs at that point (1 for the name, then 1 per literal node), every time it is used.

The host drives at most `StepBudget` ($\le 20$) transitions per episode.

## 4. Zero Ambient Authority & Effect Soundness
- **Declared capabilities.** Every side effect is a `cap` with a `Result` return type (`E_UNSAFE_CAP_RETURN`). The interpreter binds exactly the declared capabilities; an undeclared one is not reachable even if the host has it.
- **Local effects.** $u$ may call capability $c$ only if $c \in \text{effects}(u)$ (`E_AMBIENT_AUTHORITY_VIOLATION`). A dotted callee is a capability path however it is spaced or commented, and whatever its length; an undeclared path is `E_UNDECLARED_CAP_CALL`.
- **Transitive effects.** For every call edge $(u, v)$: $\text{effects}(v) \subseteq \text{effects}(u)$ (`E_TRANSITIVE_EFFECT_ESCALATION`).
- **Total builtins.** Every builtin is a fixed-arity, first-order function that terminates in time linear in its arguments and never touches the host. The v0.3.1 builtins that can fail (`parse_int`, `div`, `mod`) return `Result[Int32, String]` instead of faulting, so a bad number or a zero divisor is a value the program must handle (`?` or `match`; dropping it is `E_DISCARDED_RESULT`). `lower`, `upper` and `trim` act on ASCII only, so a contract's behaviour does not depend on a Unicode table version.
- **v0.4.1 constants.** `const NAME: Type = literal` is data only: the checker accepts nothing but literals of the declared type (`E_BAD_CONST`), so a constant can hold no call, no capability and no reference to another name. Using one adds no effect and no edge to the call graph.
- **v0.4 builtins.** `split`, `words`, `index_of`, `replace` and every `json_*` reader are total and linear in their input. `words` is ASCII-only for the same reason as `lower`. `json_parse` is the only one that can fail, and it returns `Result[Json, String]`. Json readers never fault on a missing member or a wrong kind: they return `JNull`, `None` or `[]`, so a rule like "if the call input has an attendee list, always ask" is one total expression.
- **No laundering.** Capabilities, functions, builtins and capability namespaces cannot be bound, passed or returned (`E_HIGHER_ORDER_ALIAS_FORBIDDEN`); locals cannot take a capability namespace's name (`E_CAP_NAMESPACE_SHADOWING`); values have no methods (`E_INVALID_CALLEE`).

## 5. Contract Barrier Semantics
- `requires` clauses are evaluated before the body, after the arguments are checked against their declared types (including refinements). A false clause returns `Err("RequiresViolated: …")`.
- `ensures` clauses are evaluated on the value of every `return`, with `result` bound to it. A false clause returns `Err("EnsuresViolated: …")`. Effects already performed by the body are not undone; the canonical contract therefore audits before it acts (section 7).
- Contracts and refinement predicates are pure: builtins and constructors only, no `?` (`E_EFFECT_IN_CONTRACT`, `E_TRY_IN_CONTRACT`).
- A violated contract is an `Err` value. Nothing is raised across the harness boundary (v0.2 raised `ContractViolation`).

The canonical contract's postconditions on `Ok(next)` are: `next.step == state.step + 1`, `next.max_steps == state.max_steps`, `next.allowed_tools == state.allowed_tools`, `next.goal == state.goal`.

## 6. Dynamic typing at the boundary
v0.3 does not type-check expressions statically. Instead every value is checked against its declared type where it crosses a boundary: function arguments and results, capability arguments and results, record construction and `with` updates. `Bool` is never accepted as `Int32`. Arithmetic is checked Int32. Any mismatch, overflow, missing field or host exception becomes `Err("RuntimeFault: …")` or `Err("Host…(cap): …")`. Static expression typing is future work; its absence costs earlier error reporting, not safety.

## 7. Fail-closed auditing
- **No dropped results** (`E_DISCARDED_RESULT`): a call whose result is not bound, returned or matched must be followed by `?`. In v0.2 `audit.log(event)` without `?` verified and silently ignored a failed audit write.
- **Write-ahead.** The canonical contract records `WriteApproved(step, title, sha256(body))` before it calls `kb.write`, so there is no window in which a write has happened and the log does not say so, and the log commits to the exact content.
- **Host rule.** A contract may return `Err` through `?` without logging. The host therefore appends a `StepFailed` event for every failed step and `BudgetExhausted` when an episode runs out of steps. If any audit append fails, the step's result is `Err("AuditFailure…")` and the episode ends.
- **Tamper evidence.** The audit log is a hash chain with sequence numbers. With an HMAC key (which the agent never holds) it cannot be rebuilt by someone who can only write the file. A head anchor file records the event count and last hash, so truncating, emptying or deleting the log is detected. Rolling back the log and its anchor together to an older genuine pair is detectable only against a head stored outside the agent's reach; the log exposes `on_head` and `expected_head` for that.

## 8. What v0.3 does not claim
- It does not make the model's choices good. It bounds what any choice can do.
- It does not sandbox the host. Capability implementations (vault, network client, approval prompt) are ordinary Python and are part of the trusted base.
- The Rust crate verifies; it does not execute. Only the Python runtime interprets contracts.
- Approval is whatever the host's `approve.mutation` implements. The bundled dashboard asks once per run, not once per write.
