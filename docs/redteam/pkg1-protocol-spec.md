# Red-Team Audit Report — Package 1 (`vectocheck-zip1-protocol-spec`, Rewritten v0.2.0)

## Pass 1: Baseline Decidability & Halting Audit
- **Vulnerability 1.1 (Mutual Recursion Bypassing Loop Ban):** Banning `while`/`for` keywords alone still allowed `fn ping` -> `fn pong` -> `fn ping`, quietly re-introducing Turing-completeness and non-termination.
- **Fix Applied:** Rewrote Section 2 of `FORMAL_DECIDABILITY_SPEC.md` and `agent_harness.air` to require a strict Directed Acyclic Graph (DAG) across all module functions, plus golden rejection fixture `spec/invalid_vectors/mutual_recursion.air`.
- **Vulnerability 1.2 (Negative Step Counter Underflow):** Original `requires state.step < state.max_steps` allowed `state.step = -1000000`, giving an attacker a million iterations inside a 20-step budget.
- **Fix Applied:** Added lower-bound precondition `requires state.step >= 0 and state.step < state.max_steps` and budget-immutability postcondition `next.max_steps == state.max_steps`.

## Pass 2: Adversarial Capability & Grammar Smuggling
- **Vulnerability 2.1 (Helper Function Effect Laundering):** Original spec left `dispatch_verified` undefined or unchecked, creating a loophole where an unprivileged caller could invoke an effectful helper without listing those capabilities in its own `effects [...]`.
- **Fix Applied:** Explicitly defined `dispatch_verified` in `spec/agent_harness.air` and formalized **Transitive Effect Soundness** (`effects(callee) <= effects(caller)`), paired with golden vector `spec/invalid_vectors/transitive_escalation.air`.
- **Vulnerability 2.2 (Multiline String / Comment Keyword Spoofing):** Unclosed block comments `/*` or raw newlines in string literals could desynchronize line-based security scanners.
- **Fix Applied:** Restricted string literals to single-line escaped strings in the EBNF grammar and added `spec/invalid_vectors/unterminated_string.air`.

## Pass 3: Mutation & Total-Error Boundary Audit
- **Vulnerability 3.1 (Unchecked Host Exceptions on Capability Calls):** Capabilities returning bare primitives (`Bool` or `String`) instead of `Result[T, E]` could throw uncaught runtime exceptions that bypass `audit.log`.
- **Fix Applied:** Restricted `cap_decl` and `fn_decl` return grammar in `vectocheck_v0_2.ebnf` strictly to `result_type = "Result" "[" type_expr "," type_expr "]"`.
