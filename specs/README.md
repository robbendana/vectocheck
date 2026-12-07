# VectoCheck Specification (v0.3)

`specs/` is the source of truth for the language. Code is subordinate to it.

## Contents
- `grammar/vectocheck_v0_3.ebnf` — normative grammar, lexical rules and the ten static rules with their error codes.
- `proofs/FORMAL_DECIDABILITY_SPEC.md` — termination bound, effect soundness, contract semantics, fail-closed auditing, and what v0.3 does not claim.
- `contracts/agent_harness.air` — the canonical harness. It is the program the runtime interprets: `advance` (pure), `dispatch_verified` (tools, approval, write-ahead audit), `execute_step` (entry point).
- `../tests/fixtures/invalid_vectors/` — exploit fixtures both verifiers must reject, each with its expected error code in `EXPECTED.tsv`.
- `../tests/fixtures/valid_vectors/` — fixtures both verifiers must accept.
