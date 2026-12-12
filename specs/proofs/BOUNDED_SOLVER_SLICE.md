# Offline bounded solver, first slice
The checker operates on statically accepted, capability-free functions over the
documented subset. It observes the target's root postcondition during ordinary
interpreter replay. No gateway, CLI, policy loading, or language grammar changes.

Supported expressions include direct Int32 comparisons, Boolean composition,
literal string facts, scalar record fields, constructor equality and unary minus
on integer literals accepted by the AIR lexer. Unsupported
evaluation, budget exhaustion and unknown input eligibility are inconclusive.
Option, List and Map inputs, including record fields, remain opaque to the
proof model. Their empty values can be used as concrete replay inputs only;
proofs depending on their contents stay inconclusive.
No proof of runtime fuel or depth is implied. Type refinements, arithmetic
expressions and helper calls are outside this slice. Pattern matching is
limited to the named enum block arms described below.

Each eligible path partitions control flow with guards. Integer comparisons are
encoded as x−y≤c with explicit Int32 domains; a negative cycle proves a
conjunction inconsistent. The solver uses exact Python integer arithmetic.
Strings are proved inconsistent only by exact literal contradictions, as
described under shipping-label checks. Candidate string search is not a
proof of inconsistency. Every checked return evaluates before binding result.

Verified requires coverage and contradiction of every eligible path's negated
postcondition. If the eligible domain is proved empty, the result is identified
as vacuous. Refuted requires concrete inputs and a false target-root
postcondition during interpreter replay; the interpreter return text is never
used as evidence. Unresolved proof paths stay Inconclusive.

Run the reference acceptance tests from the repository root:

    PYTHONPATH=tools/vectocheck python -m unittest discover -s tools/vectocheck/tests -p test_solver.py -v

The checker is a Python-only review slice. It does not turn the prior gateway
benchmark into a passing result or claim Python/Rust proof parity.

## Standalone certificate checker (D-01 prototype)

The Python module `vectocheck.proof_certificate` checks a hand-authored map
of proof hints against AIR source, without asking the solver to search again.
It uses the existing AIR parser and static checker. Each key identifies a
checker-derived route, return statement, and zero-based postcondition index.
A hint can split on a source comparison, show why the branch doesn't apply,
show that the postcondition holds, or cite a contradictory set of bounds.
Bounds come from AIR, not from the hint. Both sides of a split must close.
For example, a delivery quote that only qualifies at a fee of 500 or more can
be checked against the eligibility and fee checks in the original source.

The prototype supports direct Int32 comparisons and Boolean expressions,
Int32/Bool fields on record inputs, result construction with Ok/Err, and
equality over the supported values, including literal strings. A true
integer equality can supply either of its two directed bounds. Standalone
disequality splits, implicit Int32-bound citations, numeric arithmetic beyond
unary minus on integer literals, payload union construction, refinements, and
pattern matching beyond the named enum block arms below are outside this slice. A branch with no
returns can be collapsed only if both arms are checked as supported
continuations with block-local bindings. A conservatively declined proof
may still be within the existing solver's wider coverage.

`Certified` means the supplied evidence closed all obligations under the
stated semantics for eligible inputs. It does not prove that the eligible
domain is nonempty, and does not certify interpreter fuel/depth limits.
`Rejected` means the submitted proof is incomplete or invalid, not that
a counterexample was found. `Inconclusive` means the checker could not
finish within its supported fragment or limits. There is no fallback
to the solver's verdict in this API. Its work budget covers obligation
generation and proof validation; source length, nesting, and the number of
branch decisions in an individual route have separate hard caps. It consumes in-process Python data, not a serialized certificate
format. No solver-generated certificates, CLI, Rust, or policy deployment
are included in this prototype.

Run the delivery example and proof acceptance checks:

    PYTHONPATH=tools/vectocheck python -m unittest discover -s tools/vectocheck/tests -p test_proof_certificate.py -v

## Named delivery tiers (D-02 first slice)

The offline solver and certificate checker can partition on one declared
nullary union input (a direct parameter or a record field), with one to eight
variants. They enumerate the variants from AIR's type declaration, not from
the branches in the function. They bind the same variant in the entry
checks, function body, and postconditions. A matching statement must use
explicit nullary constructors and block arms. Wildcards, match expressions
as values, payload variants, and multiple enum inputs are outside this slice.
The same work budget applies to all partitions combined.

For an enum input the certificate is a map from every declared variant name
to that variant's existing route/return/clause proof map. Source addresses
inside a block arm use the match statement position, then `"arm"`, the
zero-based arm index, and the statement index. Atom references only resolve
inside their own variant's map. Without an enum input, the existing proof
map format is unchanged. The math and proof hint vocabulary are unchanged.
This remains an offline Python prototype; gateway behavior is unchanged.

The acceptance test uses Standard and Express delivery quotes. A fee of
800 qualifies for Standard but not Express. An Express rule allowing 1499
breaks its 1500 promise and supplies an interpreter-replayed counterexample.
The independent checker rejects evidence that omits a tier.

    PYTHONPATH=tools/vectocheck python -m unittest discover -s tools/vectocheck/tests -p test_tier_verification.py -v

## Shipping-label checks (D-03)

The offline Python solver and certificate checker use AIR's existing
`starts_with`, `ends_with`, `contains`, and string equality with a literal
(the three calls take the symbolic string first). No language or runtime
semantics changed. The syntax and eligibility rules for proof results remain
those above.

`Close("str_conflict", (ref1, ref2))` requires two active string atoms on
the same input field. It checks the small, shared set of exact literal
implications without using the solver's witness search. For instance, a label
starting with `"cold-"` necessarily contains `"cold"`, but containing
`"cold"` does not imply that the label starts with `"cold-"`. An exact
literal can be evaluated against another predicate; incompatible prefixes or
suffixes can close a branch on their own. Prefix and suffix can overlap:
`"aba"` starts with `"ab"` and ends with `"ba"`.

The solver's bounded string candidates can produce a replayable counterexample.
Failure to find a candidate is not proof. Symbolic needles, string transformations,
and string-length arithmetic are outside this slice.

    PYTHONPATH=tools/vectocheck python -m unittest discover -s tools/vectocheck/tests -p test_label_verification.py -v

### Checked Int32 arithmetic in offline proof hints

The independent checker supports adding or subtracting literals from one
Int32 value, and checked literal-only addition and subtraction. For each
evaluated operation it derives any tighter Int32 endpoint from the source.
The proof-map key is `(route, expression_address, "lo" | "hi")`; proof
hints can cite the bound at the expression address extended with that
endpoint. The opposite endpoint can follow from the input's Int32 type.
Each intermediate operation is checked even when later offsets cancel.
A bound can use only assumptions that hold at its evaluation point,
including sequential clauses and short-circuit conditions. This support
does not modify the AIR language, runtime, CLI, or gateway.

### Experimental Rust kernel

The test-only Rust integer kernel checks whether a set of constraints of
the form `left - right <= limit` can hold for Int32 inputs. Slot zero is
the constant zero. It uses signed 64-bit edge bounds and exact wider sums,
enforces a bounded work budget, and returns Inconclusive on exhaustion.
Its small-grid tests compare satisfiability and returned models against
direct enumeration. This is not yet an AIR verifier: AST translation,
path coverage, counterexample replay, and Python/Rust AIR verdict parity
are not wired through this kernel.

The test-only adapter now uses the existing Rust parser and static
checker for a narrow AIR subset: one pure straight-line function,
Int32 parameters, Result[Int32, String] output, simple numeric clauses,
lets, and a final Ok return. A proven and eligible fee or debit rule
can return Verified. Unsupported features, an unproved bound, and
possible counterexamples without interpreter replay return Inconclusive.
No production entry point calls the adapter.

In that test-only adapter, a candidate failure now becomes Refuted only
after the Int32 values satisfy the normalized constraints and an offline
interpreter run records the same failed outermost postcondition. The
interpreter observation is compiled only for tests; an arithmetic fault
or rejected input is not treated as a failed postcondition.

The test-only Rust report distinguishes a witnessed eligible input, a
proved-empty input set, and unknown eligibility. A proved-empty entry
can be Verified without executing the body, but only after previously
evaluated preconditions establish the contradiction. A later false
precondition cannot cover up an earlier expression that might overflow.

### Reproducible straight-line parity check (D-05e)

From the repository root, with Python and Cargo available:

    PYTHONPATH=tools/vectocheck:verifiers/python:runtimes/python python ci/check_solver_parity.py

Both engines read the same small set of synthetic fee fixtures. Check the verdict,
input eligibility and failed clause against fixed expected results. For a
refutation, the Rust test replays its witness in Rust and the runner replays
that witness in Python; the engines need not pick the same valid witness.
The fixtures cover the supported straight-line subset only. This uses
a Rust test target, changes no public interface, and invokes no live tools.

### Ordered conditions in the Rust test adapter (D-05f)

The adapter now checks selected Boolean compositions of integer comparisons.
The right operand of `and` is checked only where the left operand is true;
for `or`, only where it is false. An impossible guard must be proved impossible
before skipping that operand. Every check uses the original shared work budget.
Negation can reverse a single integer bound; a disjunction that cannot be
represented by one conjunction remains inconclusive. Boolean parameters and
statement branches remain outside this slice.

### Scalar statement branching (D-05g)

The test adapter follows representable integer-guarded `if` statements,
including nested returns and fallthrough within a shared work budget. An
arm is skipped only when its guard is proved impossible. On fallthrough
the arm's bindings go out of scope but its input constraints still hold.
Both arms must be covered for a proof. A real replayed failed clause can
refute the rule even if a different arm remains inconclusive. Unsupported
guards, budget exhaustion and missing supported returns do not certify.

### Interpreter boundary observations (D-05h)

The shared runner also exercises explicit numeric boundary points in the
ordinary Python interpreter, independently of either solver's witness
selection. For the ordered fee requirement, 99 returns 100, 100 is rejected,
and Int32 MAX is rejected before adding. Reversing the conditions makes MAX
fault instead. The nested fee continuation checks that inner bindings are
discarded while input constraints are kept. A failed promise is confirmed
by the interpreter's actual root event. These points are regression checks,
not a proof that all inputs behave this way.

### Ordered alternatives in statement conditions (D-05i)

A scalar statement guard can now split into mutually exclusive reachable
alternatives, including integer disequality and short-circuit disjunction.
When a bound is false, the path retains all earlier bounds in that same
conjunction. The right operand is explored only under the left outcomes
that reach it. A condition with more than 64 retained routes, or an unknown
route from unsupported syntax, arithmetic or budget, cannot yield a proof.
A concrete failure on a covered route remains decisive after replay.
Preconditions and postconditions still use the narrower representation.

### Ordered alternatives in postconditions (D-05j)

At a return, each promise splits into passing, failing and unresolved
alternatives. Passing alternatives constrain the next promise on that route
only. A failing alternative requires an input rechecked against the current
bounds and replayed to the matching root clause. An unresolved alternative
prevents a proof but does not rule out a replayed failure on a sibling.
The route budget applies across the whole function; preconditions remain
in the earlier, narrower fragment.

### Ordered alternatives in preconditions (D-05k)

The test adapter uses the same route partitions for entry, branches and
promises. A false requirement ends its own route without evaluating the
later requirements. It reports proved-empty only if all routes are ruled
out and none remain uncertain. A feasible admitted route must pass a model
recheck; it can establish witnessed entry without proving the unresolved
siblings. A real replayed failure on such a route remains decisive.

### Boolean inputs in the scalar adapter (D-05l)

A Boolean parameter occupies a separate, exactly 0-or-1 bounded slot.
The adapter recognizes the parameter or a local alias as a condition and
supports equality and disequality between Boolean values. It does not
coerce Boolean inputs to integers in expressions or replay. The interpreter
and shared test runner receive actual typed Boolean values. This slice
keeps the Int32 result type and does not model computed Boolean locals.

### One-level record inputs in the Rust adapter (D-05m)

A named record parameter with up to eight Int32/Bool fields gets a separate
slot per field in declared order, with up to 32 scalar slots across inputs.
Projection uses the named field in that parameter's record, including through
a local alias. Typed witness reconstruction uses the same declared layout
without relying on sorted runtime field order. Nested shapes, record returns
and record-wide equality remain outside this slice.

### Offline v0.7 policy verifier and proof bundles

Building on this slice, `v0.7.0` adds usable offline verification and
gateway proof-required activation while leaving every Slice-1 check (`check`,
`solve`, `check_cycle`, and the 50-case `solver_parity` baseline) intact.
See [docs/POLICY_VERIFIER.md](../../docs/POLICY_VERIFIER.md) for the full
specification and acceptance evidence:

* **Bounded AIR extension:** Both Python (`vectocheck.policy_verifier` /
  `vectocheck.proof_bundle`) and Rust (`vectocheck_validator::verify_policy`)
  extend the shared solver kernel across one-level `Record` types with `Union`
  and `Option[Int32 | Bool | Enum]` fields, finite `MatchExpr` conditions in
  postconditions, and affirmative replayed `Ok(...)` entry witnesses
  (`activation_eligible`).
* **Independent `vectocheck-proof/1` checking:** Proof bundles are checked
  against exact source bytes, SHA-256, `entry`, `engine_version`, `scope`,
  every re-derived AST obligation, and real AIR interpreter replay without
  trusting the prover (`Int32ReturnProof::try_prove_non_vacuous` provides the
  corresponding non-vacuous Rust check).
* **Offline & gateway entry points:** `vectocheck prove`, `vectocheck-check
  --prove`, `vectocheck gateway prove`, `proof_required` startup verification,
  and fail-closed `POST /admin/reload`.
