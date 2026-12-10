# Offline bounded solver, first slice
The checker operates on statically accepted, capability-free functions over the
documented subset. It observes the target's root postcondition during ordinary
interpreter replay. No gateway, CLI, policy loading, or language grammar changes.

Supported expressions include direct Int32 comparisons, Boolean composition,
literal string facts, scalar record fields and constructor equality. Unsupported
evaluation, budget exhaustion and unknown input eligibility are inconclusive.
No proof of runtime fuel or depth is implied. Type refinements, arithmetic
expressions, helper calls and pattern matching are outside this slice.

Each eligible path partitions control flow with guards. Integer comparisons are
encoded as x−y≤c with explicit Int32 domains; a negative cycle proves a
conjunction inconsistent. The solver uses exact Python integer arithmetic.
Strings are proved inconsistent only by literal contradiction or by positive
containment implying a forbidden substring. Candidate string search is not a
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
