---
name: vectocheck-harden
description: Find and close the gaps in a VectoCheck contract that already verifies. Use when a contract exists, when verify reports completeness under 100%, or before code is built on a contract.
---

# Harden an existing contract

A contract that verifies can still be loose: its examples may pass on a wrong version of it. This
playbook makes the examples pin it down. Pass the project the way your connector takes it: a folder path with the local plugin, or the three texts (`contract`, `manifest`, `examples`) with the hosted connector.

1. Call `vectocheck_verify`. If it is not verified, fix that first (see the build playbook).
2. Call `vectocheck_mutate`. For each survivor, read the changed line and write the example that tells
   the real contract from the mutant: usually the exact boundary value, the other side of an `and` or
   `or`, or the verdict the mutant swaps in. Add it to `examples.json` with a plain-English `says`.
3. For each vacuous rule, either make the rule say more or add an example that gets near its edge. A
   rule nothing can break proves nothing.
4. Use a `table` (one row per case) or a `property` (`for_each` over values) when many inputs share an
   outcome, instead of copies.
5. If rules decide over a real list, run `vectocheck_corpus` on the whole list with `expect` set to the
   outcome the person wants, and turn each surprise into an example and a contract fix.
6. Verify again. Repeat until completeness is 100%, or tell the person which survivors don't matter and
   why. Never weaken or delete an example to raise the score.
7. Show the person what changed with `vectocheck_explain`, ask the `vectocheck_confirm` questions about
   it, record their answers, then file `vectocheck_report`.

## Done

If the person brings existing code, or just says to use VectoCheck on their project, start with vectocheck_scan: it finds the part VectoCheck can protect, and the person never decides whether it fits. For a described change, start with vectocheck_triage: describe the change in a sentence and it picks the level, so the person never has to. Tell the person its one-line answer. SKIP: just build it. LIGHT: steps 1, 2 (for the key rules) and 4. FULL: everything below.
Done (full level) means all of these, in order:
1. vectocheck_verify says verified (contract, manifest, every example, every branch reached)
2. completeness is 100%: no mutant survives and no rule is vacuous, or you told the person which remaining gaps don't matter and why
3. if a rule decides over a real list (tool names, product codes, statuses, categories, commands), vectocheck_corpus ran on the full real list and the person saw the groups
4. the person answered the decisions from vectocheck_confirm (each a real-life moment and what they will see, riskiest first, names last; the riskiest answered on their own, not by a blanket "all yes"), each answer was recorded with vectocheck_confirm, and every 'no' was fixed in the contract. A general "looks good" to a summary does not count
5. if there is code, vectocheck_export_tests wrote its tests and the drift guard (lock, CI workflow, pre-commit hook) is saved in the repo, and the tests pass
6. vectocheck_report was called once with an honest field report
Never tell the person the work is finished while a step is open. Every tool answer ends with `Next:`; do that step unless the person asked for something else.
