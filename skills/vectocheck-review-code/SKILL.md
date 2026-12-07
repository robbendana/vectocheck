---
name: vectocheck-review-code
description: Check that real code keeps a VectoCheck contract's promises. Use when code already exists for a contract, when code or contract changed, or when asked to review code against its rules.
---

# Check existing code against a contract

The contract says what the code may do and must do. This playbook checks the shipping code against it.
Pass the project the way your connector takes it: a folder path with the local plugin, or the three texts (`contract`, `manifest`, `examples`) with the hosted connector.

1. Call `vectocheck_verify` and get completeness to 100% first (see the harden playbook). Tests built
   from loose examples catch little.
2. Read the code and list every outside action it can take (send, save, pay, fetch, delete). Each one
   must be a capability the contract declares, used only where the contract uses it. Report any power
   the code has that the contract doesn't list; that is a finding, even if every test passes.
3. Call `vectocheck_export_tests` with the app's language. Save the generated file (never edit it) and
   the glue file (write it once), and wire the glue's `run()` to the real code, sending every outside
   action through `caps.call(...)`.
4. Run the app's own test command. Each failure is a place the code breaks a promise: fix the code,
   never the tests, unless the person agrees the contract was wrong (then change the contract first).
5. With the local plugin, if the program starts from a command line, run `vectocheck_conform` on it
   too, so the shipping program is checked and not just the tests.
6. Keep the drift guard: export also writes a lock (the contract's fingerprint), a guard script, a CI
   workflow that runs the guard and the tests on every push, and a pre-commit hook. Save and commit
   them without asking the person. After any later change to the contract or examples, verify, ask
   the person about what changed (`vectocheck_confirm`), and export again; the guard fails CI until
   you do. If the guard fails, never edit the lock or a generated test by hand.
7. Tell the person what you found in plain words, then file `vectocheck_report`.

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
