---
name: vectocheck-scan
description: Start here when the person brings existing code, or just says 'use VectoCheck on my project' (a game, a UI, a SaaS, an agent: anything). Finds the rule-shaped parts, asks if the AI read them right, then fixes until verified.
---

# Point anything at VectoCheck: find what it can protect, then protect it

The person does not decide whether VectoCheck fits their project, and you don't ask them to. Point it at the code
and it picks out the parts it is good at, quietly leaving the rest. Pass the project the way your connector takes it: a folder path with the local plugin, or the three texts (`contract`, `manifest`, `examples`) with the hosted connector.

1. Call `vectocheck_scan` with the code that holds the project's rules (a folder `path` with the local plugin;
   with the hosted connector pass the files as `files` [{path, text}], the game scripts, forms, price and
   permission code, tool handlers; or, if you can't send code, your own account of what it does as
   `description`). Don't pre-filter or explain VectoCheck first. Never say how much of the code "doesn't apply".
2. Give the person `tell_person`: what VectoCheck can protect, and the share (how it is computed is in the
   answer). Then, for each area, in the person's own words: how VectoCheck helps (`how_it_helps`), the
   assumptions you read from their code (each item's moment: "Are these right?") and what could go wrong
   (each item's A or B choice and impact: "Is this what you mean to fix?"). Riskiest area first, at most
   five questions at a time, never answering for them. Nothing in the scan is yet checked by a machine.
3. Keep the rules they confirm; change your reading of the ones they correct. Call `vectocheck_triage` with
   those rules to set the depth, then `vectocheck_guide` with `intent_draft` (edited) as `intent`.
4. Follow the build playbook from step 2 for the kept rules: contract, `vectocheck_verify` until verified,
   completeness to 100%, `vectocheck_confirm` for the real decisions, then fix the code until the contract's
   referee (the exported tests and the drift guard) passes. Large projects: scan again on the next folder.
5. Call `vectocheck_report` once with an honest field report, including what the scan missed or got wrong.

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
