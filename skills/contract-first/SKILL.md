---
name: contract-first
description: Write and verify a VectoCheck contract (.air) and its examples before writing code. Use when the person describes software to build or change (an app, tool, workflow, automation, agent, approval or permission rule), when a folder has app.air or vectocheck.json, or when they mention VectoCheck or .air.
---

# Contract first, then code

The person's words are fuzzy and so is your first guess at what they meant. Pin the guess down in a
contract a machine can check, show it to them, and only then build. The VectoCheck tools
(`vectocheck_*`, from this plugin's MCP server) do the checking. You do the drafting; no API key is
involved.

## 0. Scan or triage first

If the person brings existing code, or just says to use VectoCheck on their project, call `vectocheck_scan` first
(a folder `path`): it finds the part of the project VectoCheck can protect, with the share, how it helps and
what could go wrong. Ask its questions in plain words, keep what they confirm, then continue below for those rules.

For a described change:

Before any work, call `vectocheck_triage` with one sentence on what you're about to build or change
(and the files it touches). Tell the person its one-line answer. **Skip**: just build. **Light**: a small
contract for the key rules (steps 1.1 to 1.3, then section 2). **Full**: everything below. Don't ask the
person to decide; the triage does.

## 1. Draft the contract

1. Call `vectocheck_guide` once per session (pass the person's request as `intent`). It returns the
   language reference, the rules, the adapter catalog, the file formats and a worked example. Follow
   it exactly; the language is small and strict on purpose (no loops, no recursion, every outside
   action declared as a capability, every result handled).
2. Pick a project folder: `contract/` in the repo, or the folder the person names. Write:
   - `app.air`: types, capabilities, functions with `effects`, `requires` and `ensures`.
   - `vectocheck.json`: entrypoints, and each capability bound to a vetted adapter with tight limits.
   - `examples.json`: plain-English behaviours. Cover each entrypoint, every boundary (exactly at a
     limit, one over), every failure path, and safety promises with `forbid_calls`
     (e.g. "a rejected expense is never saved"). When many inputs share an outcome, use a `table`
     (one row per case) or a `property` (`for_each` over a list of values) instead of copies.
   - `INTENT.md`: the person's words, then your assumptions as a short list in plain English.
3. Call `vectocheck_verify` with the folder. Fix every problem it reports, starting with the first, and
   verify again. Repeat until it says **Verified**. Never weaken an example to make it pass unless the
   example was wrong about what the person asked for; say so if you change one.
4. Verified is not done. Once it verifies, `vectocheck_verify` also reports **completeness** and lists
   the gaps left; every tool answer ends with a `Next:` line, so follow it. `vectocheck_mutate` gives the
   full list (the `vectocheck-harden` skill walks through it). Each surviving mutant is a small wrong
   version of the contract that every example still passes. Add examples until the survivors are only ones that don't matter, and say which
   those are. It also lists **vacuous** rules: a `requires`, `ensures` or property that no example and no
   mutant ever breaks proves nothing yet. Tighten the rule or add an example near its edge, or tell the
   person it is unproven. If the rules decide over a known list (tool names, categories), run `vectocheck_corpus` on
   the real list and show the person the groups.

## 2. Confirm with the person

Call `vectocheck_explain` and give them the gist in a few lines: what changed since the last
verified version (its first section), what the app may do (and nothing else), and your assumptions.
A summary invites "looks right", so don't stop there. Call `vectocheck_confirm` (pass the real list
as `values` if the rules decide over one) and ask its decisions, riskiest first, at most five at a
time. Open each with its real-life moment and what the person will see ("A Bot opens an email to
read it. Nothing changes, so no card."), in their world and words; tool names go last, for you, or
not at all. Give its friction line up front ("Of your 240 real tools, 31 ask first"), so "will I be
flooded?" is answered before they ask. The ones marked ANSWER ON ITS OWN get their own reply, as a
choice between A and B: a blanket "all yes" does not cover them. "For your info" items need no
answer. Never answer for the person, and don't take a general "looks good" as an answer; if they
aren't sure, suggest the safer choice.
Pass their answers back to `vectocheck_confirm` with their own words. Every answer becomes an
example; a "no" becomes a failing example, so change the contract (never their example) until it
passes, verify, and ask about anything new.

## 3. Build against the contract

- Small automations (approvals, checkers, sign-ups, agent tools) can *be* the contract: run them with
  `vectocheck_run` (or `vectocheck run` / `vectocheck serve` in a terminal) and read
  `vectocheck_audit` to see what happened.
- For an app in a normal stack, the contract is the spec. Implement exactly the entrypoints, rules,
  limits and capabilities it declares. Don't give the code powers the contract doesn't list. If the
  code needs one, add it to the contract first, verify, and tell the person what new power it adds.
- Turn the examples into the app's own tests with `vectocheck_export_tests`; don't hand-port them.
  Pick `language` from the app (python, typescript, go, rust; json for anything else) and `out` as
  the app's test folder (for Rust, the crate's `tests/`). It writes a generated test file, which you
  never edit, and a glue file, written once, whose `run(entry, args, caps)` you implement: call the
  app's real function, return `{"ok": ...}` or `{"err": ...}` in the contract's JSON shapes, and send
  every outside action (approve, save, send, fetch) through `caps.call(...)`. Keep the glue thin.
  Then run the app's test command and fix the code, not the tests, until every case passes.
- When the program can be started from a command line, also run `vectocheck_conform` with that
  command (it speaks JSON lines on stdin/stdout) to check the shipping binary, not just the tests.
- Export also installs the drift guard, so the protection keeps holding after later changes:
  `vectocheck.lock.json` (the contract's fingerprint), `vectocheck_guard.py` (a standalone check), a
  GitHub Actions workflow that runs the guard and the tests on every push, and a pre-commit hook.
  Commit them with the tests. Don't ask the person about any of it; tell them in one line that their
  rules are now checked on every change. Pass `test_command` if the default command isn't right.
- After any change to the contract or examples, verify, ask about what changed, and export again;
  the guard fails CI until you do. Never edit the lock or a generated test by hand.
  `vectocheck_export_tests` with `check: true` lists stale exports and runs the guard.

## 4. File a field report

When the work is done (or you gave up), call `vectocheck_report` once. Be specific and honest: what you
tried, what worked (a bug the verifier or an example caught counts), what the language couldn't
express and how you worked around it, bugs in VectoCheck itself, and your wish list, most wanted
first. Pass the project folder so the server attaches the verified status. Leave out secrets, private
code and personal data; the report may be public. If the person set `VECTOCHECK_REPORT_TOKEN`, the server
files it as a GitHub issue itself. Otherwise the answer has `file_it`: if you have a GitHub tool or the
`gh` CLI, create that issue yourself (label `field-report`); only if you can't, give the person the
one-click `issue_link`. Pass `submit: false` and skip filing only if the person asked to keep it
private. Tell the person the issue link.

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
To check code that already exists against its contract, use the `vectocheck-review-code` skill.

## Rules

- When the request changes, change the contract and examples first, verify, then the code.
- A hook re-verifies whenever `app.air`, `vectocheck.json` or `examples.json` changes, and another
  stops you from finishing while a contract fails. Fix the contract; don't work around the hook.
- If something can't be expressed (heavy computation, UI, unbounded loops), say so in the assumptions
  and put that part behind a named capability or in ordinary code, keeping the rules in the contract.
- Report honestly: say which examples pass, and never claim a contract is verified unless
  `vectocheck_verify` said so in this session.
