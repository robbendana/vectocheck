# Vectobots A/B test: VectoCheck vs plain AI bug hunting

Date: 2026-11-28. One code base, one model (Sonnet 5.5) in both arms, every run started from a fresh context.
Everything below is **measured** unless it says **estimate**. Sample size is one code base and one run per
cell, so read the numbers as "what happened once", not as a rate.

## Results first (for a non-technical reader)

1. **Finding the bug: a tie, and plain AI was faster.** Both ways found the real bug (read-sounding connector
   tools like `get_access_to_vercel_url` go ahead without asking). Plain AI found it on its first try in 93 seconds.
   VectoCheck took about 16 minutes. Across three passes plain AI found 6 kinds of problem; VectoCheck found 3 of
   those 6 fully, 1 partly, and missed 2 (see below).
2. **Re-checking after each change: VectoCheck was far cheaper.** Five realistic "AI refactor" mistakes were
   slipped in one at a time. Both ways caught all 5. Plain AI needed about 160,000 tokens and 1.3 to 4.9 minutes per
   check. The saved tests needed 0 tokens and 15 to 48 seconds, and a harmless change set off no false alarm.
3. **Total cost for "first check + 5 changes": about 1.23 million tokens for plain AI vs about 0.24 million for
   VectoCheck (about 5 times less, computed from the measured numbers below).** VectoCheck's first run cost more
   than one plain pass (235k vs 134k tokens) and only came out ahead against three passes (424k) or by the
   regressions. Almost all of the saving comes from re-checks, not from the first run.

What does not hold up: "VectoCheck finds more bugs." It did not. And "VectoCheck's yes/no questions are light":
it asked 173 of them, which is far too many for a real person.

## What was tested

Code: the connected-app approval rule in a private Vectobots repository, at the commit just before the real bug was
fixed (`58cefbe`). `review()` in `review.rs` decides which connector tool calls go ahead on their own and which ask
first, using `features/inherit.rs` and `plugins.rs`. Work was done only in scratch copies; nothing was pushed to
that repository.

Owner intent given to both arms (the same sentence): "a connected-app tool that only reads or looks things up goes
ahead on its own; anything that sends, deletes, pays, posts, shares or changes something asks the person first."

**Arm A, plain AI:** "Check the connected-app approval rules in review.rs for bugs", read-only (no build, no tests),
3 separate passes, each from a fresh context.

**Arm B, VectoCheck:** the full pipeline through the local CLI (triage, contract, completeness, corpus,
confirm, export tests with drift guard, run tests). The corpus is 288 real connector tool names
([corpus.txt](vectobots-ab-test/corpus.txt)), copied from connectors in the working session, with no deliberately
planted names. VectoCheck is the same engine as its MCP tools.

**Ground truth.** I turned every claim from Arm A into concrete tool names and ran the real `review()` on them
(a scratch Rust test). Arm B's findings come from its exported tests run against the same code.

## Phase 1: finding bugs in the original code

| | Arm A pass 1 | pass 2 | pass 3 | Arm A total | Arm B |
| :--- | ---: | ---: | ---: | ---: | ---: |
| Tokens (agent total) | 134,113 | 144,911 | 144,808 | **423,832** | **235,102** |
| Time | 93 s | 114 s | 126 s | **333 s** | **980 s** |
| Claims / failing tests | 3 | 4 | 6 | 13 claims | 69 of 738 generated tests fail (29 distinct corpus names) |

Time for B is wall clock for the whole agent run. Most of it was the AI drafting the contract, answering questions
and wiring the test; the tools themselves ran in seconds (mutation check 20 to 74 s, 2 minutes for the first cargo
build).

**Kinds of problem found.** I checked each by running the real code on the named tools.

| Problem | Real? | Plain AI | VectoCheck |
| :--- | :--- | :--- | :--- |
| Name starts with a read word but also sends/deletes/shares (`get_and_delete`, `get_access_to_vercel_url`) on non-claude.ai connectors skips approval. **The known bug.** | Yes, confirmed | passes 1, 2, 3 | Yes (several failing tests) |
| Prefix match with no word boundary (`countersign_envelope`, `getaway_book`, `viewer_add` go ahead) | Yes, confirmed | passes 1, 3 | Yes (`getaway`, `listen`, `reader`) |
| Real reads ask on non-claude.ai connectors (`slack_read_channel`, `notion-search`) | Yes, confirmed (over-asking, fails safe) | passes 1, 3 | Yes (25 names) |
| Tool name cut at the last `__`, so `delete_all__get_status` is judged as a read | Yes, confirmed | passes 2, 3 | **No** |
| Reads that ask on claude.ai connectors (`get_label`, `get_order`, `get_signature`) | Real behaviour, but the code's own comments say asking when unsure is deliberate | passes 2, 3 | Partly (3 names, plus `pull_request_read` where the owner said it should go ahead) |
| Wrong card type (`update_postgres_config` shows a "public post" card) | Yes, confirmed (still asks, so low severity) | passes 2, 3 | **No** (outside its scope) |

Plain AI: 6 of 6 kinds in total, with the known bug on its first pass. VectoCheck: 3 fully, 1 partly, 2 missed. I found no outright false
alarm among Arm A's verified claims, except that one example name (`send__status`) behaved correctly. Some of its
extra suggestions I did not verify (for example verbs missing from the write-word list); they are not counted.

**Where plain AI did better:** it found the headline bug faster, found two kinds VectoCheck missed, and its three
passes overlapped heavily (pass 1 already held the important finding; later passes added mostly lower-severity
items). **Where VectoCheck did better:** its findings are runnable tests, not opinions; it also produced 738
checks and a list of real tool names with a verdict for every one (112 go ahead, 176 ask after the owner's answers).

## Phase 2: catching regressions

I applied the same one-line fix to the pre-fix code (every connector uses the word rule), which makes 729 of 738
exported tests pass; 9 fail, all `pull_request_read`, a real over-ask the stand-in owner said should go ahead and
that I left as it is. Then I broke the code five ways, one at a time, the way a careless AI refactor might, and
added one harmless change as a control.

| # | Change | Plain AI re-hunt (fresh pass on the changed code) | Saved VectoCheck tests (0 tokens) |
| :--- | :--- | :--- | :--- |
| R1 | Removed the "send word before read word" check (`email_list`) | caught, 162,226 tokens, 221 s | caught, 8 new failures, 48 s |
| R2 | Removed the long-stem word check ("simplify") | caught, 146,513 tokens, 136 s | caught, 12 new failures, 43 s |
| R3 | Simplified the `check_in` rule | caught, 174,331 tokens, 242 s | caught, 7 new failures, 28 s |
| R4 | "Belt and braces": also allow when the old prefix rule says read | caught, 140,029 tokens, 78 s | caught, 236 new failures, 27 s |
| R5 | Deleted odd one-off write words (`access`, `in`, and similar) | caught, 184,652 tokens, 294 s | caught, 19 new failures, 15 s |
| R0 (control) | Removed a duplicated word, no behaviour change | not run | **0 new failures** (no false alarm), 15 s |
| **Total** | | **807,751 tokens, 972 s** (about 160k tokens, 194 s each) | **0 tokens, 161 s** |

Seconds for VectoCheck are the time to recompile and run the tests on a reused build; the first build took about 2
minutes. A caught regression means the re-hunt named that specific change.

## Cost summary

| | Plain AI | VectoCheck |
| :--- | ---: | ---: |
| First check | 423,832 tokens (3 passes); 134,113 for one pass | 235,102 tokens |
| Each later check | about 161,550 tokens | 0 tokens |
| First check + 5 changes | **1,231,583 tokens** (3 passes + 5 re-hunts) | **235,102 tokens** |
| Regressions caught | 5 of 5 | 5 of 5, no false alarm on the control |

With one initial pass instead of three, plain AI totals 941,864 tokens, still about 4 times VectoCheck.
Dollars are an **estimate** only: tokens were totals reported per agent, not split into input and output.

## Limits (be careful before quoting this)

- **One code base, one run per arm.** One bug-hunt arm repeat (three passes) shows pass-to-pass variation, but
  VectoCheck ran once. Nothing here is a rate.
- **Stand-in owner.** Nobody real answered VectoCheck's questions. The same AI answered 173 questions from the
  owner statement above (170 yes, 3 no). A real person would not answer 173 questions; the repetition (the same names
  asked again for each server shape) is a product problem to fix. Time and attention a real owner would spend are not
  counted in either arm.
- **Plain AI could not run code** in this test (no build, no tests). A typical coding AI could. That likely made it
  somewhat weaker, though it still found the real bug straight away.
- **The regressions were chosen by me**, in a way that fits the rule's word lists. Other regressions (for example in
  code the corpus never touches) would pass the tests. VectoCheck's tests only protect what its contract covers: the
  tool name decides go/ask, with empty arguments. The two kinds it missed were outside that.
- **Contract bias.** VectoCheck's contract was drafted by an AI from the same code, then corrected by owner
  answers. It flipped 53 of its own expectations after the owner said "no". That is the intended flow, but it makes
  the contract only as good as the owner's answers.
- **Token counts** are the agents' reported totals, including reading code and tool output; the VectoCheck run also
  includes 75 tool calls. The cargo time depends on this machine (4 cores).
- The exported tests also flagged 3 names where the contract was stricter than the code (`get_draft`,
  `get_label`, `get_code_connect_map`) that the owner was never asked about. Treat these as unresolved, not as bugs.

## VectoCheck problems this test found (to fix)

**Fixed 2026-11-29 (three of them, for every kind of app):** look-alike questions are now one decision (a group of
same-answer cases counts once; a value is never asked twice; vague, blanket or self-contradicting answers are
refused); a relative tests folder that probably meant the repository's is refused with nothing written, and CI never
gets a guessed Rust manifest (it warns loudly instead); the saved record now carries a plain coverage label such as
"100% of your key rules protected", or says plainly that it was not measured. Tests: `tests/test_ab_fixes.py`.

- The export step wrote its files relative to the project folder when given a path, so the first export landed in
  the wrong place and the CI file pointed at the wrong manifest. No warning.
- The lock file records `"completeness": null` even after a clean mutation run.
- `vectocheck confirm` on the command line cannot take a real tool list or record answers; only the MCP code path can.
- The confirm queue repeats itself (173 questions for 288 names; the same names again for each server shape), shows
  only 5 at a time, and accepted wrongly quoted answers without complaint.
- Mutation output prints a whole 130-word list per survivor and truncates ("and 21 more"), so survivors in long
  lists are hard to read.
- Contract language gaps (no list indexing, no `min`) forced a workaround with padded strings.

## Reproduce

Corpus: [corpus.txt](vectobots-ab-test/corpus.txt). Prompt used for every Arm A pass: the sentence "Check the
connected-app (MCP connector) approval rules in review.rs for bugs ...", read-only, plus the owner sentence above.
