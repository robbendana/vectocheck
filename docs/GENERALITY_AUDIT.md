# Is VectoCheck shaped by one project? An audit (2026-11-28)

Almost all real feedback so far came from one project: VectoBots, whose rules decide what a connector's
tool call may do (go, ask, which approval card). This page records what that project's shape leaked into,
what was fixed, and what is still missing for other kinds of app.

## Why it happened

A field report describes one project's inputs and outputs. When a fix is written straight from the report,
it inherits that project's words: "tool names", "ask first", "card kind". Nothing stopped that, because
the benchmark leaned the same way: before this round, five of its six tasks were approval or tool-policy
shaped, so a fix that only worked for approvals still looked like progress.

## The rule from now on

Restate every finding without the reporting project's vocabulary, then test the fix on unrelated contracts.
The triage playbook (`field-reports/TRIAGE.md`) says so, `tools/vectocheck/tests/test_generality.py` enforces
the words, and the benchmark keeps unrelated tasks (now 6 of 11) alongside the approval ones.

## What was project-specific, and what changed

| Where | What leaked | Change |
| :--- | :--- | :--- |
| `confirm.py`, `careful()` and the friction line | An outcome counted as "asks the person" if any word in it was ask, review, prompt, hold, **card, pending, check**. An order that is `Pending`, a product `Review` or a payment `Card` would be reported as asking the person first. | Only the outcome's **name** counts, and only words that mean nothing else (ask, approve, approval, escalate). |
| `confirm.py`, how answers read | A calculation's answer printed as raw JSON (`{"discount": 0, ...}`). | A record reads `discount 0, subtotal 3000, tax 0, total 3000`. |
| `confirm.py`, undecided cases | Some questions offered two choices that read the same ("refused" or "refused"). | Dropped: nothing to decide. |
| `corpus.py` | Groups were raw JSON (`{"args": ["packed"], "tag": "Moved"}`), and a state machine's answers came out as many one-value groups. | Reads `Moved("packed")`, and a "By kind" line comes first (`NotAllowed (7), Moved (2)`). |
| `mutate.py`, `examples.py`, guide, README, MCP descriptions | `ok_kind` was explained as "go or ask, any card kind". The feature itself was already general (any union variant, any details). | Wording and examples now use refunds, order states and sign-ups as well. |
| Guide, playbooks, skills | The "real list" step said "tool names, categories, commands". | "tool names, product codes, statuses, categories, commands". |
| Triage (`workflow.py`) | Rule words were tuned to approvals and money; a state machine or "can't go negative" got the vaguer "can't tell how risky". | More rule words (only, never, must, round, balance, date, step...). |
| Exported tests and `conform` | An example for an out-of-range input expects the checker's own sentence (`does not conform to`). Real code never says that, so exported tests failed on correct code. Found by wiring the invoice example to real Python. | Exported as "any error". Examples that name the app's own words still must match them. |
| Benchmark | Originally 5 of 6 tasks were approval or tool-policy shaped. | Added 4 non-approval tasks (calculation, form check, state machine, money limit) plus `scan-any-codebase` (game, UI, billing, agent code). Now 6 of 11 tasks are non-approval shaped (546 of 547 checks pass on `v0.6.0`, including 59 gateway checks). |

## Earlier work, one by one

| Work | Verdict |
| :--- | :--- |
| PR 9 export and conformance | Neutral design (JSON vectors, four languages). One leak, fixed above. |
| PR 10 gateway | A tool-call guard by design, in its own package. Nothing else in the tool imports it except the CLI and the benchmark, so it does not shape the core. |
| PR 11 language growth (text, lists, JSON, `words`, constants) | Built for tool-call data, but `trim`, `parse_int`, `split`, `contains`, `any`, `all` serve forms and calculations too (the tip splitter and the sign-up check use them). Under-built for other kinds: see below. |
| PR 12 WebAssembly engine | Neutral: it runs the verified AST. All four new tasks pass on the native, WebAssembly and ctypes engines. |
| PR 13 field reports | Neutral schema. |
| PR 14 benchmark | Skewed (see above). Fixed by adding tasks, not by weakening any. |
| PR 18 triage and playbooks | Mostly neutral; keyword lists widened. |
| PR 21 to 23 confirm | Three leaks (above). The grouping by table and the "riskiest alone" rule are neutral. |
| PR 24 to 27 reports, export, flood line | Neutral or fixed by their own threads; the flood line's "asks" count now goes through the narrowed rule. |

## Evidence: four unrelated projects, the whole pipeline

`order_lifecycle` (a state machine), `signup_form` (validation), `invoice_total` (a calculation with rounding)
and `refund_limit` (a money limit with one capability). Each was verified, mutated to 100%, confirmed, run
over a real list or exported with the drift guard, and checked for approval vocabulary in everything a person reads.

What the checks found in my own drafts, which is the point of having them:
* The first sign-up check rejected `john.doe@example.com` (it looked for the first dot, which is before the @). Real-looking addresses found it.
* The first invoice could overflow on large bills. The confirm questions showed `a refusal: RuntimeFault: Int32 overflow`; the contract now works on hundreds and remainders separately and every limit is pinned.
* Mutation showed a redundant rule in the form check and missing edge examples in the refund limit.
* Exported tests passed a correct invoice program, failed a rounding bug (banker's rounding), and the drift guard failed after a one-character contract edit.

## Missing for other kinds of app (proposed, not built)

1. **Take one item out of a list, or part of a string.** There is no first, nth or substring. I had to check an email with "the last piece after a dot". Proposal: `first(xs)`, `nth(xs, i)` returning an Option, and `substring`.
2. **Totals over a list.** No `sum`, `min`, `max` or `abs`. A cart total cannot be written. Proposal: `sum`, `min`, `max`, `abs` on Int32, with checked overflow.
3. **Money and rounding.** Everything is whole numbers; half-up rounding is written by hand. Proposal: `div_round(a, b)` (half up) and a documented cents convention.
4. **Dates and time.** `clock.today` returns text and there is no way to compare or add days. The refund contract takes "days since purchase" as an input for that reason. Proposal: `days_between(a, b)` and `add_days` on ISO dates.
5. **"This is right at a limit" is noisy** when a contract has many round numbers (100, 1,000, 10,000): 16 of 16 questions on the invoice carried it. It should count only numbers used in comparisons.
6. **Adapters.** The catalog has files, HTTP GET, key-value, clock, console, human approval and an LLM. There is no payment, email or database adapter, so the refund example uses the key-value one as a stand-in.
7. **Real-code refusals for failed `requires`.** Out-of-range refusals are now "any error", but a failed `requires` still expects the exact `RequiresViolated` text (a benchmark bug relies on it). Worth deciding with the next field report.

Each is a few builtins plus the same change in both verifiers and both interpreters, so they are proposed, not slipped in.
