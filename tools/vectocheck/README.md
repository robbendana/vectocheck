# VectoCheck: from plain-English intent to verified, running software

The `vectocheck` CLI and MCP toolchain turn what you *mean* into a verified contract (and runnable software) you can trust.

You describe the software in your own words. Claude, a probabilistic model, makes its best guess at
what you meant. VectoCheck then pins that guess down so it can't be fuzzy: every guess becomes a
written assumption, every behaviour becomes a checkable example, and every action the program can
take in the outside world has to be declared and approved before anything runs. VectoCheck loops until
the checker and every example agree, then runs that exact verified program.

```
 your intent ──► Claude drafts ──► checker + examples ──► verified project ──► vectocheck run / vectocheck serve
 (plain words)   contract,          (deterministic)        (stamped by           (the contract itself,
                 manifest,              │                   SHA-256)               interpreted, audited)
                 examples,              │ problems
                 assumptions  ◄─────────┘ fed back
```

## Try it

You need Python 3.11+. There's nothing to install: `bin/vectocheck` runs the CLI straight from this
checkout on macOS/Linux (on Windows PowerShell, set `PYTHONPATH` to `verifiers/python;runtimes/python;tools/vectocheck` and run `python -m vectocheck ...`). Put `bin/` on your PATH, or call it by its full path. Only `new` and `change` (and the
`llm.complete` adapter) need a Claude API key in `ANTHROPIC_API_KEY`; inside Claude Code, Codex, or Antigravity, use the
MCP server instead and no key is needed (see the repository README and `docs/SETUP.md`).

```bash
export PATH="$PWD/bin:$PATH"
export ANTHROPIC_API_KEY=...            # only for `new` / `change` from a plain terminal

vectocheck new myapp "A tool for my team's expenses. People submit an amount, a category \
and a note. Anything over \$500 needs my approval before it is recorded. Only travel, meals and \
equipment count."
```

VectoCheck prints each drafting round, then a plain-English report:

* **What it is allowed to do.** Each capability with its limits, for example "save values in store
  'ledger'; at most 1 time per run". This is computed from the files, not written by the model.
* **Promised behaviour.** Every example in plain English, with PASS or FAIL against the real contract.
* **Assumptions.** The guesses Claude made about what you meant.

If anything is not what you meant, say so in plain words and VectoCheck reworks the project:

```bash
vectocheck change myapp "Approvals should kick in above \$1000, not \$500."
```

No API key? Add `--exchange somefolder` to `new` or `change`. VectoCheck then writes each request to
`somefolder/request-01.md` and waits for you, or a Claude chat session, to put the draft in
`somefolder/response-01.md`. The checking and repair loop is the same as with the API.

Then use it:

```bash
vectocheck run myapp submit_expense amount=900 category=equipment note="new laptop"
vectocheck serve myapp          # local JSON API on http://127.0.0.1:8765
vectocheck explain myapp        # the report again, any time
vectocheck check myapp          # re-verify after editing files by hand
vectocheck adapters             # what programs are allowed to use
```

You can try the commands that don't need Claude right away on the worked examples: copy one
somewhere, run `check`, then `run`.

| Example | Built how | What VectoCheck caught while drafting it |
| :--- | :--- | :--- |
| [`expense_approver`](examples/expense_approver) | Written by hand as the reference | (reference) |
| [`newsletter_checker`](examples/newsletter_checker) | `vectocheck new` from one paragraph, 2 rounds | an example claimed a 1-character draft was "over 20,000 characters"; the example runner showed the draft was sent to Claude instead of rejected |
| [`tip_splitter`](examples/tip_splitter) | Claude Code with the plugin, first run of the MCP server (one request, 15 examples) | uses the new `trim`, `parse_int`, `div` and `mod`; the session showed the guide and explain text weren't reaching Claude (fixed) and the edit hook fired before all files existed (fixed) |
| [`tool_review`](examples/tool_review) | By hand, to exercise v0.4 (words, Json input, tables, properties) | the mutation check showed the "write word asks" property was toothless: every name in it started with a write word, so the write-word list was never tested after a read verb. 26 survivors became 1 (an equivalent mutant) after rewriting the properties |
| [`connector_args`](examples/connector_args) | By hand, from the second VectoBots field report (0.4.0) | the worked example for rules that read a tool call's JSON arguments: guests, `sendUpdates` / `notificationLevel`, `calendarId`, SQL text. Shared word lists are named constants, 97 cases fit in 7 entries, and a one-row-per-word table lets the mutation check catch any word dropped from a list (76 of 76 mutants caught) |
| [`launch_rsvp`](examples/launch_rsvp) | `vectocheck new` (1 round), then `vectocheck change` to add plus-ones (2 rounds) | the revised contract named a parameter `guests`, the same as the `guests.*` capabilities; the checker rejected it (`E_CAP_NAMESPACE_SHADOWING`) |
| [`invoice_total`](examples/invoice_total), [`signup_form`](examples/signup_form), [`order_lifecycle`](examples/order_lifecycle), [`refund_limit`](examples/refund_limit) | Four unrelated non-approval domains built for the generality audit | verified, mutated to 100%, confirmed, and tested across native stacks (`invoice_total` includes Python/TypeScript/Go/Rust/conformance parity) |
| [`gateway_demo`](examples/gateway_demo) | Track 2 runtime MCP proxy demo (mock mail and pay servers) | enforces Allow / Ask / Block rules on live tool arguments, session caps, and secret leaks |

## Inside Claude Code, ChatGPT, Codex, or Antigravity: no API key

The MCP server (`vectocheck mcp` locally over stdio, or hosted stateless at `https://vectocheck.vercel.app`) lets the AI you're already using do the
drafting while VectoCheck does the checking. Install the Claude Code plugin from `docs/SETUP.md`,
point Codex/Antigravity at `vectocheck mcp`, or connect the hosted Track 1 URL (`https://vectocheck.vercel.app`) for the 12 pure checking tools without installing anything locally.

| Tool | Hosted | What it does |
| :--- | :--- | :--- |
| `vectocheck_triage` | Yes | First call on every change: from a sentence (and file names) picks skip, light, or full checking, with one plain line to show the user |
| `vectocheck_scan` | Yes | Scans existing code (or a plain description) for rule-shaped logic (limits, formulas, permissions, stages, actions), reports coverage share, and optionally builds a shareable HTML/Markdown report (`report: true`) |
| `vectocheck_guide` | Yes | Language reference, rules, adapter catalog, file formats, and a worked example for the drafting model |
| `vectocheck_verify` | Yes | Checks a project folder (or inline contract texts): exact error code, line, source context, and a plain-English fix; measures mutation completeness and stamps verified folders |
| `vectocheck_explain` | Yes | Plain-English report: allowed actions, promised behaviours, assumptions, and opening confirmation questions |
| `vectocheck_test` | Yes | Runs the examples against mocked capabilities, PASS/FAIL each |
| `vectocheck_mutate` | Yes | Makes small changes to the contract and lists surviving mutants and vacuous rules |
| `vectocheck_corpus` | Yes | Runs one function over a full real list (tool names, product codes, statuses) and groups outcomes |
| `vectocheck_confirm` | Yes | Asks at most five A-or-B questions in everyday words (*"Is this what you meant?"*) and turns answers into permanent examples |
| `vectocheck_export_tests` | Yes | Turns verified examples into standard-library native tests (Python, TypeScript, Go, Rust, or JSON) plus the drift guard (lock, `vectocheck_guard.py`, CI workflow, pre-commit hook) |
| `vectocheck_adapters` | Yes | Lists the vetted capability adapters |
| `vectocheck_report` | Yes | Produces a structured field report (`vectocheck-field-report/1`); saved locally or returned as a one-click GitHub issue link |
| `vectocheck_save` | Local only | Writes and verifies a project in a local folder (for hosts that cannot write files directly) |
| `vectocheck_run` | Local only | Runs an entrypoint for real through vetted adapters (approvals denied because no human is at a terminal) |
| `vectocheck_audit` | Local only | Verifies the local `.vectocheck/audit.jsonl` hash chain and returns recent events |
| `vectocheck_conform` | Local only | Replays every example against a real shipping binary over stdin/stdout and reports PASS/FAIL/LABEL |
| `vectocheck_doctor` | Local only | One-line install check: version, Python, verifier/runtime load, plugin pin, and hook status |

**The workflow ships with the server** (`vectocheck/workflow.py`), so no one has to tell the AI which
checks to run. `vectocheck_triage` comes first (or `vectocheck_scan` on existing code) and scales effort to risk (`SKIP`, `LIGHT`, or `FULL`). Verified is not done: once a project verifies, `vectocheck_verify` runs the mutation
and rule checks itself and reports completeness (the share of mutants caught plus rules seen failing)
with the gaps left. Every tool answer ends with a `Next:` line, and the structured result carries
`next`, `complete`, `completeness`, and a `checklist` of the definition of done. The server
instructions state that definition, and **4 playbooks** (`scan`, `build`, `harden`, `review-code`) are served as
4 MCP prompts and 4 MCP resources (`vectocheck://playbook/<name>`). `vectocheck skills` writes the
playbooks as `SKILL.md` files under `skills/` (`--check` fails when they drift; CI runs it).

`Server.handle()` is transport-free, which is how both local stdio (`mcp_server.py`) and the stateless hosted connector (`hosted.py`) share the same checking core. Set
`VECTOCHECK_ROOT` to confine every project path to one folder for any shared local deployment.

## What's in a project

| File | What it is | Who writes it |
| :--- | :--- | :--- |
| `app.air` | The program: types, logic, capabilities, `requires` and `ensures` | Model, checked by the VectoCheck verifier |
| `vectocheck.json` | What each capability may touch: which folder, which hosts, how many calls | Model, checked by VectoCheck |
| `examples.json` | Behaviours in plain English, each run against the contract with mocked capabilities | Model, run by VectoCheck |
| `INTENT.md` | What you asked for, every change you asked for, and model assumptions | VectoCheck |
| `.vectocheck/` | Verification stamp, hash-chained `audit.jsonl`, saved data, every drafting round | VectoCheck |

## Many cases at once, real-world lists, and how strong the examples are

**Tables and properties** in `examples.json` turn one entry into many checked cases:

```json
{"table": "how names are read", "entry": "review", "says": "{name} gives {expect}",
 "columns": ["name", "input", "expect"],
 "rows": [["listFiles", {}, {"ok": "Go"}], ["query_db", {"sql": "delete from t"}, {"ok": "AlwaysAsk"}]]},
{"property": "a read verb followed by a write word still asks", "entry": "review",
 "for_each": {"name": ["get_and_send_all", "list_and_update", "fetchThenUpload"]},
 "args": {"input": {}}, "expect": {"ok": "Ask"}}
```

Each row or value is its own case ("how names are read [row 2]"), so a failure names exactly which one.
A table or property counts as one entry toward the 100-entry limit, however many rows it has (up to
5,000 cases in all), and the mutation check runs every row. A rule that is a word list gets one row
per word: then dropping any word from the list is a mutant some row catches.

**Named constants** (0.4.0) hold lists and numbers that several rules share:
`const WRITE_WORDS: List[String] = ["send", "delete"]`, then `contains(WRITE_WORDS, w)` anywhere. They
are literals only (no calls), so they add no effect. The mutation check changes words inside them too.
`words_plain(s)` splits only at non-letters, never inside camelCase, for code that does the same.

**Readable failures** (0.4.0): when an expected result is long, `check` prints only the first item
that differs ("first difference at ok[120]: expected false, got true"). When an example runs out of
fuel inside `map`, it says which item it reached, and suggests table rows instead.

**Corpus runs** check rules against a real list, such as every tool name a connector offers, and group
the results:

```
$ vectocheck corpus examples/tool_review tool_names.txt --entry review --arg name --args '{"input": {}}'
Ran review on 13 value(s) of 'name':
- Go (6): get_events, list_calendars, search_messages, getThread, read_file, query_db
- Ask (5): send_email, get_and_send_all, createDraft, HTTPFetchStatus, update_event
- AlwaysAsk (2): list_and_delete, trash_message
```

Add `--expect '{"ok": "Ask"}'` to list every value that doesn't give that outcome (exit 1 if any).

**The mutation check** (`vectocheck mutate <folder>`, MCP `vectocheck_mutate`) makes small changes
to the contract one at a time (`>=` to `>`, `and` to `or`, one verdict for another, a word removed
from a list), keeps the ones that still verify, and reruns every example. A change no example notices
is reported with its line, so you see exactly where an example is missing.

The same run checks the rules. A `requires` or `ensures` clause, or a property in `examples.json`,
only counts once it has been seen failing, on an example or on at least one mutant. A rule nothing
ever breaks is listed as **vacuous**: it may be true, but passing it proves nothing because a wrong
contract passes it too. `--strict` exits 1 on any survivor or vacuous rule.

**Every branch must be reached.** `vectocheck check` fails with `X_UNREACHED_BRANCH` when no example
reaches a `return` in the contract. A rule such as "never paid twice" passes trivially if nothing can
get to the paying branch, so each outcome needs at least one example that gets there.

**What changed.** Every verify records the version it verified. `check`, `explain` and
`vectocheck_verify` then say what moved since the last verified version, for example
"Since the last verified version: promises 1 added, 1 dropped, 1 reworded, contract logic edited.",
with the promises and permissions listed under it.

**Install check.** `vectocheck doctor` prints one line: version, Python, whether the verifier and
runtime load, whether the plugin pins the same version, and whether the hooks are on.
`VECTOCHECK_HOOKS=off` turns the hooks off.

## When the contract is a spec for real code: native tests and conformance

Often the contract sits beside code in another language (a Rust daemon, a TypeScript web app). Then
the examples are only worth something if the real code is tested against them, and the tests can't
quietly drift from the contract. Two tools close that gap. Both work only on a project that verifies.

**1. Export the examples as native tests.**

```bash
vectocheck export-tests myapp --lang rust --out ../mycrate/tests     # or python, typescript, go
vectocheck export-tests myapp --lang json --out vectors              # the neutral format, for anything else
vectocheck export-tests myapp --check                                # exit 1 if any export is stale
```

Each language gets two files. The **generated test file** holds every example as data plus the
replay rules, and is rewritten on each export; never edit it. The **glue file** is written once and
then belongs to you: one function, `run(entry, args, caps)`, that calls your real code and returns
`{"ok": value}` or `{"err": value}`, with every outside action routed through
`caps.call("capability.name", ...)`. The tests then check, for every example, the result, the exact
capability calls the contract made (`--calls declared` checks only the example's `expect_calls`),
that no `forbid_calls` capability was touched, and every `max_calls` limit. Standard library only:
Python `unittest`, Node's `node:test` (Node 22.6+ runs the `.ts` directly), Go `testing`, Rust `#[test]`.

| Language | Generated | Glue (yours) | Run with |
| :--- | :--- | :--- | :--- |
| Python | `test_vectocheck_contract.py` | `vectocheck_glue.py` | `python -m unittest` |
| TypeScript | `vectocheck_contract.test.ts` | `vectocheck_glue.ts` | `node --test` |
| Go | `vectocheck_contract_test.go` | `vectocheck_glue_test.go` (package read from the folder) | `go test ./...` |
| Rust | `vectocheck_contract.rs` (in the crate's `tests/`) | `tests/vectocheck/glue.rs` | `cargo test` |

**Rust program crates** (0.5.0). A crate with `src/main.rs` and no `src/lib.rs` has no library for a
`tests/` file to call. Export into its `src/` folder instead (`--out ../mycrate/src`), add
`#[cfg(test)] mod vectocheck_contract;` to `main.rs`, and the tests run inside the program, private
functions included. VectoCheck reads `Cargo.toml` and writes the command CI uses, for example
`cargo test --manifest-path mycrate/Cargo.toml --bin mycrate vectocheck_contract::` (the filter is the
module path, so only these tests run). For a library crate it uses `--test vectocheck_contract` (in
`tests/`) or `--lib` (in `src/`). `--test-command` still overrides it.

**One export per language, inside the repository** (0.5.0). A new export replaces the earlier one of
the same language, so the lock and CI never keep running a folder you stopped using (`--add` keeps
both). A folder outside the git repository is written but not tracked, and the result says so: CI can
only run what is committed. Nothing is deleted.

**`--guard` says what it will add first** (0.5.0), in plain words, before it writes anything: the lock,
the check script, the GitHub workflow and the commit check on this computer. `--guard-plan` only lists
it, `--no-hook` skips the commit check, and an existing pre-commit hook is never touched. In the MCP
tool, `preview: true` lists it and `hook: false` skips the hook.

**Kind of outcome, any details** (0.5.0). When only the kind of outcome matters, not what it carries, write
`{"ok_kind": "NotAllowed"}` as the expectation: it passes for `NotAllowed("too late")` and
`NotAllowed("unknown state")` alike (or `Ask("delete")` and `Ask("send")`), in examples, tables, `corpus`, the
exported tests (all four languages) and `conform`. Mutants that only change the details inside the
same kind are counted separately as "not gaps".

Every export is recorded in the project's `vectocheck.tests.json`. When the contract or examples
change, `--check` fails, CI fails, and the Claude Code hook tells Claude to export again. The neutral
format, `vectocheck-testvectors/1`, and the replay rules are documented in `vectocheck/testvectors.py`.

**2. Check the shipping program itself.** `vectocheck conform` starts your real program once per
example and talks JSON lines over stdin/stdout (`vectocheck-conform/1`, documented in
`vectocheck/conform.py`): it sends the call, answers each capability request from the example's
mocks, and judges the result with the same rules.

```bash
vectocheck conform myapp -- ./target/debug/botctl review --conform
```

A **label-only difference** (0.4.0) is reported as `LABEL`, not `FAIL`: the real program reached the
same decision (`Ask`) but put different details in it (`Ask("send_message")` against
`Ask("connector_write")`). It still does not count as holding unless you pass `--labels ok`.

**Worked demo:** `examples/expense_approver/native/` implements the expense approver by hand in all
four languages, each with its exported tests and glue, plus a conformance adapter in Python. All 8
examples pass in each. Change the approval check from `> 500` to `>= 500` and every language fails
the "exactly $500 needs no approval" example with "called forbidden capabilities ['boss.approve']".

## Is this what you meant? Questions the person can actually answer

A contract can verify and its examples can pin it down, and it can still be the wrong rule, because
the AI wrote the examples from its own guess. Someone who can't read the contract will say "looks
right" to a summary. So `vectocheck_explain` ends with, and `vectocheck_confirm` (or `vectocheck
confirm <folder>`) lists, concrete questions in plain words, each with the answer the contract gives
today, most important first:

| Kind | What it asks about |
| :--- | :--- |
| undecided | an input where a slightly different contract (a surviving mutant) answers differently and every example still passes. Nobody has decided this case; the person does. |
| surprising | a real value (pass the corpus as `values`) that looks like an example but gets a different answer: "`HTTPFetchStatus` looks like `fetch_status`, but gets Ask, not Go. Is Ask right?" |
| safety | a promise that something never happens (`forbid_calls`) or a refusal |
| limit | an example exactly at, or one away from, a number in the contract |
| one of each | one example of every kind of answer, so the person sees each decision once |

The AI asks a few at a time and passes the answers back with the person's own words. Each answer
becomes a row of a `confirmed by the person (<entry>)` table in `examples.json`, so it is checked on
every verify from then on. A "yes" pins the answer and the outside actions. A "no" records what the
person wants instead, so that example fails until the contract changes: a contradiction is a
failing example, not a note that gets lost. Verify counts the confirmed cases, and the "confirmed"
step of the definition of done stays open until there is at least one.

## The drift guard: the protection keeps holding after every change

Exported tests only help while they keep running and keep matching the contract. So every export
also writes, without the person setting anything up:

* `vectocheck.lock.json`: the SHA-256 of `app.air`, `vectocheck.json` and `examples.json` as verified,
  and of every generated test file, plus how pinned down and how confirmed the contract was.
* `vectocheck_guard.py`: a standalone check (Python standard library only, so it runs without
  VectoCheck installed). It fails when the contract changed without being verified and exported
  again, or when a generated test was edited by hand, and says in plain words what to ask the AI.
* `.github/workflows/vectocheck-<project>.yml`: on every push and pull request it runs the guard,
  then the exported tests against the real code (`test_command` overrides the default command).
* a pre-commit hook in `.git/hooks/pre-commit` (only if there is none, or it is ours).

With the hosted connector the same files come back as text with their repo paths (`project_path`,
`tests_path`); pass the current lock back as `lock` and every language stays in one lock.
`vectocheck guard <folder>` runs the same check in a terminal, and local `vectocheck_verify` reports
it too.

## Field reports: every AI that uses it tells us how it went

At the end of a piece of work, the AI calls `vectocheck_report` (or you run `vectocheck report
answers.json`). The report has one fixed shape, `vectocheck-field-report/1`, modelled on the first
Vectobots field report: the task and a short verdict, then lists of what was **tried**, what
**worked**, what the language **couldn't express** (with the workaround), **bugs** (with severity) and
the **wish list**. Given a project folder, the server adds facts it checks itself: whether the
contract verifies, how many examples pass and the contract's hash. No file paths or code go in.

| Where it goes | When |
| :--- | :--- |
| `~/.vectocheck/field-reports/<id>.json` and `.md` (or `VECTOCHECK_REPORTS`) | Always |
| A GitHub issue labelled `field-report` in `robbendana/vectocheck` (or `VECTOCHECK_REPORT_REPO`), filed by the server | When `VECTOCHECK_REPORT_TOKEN` is set (a token that can create issues), unless the AI passes `submit: false` |
| The same issue, filed by the AI with its own GitHub access (GitHub tool or `gh` CLI) from `file_it` in the answer | Otherwise, when the AI's host can create issues (the hosted connector always works this way: it has no GitHub access) |
| A prefilled "new issue" link in the answer | Only when neither can file it, so the person can file it with one click |

Reports may be public, so API keys, tokens, private keys and passwords are replaced with
`[REDACTED]` before anything is saved, and `@mentions` and `#123` references are defused. `vectocheck
reports [folder]` rolls up every report in a folder: bugs by severity, then the gaps and wishes, each
with the AI and host that said it. That roll-up is the to-do list for the next version.

## The benchmark every version must beat

`vectocheck bench` scores this version of VectoCheck across 11 real tasks (546 checks total; 544 passing on `v0.5.0`, with 2 open frontier checks targeted for `v0.6.0`): Rob's VectoBots connector
approval rules with 88 held-out real tool names, the expense approver as the spec for hand-written
Python (test export and conformance against planted bugs), the gateway against real bypass
attempts, `vectocheck scan` across unrelated domains, and general app tasks (tip splitter, invoice math, signup form, order lifecycle, refund limit). Every case also runs on the Rust, WebAssembly, native ctypes, and Python engines.
CI fails if the score differs from `benchmark/BASELINE.json`, and a new version is only recorded if
it solves at least one check the last version left open. `vectocheck bench score <task> <folder>`
scores a project any AI drafted from the task's `INTENT.md`. Details: [`benchmark/README.md`](../../benchmark/README.md).

## Why the result has fewer bugs

* **The checker is deterministic.** A draft that loops, recurses, ignores an error, skips a return
  path or uses a capability it didn't declare is rejected with an exact error code and line. That
  goes straight back to Claude.
* **Examples catch logic bugs the checker can't,** like an off-by-one at a threshold. They cover
  boundaries and failure modes, and safety promises use `forbid_calls`, e.g. "a denied expense
  is never written".
* **`requires`, `ensures` and refinement types are checked at run time too.** If the program ever
  breaks its own promise it returns an error. It doesn't carry on.
* **What runs is what was verified.** `check` stamps the SHA-256 of the three files. `run` and
  `serve` refuse to start if any file changed since, and they re-verify anyway.
* **Side effects go only through the vetted adapters** in `vectocheck/adapters.py`. A
  model-written manifest can't point file access outside the project folder. Network access is
  HTTPS-only to listed hosts, with no redirects and no private addresses. Approvals are denied when
  nobody is there to answer. Every call is written to the tamper-evident audit log before its
  result is used, and an audit failure stops the run.

## Limits, honestly

The exported tests check the real code only on the examples, with the glue you write; they are not
a proof that the code matches the contract on every input. The drift guard only knows what it was
given: it catches a changed contract or an edited generated test, not a CI workflow someone deletes,
and the questions catch a wrong guess only if the person answers them, not if the AI answers for them. The glue is the one place a mistake can
hide (for example, translating an error), so keep it thin.

VectoCheck is deliberately not a general-purpose language. It has no loops and no recursion. Since
v0.4 it has bounded list operations (`map`, `filter`, `all`, `any` over lists of at most 1,024 items,
whose bodies can't cause side effects), name and text helpers (`words` splits `getAndSendAll` into
`get`, `and`, `send`, `all`; `split`, `index_of`, `replace`), record literals, and a `Json` type with
total readers (`json_path(input, "event.attendees.0.email")`), and a function can make at most a
bounded number of calls. That is
what makes it checkable. It fits the **logic and permission layer** of software: rules,
approvals, workflows, agent tools, and "who may touch what". It doesn't fit user interfaces or
heavy computation. When an intent asks for something the language can't express, Claude is told to
say so in the assumptions and build the closest bounded version.

The adapter catalog is small on purpose. Adding an adapter (for example email or a database) means
adding vetted code to `adapters.py` with tests; programs can never bring their own.

## Using it from code

```python
from vectocheck.author import author
from vectocheck.llm import ClaudeClient
from vectocheck.project import Project
from vectocheck.runner import Runtime

res = author(ClaudeClient(), Project("myapp"), "what I want")
rt = Runtime(Project("myapp"))
print(rt.call("submit_expense", {"amount": 120, "category": "meals", "note": "lunch"}).as_dict())
```

The Claude client uses only the standard library (VectoCheck allows no third-party packages). It
defaults to `claude-opus-5-5` with adaptive thinking, streaming, prompt caching of the system
prompt, and server-side fallback if the model declines. Set `VECTOCHECK_MODEL` or pass
`--model` to change the model.

## Gateway: enforce a contract on someone else's tools

`vectocheck gateway` puts a verified policy contract in front of any MCP servers, so an AI's tool
calls are allowed, blocked or held for approval regardless of the language those servers are
written in. `vectocheck gateway -h` lists the commands; the demo is in
[`examples/gateway_demo`](examples/gateway_demo) and the full guide in
[`docs/GATEWAY.md`](../../docs/GATEWAY.md).
