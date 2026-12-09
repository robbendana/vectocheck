# The VectoCheck benchmark

Real tasks that every new version of VectoCheck must beat. It exists so that each round of the
feedback loop (an AI uses VectoCheck on real code, reports what went wrong, we improve it) can be
shown to make things better and never quietly worse.

```bash
bin/vectocheck bench run            # score this version on every task (add -v for every check)
bin/vectocheck bench check          # the CI gate: must match BASELINE.json exactly
bin/vectocheck bench record         # raise the bar after an improvement (refuses regressions)
bin/vectocheck bench score <task> <folder>   # score a project an AI drafted from the task's INTENT.md
bin/vectocheck bench list
```

Build the engines first (`runtimes/engine/build.sh` and `cd verifiers/rust && cargo build`), or the
engine checks fail. `--engines none` skips them for a quick local run; the gate ignores skipped
checks, and `record` refuses to run with any.

## What gets scored

A task is a folder in `tasks/` with a `task.json` listing its checks. Each check is one yes/no
question about this version, and the score is how many pass.

| Task | What it is | Checks |
| :--- | :--- | ---: |
| `vectobots-connector-approval` | Rob's VectoBots go / ask / always-ask rules for connector tool calls, with 88 held-out real tool names from Gmail, Calendar, Drive, Slack, GitHub and SQL tools (camelCase, `get_and_send_all`, attendees given as a string, SQL column names that look like commands) | 105 |
| `expense-export-and-conformance` | The expense approver as the spec for hand-written Python: exported tests and `vectocheck conform` must pass on the real code and catch 5 planted bugs in it (including a crash), and drift must be detected | 35 |
| `gateway-mail-and-payments` | The gateway policy against 23 normal example calls, 31 real bypass attempts (recipient smuggling, look-alike domains, newline injection, secrets, amount parsing, oversized arguments), and 5 invalid policies it must refuse to load | 59 |
| `vectobots-approval-kinds` | The second VectoBots field report: which approval card (delete, payment, public share, send, change) each connector tool name gets, with shared word lists as named constants, `check_out` caught by `words_plain`, 36 held-out real names, and every mutant caught. Added open on 0.3.0 (no constants); solved by 0.4.0 | 42 |
| `vectobots-go-or-ask` | The second round of the VectoBots field report: a rule that only cares about go or ask, whatever the approval card says. One table per outcome with `{"ok_kind": ...}`, label-only mutants are not gaps, a forgotten send or write word still is, 36 held-out real names. Added open on 0.4.0 (no `ok_kind`); solved by 0.5.0 | 44 |
| `tip-splitter` | The first project built end to end in Claude Code with the plugin: text people type, division at the Int32 limit | 25 |
| `calc-invoice-total` | A calculation with no capabilities: percent discount, tax in basis points rounded half up, nothing may overflow at the biggest values, every range limit at and one past its edge. Not an approval project | 41 |
| `form-signup-check` | A form check: email shape (dots before the @ are fine), password length, typed age. The first draft wrongly rejected `john.doe@example.com`; the held-out real-looking addresses catch that. Not an approval project | 47 |
| `state-order-lifecycle` | A state machine over typed states and events: all 56 state-and-event pairs checked, and state names such as `pending` are only states. Not an approval project | 72 |
| `limit-refund` | A money limit with one capability that must not be called when refused: never more than what is left, never after 30 days, a failing provider. Not an approval project | 30 |
| `scan-any-codebase` | Point anything at `vectocheck scan`: game scripts, UI form and control rules, billing code, agent tools, plain descriptions, and noise rejection when code has no rules. Not an approval project | 47 |

**Keep the mix honest.** Real feedback tends to come from one project at a time, so the benchmark must not lean
on it. Originally five of six tasks were approval or tool-policy shaped. Now **6 of 11 tasks** are not (the repo scanner, the tip splitter, a calculation, a form, a state machine, and a money limit), totaling **547 checks** (`546` passing on `v0.6.0`, `1` open frontier check for `v0.7.0`). When a field report adds a
task, add one of a different kind beside it, and restate the fix without that project's words.

The kinds of check, all defined in `tools/vectocheck/vectocheck/bench.py`:

* **verifies**: the reference project passes `vectocheck check`.
* **holdout**: one check per held-out case, in the `examples.json` format (tables and properties
  work). These cases are never shown to a drafting model.
* **engines**: the native Rust engine, the WebAssembly build in Node, and the ctypes library must
  each give exactly the Python interpreter's value and capability calls on every case.
* **bugs**: a planted bug (an exact text replacement in the contract) that `vectocheck check` must
  catch with the task's own examples.
* **mutation**: the mutation check leaves at most N survivors. With `max_vacuous`, also at most M
  vacuous rules (`requires`, `ensures` or properties never seen failing on an example or a mutant).
* **export** and **conform**: exported native tests and conformance must pass on the real code and
  fail on each planted bug in it.
* **gateway** and **gateway_refuses**: the gateway's verdict on each call, and policies it must
  refuse to start with.

Every check runs on a temporary copy, so the task folders are never written to.

## The bar, and how a version beats it

`BASELINE.json` records, for each task, which checks pass, which are still open, and a SHA-256 of
the task's files. It also keeps a history: one line per recorded version.

* `bench check` (run by `ci/verify_all.sh` and the `ci-verify` workflow) fails if anything differs
  from the baseline. A check that passed and now fails is a **regression**. An open check that now
  passes is an improvement, and it fails the gate too until someone runs `bench record`, so the bar
  only ever goes up. A task added, removed or edited, or a new version number, also has to be
  recorded.
* `bench record` refuses a regression. If a check is truly obsolete, `--retire task::check` accepts
  it and writes that into the history for everyone to see.
* When the version in `tools/vectocheck/vectocheck/__init__.py` changes, `bench record` refuses
  unless the new version **passes everything the old one passed and solves at least one check that
  was open** for the old one. A new task that already passes does not count, because it was never
  open for the old version.

### Frontier checks

Checks whose id contains `frontier-` were written as targets no version had solved yet. Version
0.3.0 solved two of them with the reachability check (`X_UNREACHED_BRANCH`: every `return` must be
reached by an example):

* `vectobots-connector-approval::bug/wrong-type-in-rare-branch` and
  `expense-export-and-conformance::bug/wrong-type-in-rare-branch` (renamed from `frontier-...` once solved): a branch no example
  reaches returns the wrong type. `check` now refuses the unreached branch. Static expression typing
  (on the roadmap) would also catch the type error itself.

Solved in `v0.6.0` (renamed from `frontier-` / `frontier_` once solved):

* `gateway-mail-and-payments::refuses/policy_type_error.air`: static expression type-checking (`E_TYPE_MISMATCH`) across Python and Rust now refuses mismatched return/operator types up front before a policy ever loads.
* `vectobots-connector-approval::bug/ensures-broken-off-examples`: property-based `ensures` falsification (`X_ENSURES_VIOLATED`) synthesizes edge inputs outside `examples.json` for pure contracts and catches `get_delete_old_logs` breaking `review`'s postcondition.

Still open on `v0.6.0` (targeted for `v0.7.0`):

* `gateway-mail-and-payments::refuses/frontier_policy_ensures_broken.air`: a gateway policy whose `decide` function breaks its own `ensures` clause on a rare branch; gateway `Policy` loading currently runs static verification + interface checks without `ensures` falsification.

## Turning a field report into a task

This is the feedback loop. When an AI (or a person) reports that VectoCheck let a bug through:

1. Add it to a task, or make a new task folder: the reference project, and the bug as a planted
   bug, a held-out case, or a gateway call. Give it an id that starts with `frontier-` if the
   current version gets it wrong.
2. `bench record` on the current version. The new check is recorded as open.
3. Fix VectoCheck, bump the version, and `bench record` again. It is accepted because the new
   version solves a check the old one left open. Then drop `frontier-` from the id if you like
   (that is a task edit, so record once more).

## Scoring a drafted project

Each task with held-out cases has an `INTENT.md` describing what to build and the interface to
match. Give only that file to an AI (Claude Code with the plugin, ChatGPT, VectoBots), let it draft
the project with VectoCheck, then:

```bash
bin/vectocheck bench score vectobots-connector-approval path/to/drafted-project
```

For example, the original `tools/vectocheck/examples/tool_review` scores 85 of 88: it lets
`find_and_replace` go ahead and misses attendees given as a single string or an object. The
benchmark's reference fixes those three.
