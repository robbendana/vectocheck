# Caught-bug log

One row per bug VectoCheck found (or missed) on **real code**. Benchmark bugs do not go here.
This log is the evidence behind [CASE_STUDY_MAP.md](CASE_STUDY_MAP.md); target 10 real case studies
by 2027-02-28.

How to add a row: copy the last row, fill every column, and link the field report or PR. Use a bug
class from section 3 of the map. Put `missed` in Result when VectoCheck let a bug through, and add
that bug to `benchmark/` as a `frontier-` check.

| Date | Product | Rule | Bug class | Result | How found | Severity | Fix size | Time spent | Status | Link |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 2026-11-28 | Vectobots | Connector tool approval (go / ask) | Approval skipped; disguised compound actions | caught: 23 of 49 exported tests failed on live code | `export-tests --lang rust` run against `review.rs` | High (deletes, payments, sends without approval) | 1 line | about 1.25 h | Fix passing (49/49, suite 1,628/0); awaiting review sign-off | Vectobots field report, 2026-11-28 |
| 2026-11-28 | Vectobots | Same | Weak tests; vacuous rules | caught: coverage 18-40% raised to 217/217; 2 rules never seen failing | `mutate` | Medium | examples added | included above | Done | Same report |
| 2026-11-28 | Vectobots | Same | Over-asking (safe) | caught, not fixed: `get_draft`, `whoami`, `download_*` ask | contract vs live diff | Low (approval fatigue) | not changed | included above | Open | Same report |
| 2026-11-28 | Vectobots | Argument-based rules (Calendar guests, SQL text) | Rules over argument contents | not covered: needs an adapter | field report | unknown | n/a | n/a | Open gap | Same report |
| 2026-11-28 | Vectobots | Connector tool approval (go / ask), A/B vs plain AI | Approval skipped; regressions | caught: known bug found by both arms; 5 of 5 regressions caught by exported tests at 0 tokens | head-to-head, see doc | High | n/a | about 1 h | Measured, n=1 | [vectobots-ab-test.md](vectobots-ab-test.md) |

## Rate tracker

Every rule run through VectoCheck on real code, whether or not it found anything.

| Rules checked | Rules with a real bug found | Rate |
| ---: | ---: | ---: |
| 1 | 1 | not meaningful yet (need 30) |
