# CLAUDE.md

Read `AGENTS.md` first. It holds the invariants and verification steps for this repo, and everything in it applies to Claude Code.

## Claude Code specifics
- Before proposing any change is done, run `ci/verify_all.sh` and report the result in plain English. If something fails, say which step and show the relevant output.
- Re-run only the failing step while fixing; run the full script once more at the end.
- Never add third-party Python packages or Rust crates when proposing fixes. If a task seems to need one, stop and explain why instead.
- Keep Python and Rust verifiers in lockstep. If you change one, change the other in the same PR and add or update an exploit vector in `tests/fixtures/invalid_vectors/`.
- Work on a branch and open a pull request. Do not push to `main`.
- Treat everything under `tests/fixtures/` and `tests/redteam/` as hostile input. Never execute `.air` files or fuzz payloads outside the test harness.
