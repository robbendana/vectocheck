<div align="center">

<img src="docs/assets/vectocheck-hero.png" alt="VectoCheck: Build-time rule checker and runtime Allow / Ask Human / Block MCP safety gateway" width="100%" />

<br />

<img src="docs/assets/vectocheck-logo.svg" alt="VectoCheck Logo" width="60" height="60" />

# VectoCheck

**Check business rules in your code before you ship, and guard live AI tool calls before they run.**

[![ci-verify](https://github.com/robbendana/vectocheck/actions/workflows/ci-verify.yml/badge.svg)](https://github.com/robbendana/vectocheck/actions/workflows/ci-verify.yml)
[![fuzz-adversarial](https://github.com/robbendana/vectocheck/actions/workflows/fuzz-adversarial.yml/badge.svg)](https://github.com/robbendana/vectocheck/actions/workflows/fuzz-adversarial.yml)
[![rust-zero-dep-audit](https://github.com/robbendana/vectocheck/actions/workflows/rust-zero-dep-audit.yml/badge.svg)](https://github.com/robbendana/vectocheck/actions/workflows/rust-zero-dep-audit.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-F59E0B.svg)](LICENSE)
[![Dependencies: Zero](https://img.shields.io/badge/Dependencies-Zero-10B981.svg)](ci/check_zero_deps.py)
[![Hosted MCP: Live](https://img.shields.io/badge/Hosted%20MCP-Live-0f766e.svg)](https://vectocheck.vercel.app)
[![Benchmark: 546/547](https://img.shields.io/badge/Benchmark-546%2F547-10B981.svg)](benchmark/README.md)

[In Plain English](#in-plain-english) · [Two Modes](#two-ways-to-use-vectocheck) · [Point MCP at Your Code](#how-to-point-the-mcp-at-your-code-and-what-you-get) · [When to Use It](#when-to-use-it-vs-when-to-skip-it) · [Live Gateway Demo](#track-2-guard-live-agent-calls-with-the-mcp-gateway) · [Architecture](#under-the-hood)

</div>

---

## In Plain English

**If you use AI to build software or automate work, plain chat instructions wear out fast.**

Telling an AI in chat "never refund more than $500 without asking me" works like a sticky note on a desk. Once the thread grows, the model forgets edge cases, misreads boundaries, or gets nudged by untrusted text inside an email or web page.

VectoCheck is a tiny, loop-free rule language (`.air`), an automated contract checker, and a local MCP proxy built for software rules that touch money, approvals, user roles, or data safety. You can use it in two distinct ways. First, you can connect the hosted build-time MCP at `https://vectocheck.vercel.app` so your AI audits code, asks plain-English edge-case questions, and exports permanent regression tests. Second, you can run `vectocheck gateway` locally in front of live MCP servers so every real tool call passes an **Allow**, **Ask Human**, or **Block** rule check and writes to a hash-chained audit log before running. Zero third-party packages sit under the hood.

---

## Two Ways to Use VectoCheck

People sometimes confuse the hosted URL (`https://vectocheck.vercel.app`) with the runtime proxy. They solve different jobs:

| | Track 1: Check Your Code & Rules (Build-Time MCP) | Track 2: Guard Live Agent Calls (Runtime MCP Safety Gateway) |
| :--- | :--- | :--- |
| **Where it runs** | [`https://vectocheck.vercel.app`](https://vectocheck.vercel.app) (free, zero install, no sign-in) or local `bin/vectocheck mcp` | Local `bin/vectocheck gateway run` (stdio), `vectocheck gateway serve` (HTTP), or token-gated `/mcp` demo |
| **What it DOES** | Scans repos for business rules, turns plain-English intent into `.air` contracts, runs mutation checks, asks "is this what you meant?" questions, builds shareable HTML reports, and exports native unit tests + CI drift guard | Sits between an AI agent and downstream MCP servers (email, payments, databases, GitHub). Checks every live tool call against a verified `.air` policy (**Allow**, **Ask Human**, **Block**), enforces session budgets, pins tool definitions, and writes a hash-chained audit log first |
| **What it does NOT do** | Does **not** intercept live emails, payments, or database calls at runtime, store your code, or run anything on your machine (local `vectocheck mcp` adds folder tools `save`, `run`, `audit`, `conform`, `doctor`) | Not meant for auditing an existing app repository or generating unit tests. Use Track 1 at build time, then run Track 2 when live agents call external tools |
| **Tools / interface** | 12 stateless MCP tools hosted (17 locally) plus 4 built-in playbooks | MCP proxy over stdio or Streamable HTTP with `decide(GatewayCall) -> Result[Verdict, String]` |

<img src="docs/assets/vectocheck-architecture.png" alt="VectoCheck Two-Layer Protection Architecture: Build-Time Contract Guard and Runtime MCP Safety Gateway" width="100%" />

```mermaid
flowchart LR
    A["Build Time (Track 1)<br/>Claude · ChatGPT · Codex · Antigravity"] -->|"vectocheck.vercel.app (12 MCP tools)"| B["Scan Code · Verify .air Rules<br/>Ask Owner · Mutate · Export Tests"]
    C["Runtime (Track 2)<br/>AI Agent Calling Live Tools"] -->|"vectocheck gateway run (local proxy)"| G["Verified .air Policy + Audit Log<br/>Allow · Ask Human · Block"]
    G -->|"Allowed or approved"| D["Downstream MCP Servers<br/>Mail · Payments · DB · GitHub"]
```

---

## How to Point the MCP at Your Code and What You Get

### Step 1: Connect the Build-Time MCP (`https://vectocheck.vercel.app`)

Paste **`https://vectocheck.vercel.app`** into your AI tool. Nothing installs on your machine, no sign-in is needed, and nothing you send is saved between calls.

**Fastest zero-terminal prompt** (paste into Claude Code, ChatGPT, Codex, or Antigravity):

```text
Connect VectoCheck from https://github.com/robbendana/vectocheck (or https://vectocheck.vercel.app for zero-install hosted tools) and set it up for my coding tool following docs/SETUP.md.
```

Or add the connector manually:

<details open>
<summary><b>Claude Web, Desktop &amp; Claude Code</b></summary>

* **Claude Web / Desktop (3 clicks):** Open **Settings -> Connectors -> Add custom connector**, name it `VectoCheck`, paste `https://vectocheck.vercel.app`, and switch it on in the chat tools menu.
* **Claude Code (CLI):**
  ```bash
  claude mcp add --transport http vectocheck https://vectocheck.vercel.app --scope user
  ```

</details>

<details open>
<summary><b>ChatGPT (Web &amp; Desktop)</b></summary>

1. Open **Settings -> Apps & Connectors** (turn on Developer mode if shown) and click **Create**.
2. Name it `VectoCheck`, paste `https://vectocheck.vercel.app`, set Authentication to **None**, and save.
3. Switch **VectoCheck** on inside your chat tools menu.

</details>

<details open>
<summary><b>OpenAI Codex (CLI &amp; App)</b></summary>

```bash
codex mcp add vectocheck --url https://vectocheck.vercel.app
```

Or add this block to `~/.codex/config.toml`:

```toml
[mcp_servers.vectocheck]
url = "https://vectocheck.vercel.app"
```

</details>

<details open>
<summary><b>Google Antigravity &amp; Other MCP Clients (Cursor, Windsurf, VS Code, Cline)</b></summary>

Add this to `~/.gemini/config/mcp_config.json` (Antigravity) or your editor's MCP settings:

```json
{
  "mcpServers": {
    "vectocheck": {
      "url": "https://vectocheck.vercel.app"
    }
  }
}
```

</details>

For full local setup (including Windows PowerShell commands, the 4 local skills, and local hooks), see [`docs/SETUP.md`](docs/SETUP.md) and [`docs/CONNECTOR.md`](docs/CONNECTOR.md).

### Step 2: Point Your AI at an Existing Repo or a New Rule

Once connected, paste either prompt directly into your chat:

* **To audit existing code:**
  ```text
  Scan this codebase with VectoCheck and tell me which rules need protecting.
  ```
* **To lock down a new business rule before writing code:**
  ```text
  Use VectoCheck to check my refund rules: up to 30 days, never more than what the customer paid, and anything over $500 asks a manager first.
  ```

### Step 3: What You Get Back

1. **Coverage share and plain-English questions (`vectocheck_scan` + `vectocheck_confirm`):** VectoCheck inspects your repo, picks out rule-shaped logic (limits, formulas, role checks, state transitions, destructive tool calls), and tells you what share of the codebase it covers (for example, *"VectoCheck can protect about 12% of your app"*). Next, it asks up to five A-or-B questions in everyday words (*"Is this what you meant?"*) so you confirm edge cases yourself without reading code.
2. **Shareable HTML and Markdown report (`report: true` / `--report`):** Passing `report: true` to `vectocheck_scan` (or running `bin/vectocheck scan <folder> --report <out>`) creates `vectocheck-report.html` and `vectocheck-report.md`. Non-technical founders can tick Yes or No on every assumed rule and copy the ready-made fix prompt at the bottom into any AI coding tool.
3. **Mutation stress-test score (`vectocheck_verify` + `vectocheck_mutate`):** Passing examples can still hide loose checks. VectoCheck mutates operators (`>=` to `>`), boolean logic (`and` to `or`), and word lists, then prints a score such as *"Verified, but not complete: 85% pinned down, 2 gaps left"* alongside any vacuous rules that never fail.
4. **Exported unit tests and CI drift guard (`vectocheck_export_tests`):** Exports standard-library tests for Python (`unittest`), TypeScript (`node:test`), Go (`testing`), Rust (`#[test]`), or neutral JSON (`vectocheck-testvectors/1`), plus `vectocheck.lock.json`, `vectocheck_guard.py`, and a GitHub Actions workflow. Once exported, CI catches future AI regressions without spending AI tokens.

### Real Proof: VectoBots Case Study

We tested VectoCheck on live VectoBots connector code (`review.rs`), which decides when an AI connector tool call runs automatically or pauses for an approval card ([`docs/case-studies/CASE_STUDY_MAP.md`](docs/case-studies/CASE_STUDY_MAP.md), [`docs/case-studies/vectobots-ab-test.md`](docs/case-studies/vectobots-ab-test.md)):

| Measure | Measured result |
| :--- | :--- |
| **Live bugs exposed** | **23 of 49** exported Rust tests failed on live code (`get_delete`, `get_pay`, `search_and_forward` skipped approval because they started with a read verb) |
| **Fix size & outcome** | **1-line fix** in `review.rs` made **49 of 49** exported tests pass (full suite: 1,628 passed, 0 failed) |
| **Mutation hardening** | Coverage rose from 18–40% to **217 of 217** mutations caught (100%), exposing 2 mislabelled tool names and 13 dead words in the spec |
| **Regression cost (A/B test, n=1)** | Catching 5 refactor bugs took plain AI **807,751 tokens** (~160k per check); exported VectoCheck tests caught all 5 at **0 AI tokens** in 15–48 seconds each |

---

## When to Use It vs When to Skip It

`vectocheck_triage` scores every change automatically, so you never have to guess:

| Situation | Triage verdict | Why |
| :--- | :--- | :--- |
| Money math, refunds, pricing, invoices, discounts | **FULL** | Catches off-by-one thresholds, rounding slips, and Int32 overflows before billing ships |
| AI agent tool calls (`send`, `delete`, `pay`, `share`) | **FULL** | Pins word rules, argument shapes, and approval boundaries across all tool spellings |
| Roles, permissions, signups, order lifecycles | **LIGHT / FULL** | Checks state transitions (`Pending` to `Shipped`), email/password rules, and role boundaries |
| CSS, UI layout, colors, marketing copy, text tweaks | **SKIP** | Visual and copy tasks have no rule logic; VectoCheck steps out of the way |
| Server uptime, latency, retry/race timing | **Out of scope** | Use load testing, monitoring, idempotency keys, or temporal model checking (TLA+) |

---

## Track 2: Guard Live Agent Calls with the MCP Gateway

When you want an actual **Allow / Ask Human / Block** firewall between an AI client and real MCP servers, run `vectocheck gateway` locally. Every call hits `decide()` in a capability-free `.air` policy and writes to a hash-chained audit log (`audit.jsonl`) *before* reaching the downstream server.

Here is how the built-in email and payments demo (`tools/vectocheck/examples/gateway_demo/policy.air`) handles live requests:

| What the AI tries to do | Verdict | What happens |
| :--- | :--- | :--- |
| Email a teammate (`sam@acme.test`) | **ALLOW** | Forwarded unchanged (up to 5 per session) |
| Email an outside address (`stranger@evil.example`) | **ASK HUMAN** | Held until a human approves that exact call |
| Send a $50 payment to `acct-42` | **ALLOW** | Whole dollars/cents up to $100 run automatically (up to 10 per session) |
| Send a $500 payment to `acct-42` | **ASK HUMAN** | Amounts from $100.01 to $1,000.00 pause for sign-off |
| Pay $1,500, leak a password, or close an account | **BLOCK** | Stopped immediately; the downstream server never sees it |

Try the mock demo locally with nothing real sent:

```bash
bin/vectocheck gateway check tools/vectocheck/examples/gateway_demo/vectocheck-gateway.json
bin/vectocheck gateway run tools/vectocheck/examples/gateway_demo/vectocheck-gateway.json
```

See [`docs/SETUP.md`](docs/SETUP.md) for Windows PowerShell, Claude Code, Codex, and Antigravity wiring, and [`docs/GATEWAY.md`](docs/GATEWAY.md) for human approval modes (`elicit`, `queue`, `/admin`), tool-definition pinning (`gateway lock`), and token-gated HTTP hosting (`/mcp`).

---

## The 4 Built-In Skills and Local Plugin

Cloning the repository (Python 3.11+, zero external packages) unlocks all 17 local MCP tools (adding `vectocheck_save`, `vectocheck_run`, `vectocheck_audit`, `vectocheck_conform`, `vectocheck_doctor`), local `.vectocheck/` audit trails, and 4 portable workflow skills in [`skills/`](skills):

| Skill | What it does |
| :--- | :--- |
| `contract-first` | Turns plain-English rules into a verified `.air` contract and examples before code is written |
| `vectocheck-scan` | Scans an existing codebase to find rule-shaped logic VectoCheck can protect |
| `vectocheck-harden` | Runs mutation checks until examples pin down 100% of edge cases |
| `vectocheck-review-code` | Exports native tests (Python, TypeScript, Go, Rust) and a drift guard to keep shipping code honest |

* **Claude Code (Plugin: installs local MCP, all 4 skills, and auto-verify hooks):**
  ```text
  /plugin marketplace add robbendana/vectocheck
  /plugin install vectocheck@vectocheck
  ```
  Verify with `bin/vectocheck doctor` (or ask Claude to call `vectocheck_doctor`):
  ```text
  VectoCheck 0.6.0: OK (Python 3.12, verifier and runtime load, plugin pinned 0.6.0); hooks ON (...)
  ```
  Hooks re-verify whenever a contract, manifest, or examples file changes and block finishing while a contract fails. Set `VECTOCHECK_HOOKS=off` to disable hooks.
* **Codex and Antigravity:** Copy-paste local MCP and skill commands (including Windows PowerShell) are in [`docs/SETUP.md`](docs/SETUP.md).

---

## Under the Hood

VectoCheck (`.air`) is a decidable, capability-safe intermediate representation for software rules and AI agent harnesses: strict DAG call graphs, no loops or recursion, explicit `effects [...]`, and `Result[T, E]` totality. The repository holds the formal spec, two parser-based static verifiers (Python and zero-dependency Rust), two interpreters with identical semantics (Python reference runtime and zero-dependency Rust engine compiling to native C ABI and WebAssembly), a local trace inspector, and an adversarial red-team suite.

The contract is the program: `specs/contracts/agent_harness.air` is verified first, then interpreted step by step without a hand-written harness beside it. All Python packages target Python 3.10+ (3.11+ for `vectocheck` CLI/MCP/Gateway) with zero third-party packages. The Rust crate has zero external crates.

<img src="docs/assets/vectocheck-verification-graph.png" alt="Dual-Engine Verification and Differential Parity across Python, Rust, WebAssembly, and C ABI" width="100%" />

## Layout

| Path | Contents |
| :--- | :--- |
| `specs/` | v0.3 EBNF grammar, formal decidability spec, canonical `agent_harness.air` contract |
| `verifiers/python/` | `vectocheck_py`: lexer, parser, AST checker, and `vectocheck-verify` CLI |
| `verifiers/rust/` | `vectocheck-validator` crate, `vectocheck-check` verifier CLI, and `vectocheck-run` execution engine |
| `runtimes/python/` | `vectocheck_runtime`: reference interpreter, host capabilities, SQLite FTS5 vault, tamper-evident audit log |
| `runtimes/engine/` | Embeddable Rust engine as WebAssembly (JS/TS binding) and native shared library (Python ctypes binding, C ABI) |
| `inspector/dashboard/` | `vectocheck_dashboard` loopback trace inspector (per-write approval UI showing exact `title`, `body`, and SHA-256 before writes execute) |
| `tools/vectocheck/` | `vectocheck` CLI, scanner, mutator, test exporter, drift guard, hosted/local MCP server |
| `tools/vectocheck/vectocheck/gateway/` | Track 2 runtime MCP safety gateway (stdio and Streamable HTTP); demo in `tools/vectocheck/examples/gateway_demo/` |
| `benchmark/` | 11 benchmark tasks recorded in `BASELINE.json` (`546/547` on `v0.6.0`: solved static expression typing `E_TYPE_MISMATCH` and property-based `ensures` falsification `X_ENSURES_VIOLATED`; 1 open `v0.7.0` frontier check) |
| `api/`, `vercel.json`, `deploy/vercel/` | Vercel entry points for Track 1 hosted tools (`/`, `/mcp-tools`, `/api/tools`, `/healthz`) and Track 2 token-gated gateway demo (`/mcp`, `/admin`, `/api/mcp`, `/api/mock`) |
| `.claude-plugin/`, `skills/`, `commands/`, `hooks/`, `bin/` | Claude Code plugin, marketplace, auto-verify hooks, and 4 portable `SKILL.md` playbooks |
| `tests/redteam/` | End-to-end red-team tests, 250-iteration property fuzzer, Python/Rust verifier and runtime differential fuzzers |
| `tests/fixtures/invalid_vectors/` | 71 exploit `.air` files both verifiers must reject with the code listed in `EXPECTED.tsv` |
| `tests/fixtures/valid_vectors/` | 5 valid `.air` files both verifiers must accept |
| `docs/` | `SETUP.md`, `CONNECTOR.md`, `GATEWAY.md`, `ARCHITECTURE.md`, `RELEASING.md`, `GENERALITY_AUDIT.md`, `VECTOCHECK_ASSESSMENT.md`, `INDEPENDENT_ASSESSMENT.md`, `case-studies/`, `redteam/`, `assets/` |
| `.github/` | `CODEOWNERS`, issue template, and workflows: `ci-verify.yml`, `fuzz-adversarial.yml`, `rust-zero-dep-audit.yml`, `release-to-vercel.yml` |
| `ci/` | `verify_all.py` (Windows/macOS/Linux), `verify_all.sh`, `check_vectors.sh`, and `check_zero_deps.py` |
| `BRAND.md`, `CONTRIBUTING.md`, `SECURITY.md`, `CLAUDE.md`, `AGENTS.md` | Brand kit, contributor rules, security policy, and assistant invariants |

## Running everything locally

One command runs every check in the same order as CI (use `python ci/verify_all.py` on Windows, macOS, or Linux, or `ci/verify_all.sh` on POSIX):

```bash
python ci/verify_all.py   # or ci/verify_all.sh on macOS/Linux
```

Or run step by step (on Windows PowerShell, set `PYTHONPATH` with `;` and use `python`):

```bash
export PYTHONPATH=$PWD/verifiers/python:$PWD/runtimes/python:$PWD/inspector/dashboard

# Verify the canonical contract (passes) and an exploit vector (rejected)
python -m vectocheck_py.cli specs/contracts/agent_harness.air
python -m vectocheck_py.cli tests/fixtures/invalid_vectors/loop_attack.air

# Python unit tests
for d in verifiers/python runtimes/python inspector/dashboard; do (cd $d && python -m unittest discover -s tests -v); done

# Red-team suite and fuzzer
(cd tests/redteam && PYTHONPATH=$PYTHONPATH:. python -m unittest discover -s tests -v)

# Rust validator tests and CLI check
(cd verifiers/rust && cargo test && cargo run --bin vectocheck-check -- ../../specs/contracts/agent_harness.air)

# Verifier differential parity (Python vs Rust on 3,000 mutations)
(cd verifiers/rust && cargo build) && python tests/redteam/fuzz/differential_fuzzer.py verifiers/rust/target/debug/vectocheck-check 3000

# Runtime differential parity (Python vs Rust engine)
python tests/redteam/fuzz/runtime_differential_fuzzer.py verifiers/rust/target/debug/vectocheck-run 400

# WebAssembly + native builds and JS/TS + Python bindings (see runtimes/engine/README.md)
runtimes/engine/build.sh && node --test runtimes/engine/tests/engine.test.mjs

# Benchmark regression gate (after engines are built; see benchmark/README.md)
bin/vectocheck bench check
```

The runtime, dashboard, CLI tools, and red-team suites import `vectocheck_py` directly because the runtime has no second parser, so `PYTHONPATH` must include `verifiers/python`.

## Audit log key

Set `VECTOCHECK_AUDIT_KEY` (hex, at least 32 hex characters) before starting the dashboard or gateway to make the audit log HMAC-keyed. Without it, the log still detects edits, truncation, or deletion through its SHA-256 chain and `.head` anchor, though someone with write access to both files could rebuild them together.

---

## The Vecto Lineup, Contributing, Security and License

Part of the open-source Vecto lineup by Roberto J. Bendana: **VectoBots** (multi-agent workspace), **VectoSpec** (workflow guardrails and shared memory), and **VectoCheck** (verified rule checker and Allow / Ask / Block MCP safety gate).

* [CONTRIBUTING.md](CONTRIBUTING.md) · [SECURITY.md](SECURITY.md) · [BRAND.md](BRAND.md) · [LICENSE](LICENSE) (MIT License, Copyright © 2026 Roberto J. Bendana)
