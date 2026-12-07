<div align="center">

<img src="docs/assets/vectocheck-hero.png" alt="VectoCheck — Claude Code, Codex, and Antigravity flowing through the Allow / Ask Human / Block Safety Gate" width="100%" />

<br />

<img src="docs/assets/vectocheck-logo.svg" alt="VectoCheck Logo" width="60" height="60" />

# VectoCheck

**Put an Allow / Ask / Block safety gate in front of Claude, Codex, or Antigravity in 60 seconds.**

[![ci-verify](https://github.com/robbendana/vectocheck/actions/workflows/ci-verify.yml/badge.svg)](https://github.com/robbendana/vectocheck/actions/workflows/ci-verify.yml)
[![fuzz-adversarial](https://github.com/robbendana/vectocheck/actions/workflows/fuzz-adversarial.yml/badge.svg)](https://github.com/robbendana/vectocheck/actions/workflows/fuzz-adversarial.yml)
[![rust-zero-dep-audit](https://github.com/robbendana/vectocheck/actions/workflows/rust-zero-dep-audit.yml/badge.svg)](https://github.com/robbendana/vectocheck/actions/workflows/rust-zero-dep-audit.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-F59E0B.svg)](LICENSE)
[![Dependencies: Zero](https://img.shields.io/badge/Dependencies-Zero-10B981.svg)](ci/check_zero_deps.py)
[![Hosted MCP: Live](https://img.shields.io/badge/Hosted%20MCP-Live-0f766e.svg)](https://vectocheck.vercel.app)
[![Benchmark: 544/546](https://img.shields.io/badge/Benchmark-544%2F546-10B981.svg)](benchmark/README.md)

[In Plain English](#in-plain-english) · [60-Second Quick Start](#60-second-quick-start-live-hosted-connector) · [Setup Guide](docs/SETUP.md) · [4 Built-in Skills](#the-4-built-in-skills-and-local-plugin) · [Brand Guide](BRAND.md) · [Architecture](#under-the-hood)

</div>

---

## In Plain English

**If you use AI to help run a business or build software, you do not need to read code to see the problem.**

Telling an AI in chat "never refund more than \$500 without asking me" is like leaving a sticky note on a desk. In a long conversation, the AI forgets the note, guesses at edge cases, or gets tricked by hidden text inside an incoming email.

VectoCheck turns your plain-English business rules into a strict **traffic-light safety gate** checked before anything runs:

* **Green (Allow):** Safe everyday actions go straight through.
* **Yellow (Ask you first):** Risky actions pause until a human taps approve.
* **Red (Block):** Forbidden actions stop immediately with a plain-English reason.

Every single decision is written into a tamper-evident log before the action happens. There are zero third-party packages under the hood.

### Everyday protection without reading code

| What you are doing | What usually goes wrong | How VectoCheck protects you |
| :--- | :--- | :--- |
| **Sending customer emails** | An AI sends messages outside the company or slips extra recipients into one field | Teammate emails go through; outside addresses or sneaky lists pause and ask you first |
| **Approving payments & refunds** | One slipped decimal or prompt trick sends \$5,000 instead of \$50 | Small amounts go through, medium amounts pause for sign-off, and anything over the limit stops cold |
| **Building apps with AI** | Fixing one screen quietly breaks a pricing, signup, or refund rule you fixed yesterday | Turns your rules into automatic safety checks that catch mistakes on every change at zero AI cost |
| **Protecting passwords & accounts** | An AI deletes data or sends an API key in an outgoing message | Blocks secret leaks and dangerous account actions by default unless you explicitly allow them |

### What it looks like in real life

Here is how the built-in email and payments demo handles real requests:

| What the AI tries to do | Decision | What happens |
| :--- | :--- | :--- |
| Email a teammate (`sam@acme.test`) | **ALLOW** | Goes right through (within the session limit) |
| Email an outside address (`stranger@evil.example`) | **ASK YOU FIRST** | Pauses until a human approves that exact email |
| Send a \$50 payment to `acct-42` | **ALLOW** | Goes right through (whole dollars/cents, up to \$100) |
| Send a \$500 payment to `acct-42` | **ASK YOU FIRST** | Over \$100 and up to \$1,000 requires your approval |
| Pay \$1,500, leak a password, or close an account | **BLOCK** | Stopped immediately with a plain-English reason |

<img src="docs/assets/vectocheck-architecture.png" alt="VectoCheck Two-Layer Protection Architecture: Runtime Safety Gate and Contract-First Code Guard" width="100%" />

```mermaid
flowchart LR
    A["AI Agents<br/>Claude Code · Codex · Antigravity"] -->|MCP Tool Call| G["VectoCheck Safety Gate<br/>Verified .air Policy + Hash-Chained Audit Log"]
    G -->|"Safe action"| OK["ALLOW<br/>Runs tool unchanged"]
    G -->|"Risky action"| ASK["ASK HUMAN<br/>Holds for explicit approval"]
    G -->|"Forbidden or tampered"| BLK["BLOCK<br/>Refused with plain reason"]
```

---

## 60-Second Quick Start (Live Hosted Connector)

### Zero-terminal setup (1 sentence to copy and paste)

Paste this single sentence into **Claude Code**, **Codex**, or **Antigravity** and let your agent configure everything for you:

```text
Connect VectoCheck from https://github.com/robbendana/vectocheck (or https://vectocheck.vercel.app for zero-install hosted tools) and set it up for my coding tool following docs/SETUP.md.
```

### Using Claude on the web or desktop? (3 clicks)

Paste **`https://vectocheck.vercel.app`** as a custom connector. Nothing is installed on your computer, no sign-in is required, and nothing you send is stored:

1. Open **Settings**, then **Connectors**, and click **Add custom connector**.
2. Name it `VectoCheck`, paste **`https://vectocheck.vercel.app`**, and click **Add**.
3. Open a new chat, make sure VectoCheck is switched on under the tools menu, and ask in plain English: *"Use VectoCheck to check my refund rules: up to 30 days, never more than what the customer paid, and anything over \$500 asks a manager first."*

### Or add the hosted connector manually (1-line CLI / config)

The hosted connector gives your agent 12 read-only checking tools (`guide`, `scan`, `triage`, `verify`, `explain`, `test`, `mutate`, `corpus`, `confirm`, `export_tests`, `adapters`, `report`) while keeping real actions off your machine.

<details open>
<summary><b>Claude Code</b></summary>

```bash
claude mcp add --transport http vectocheck https://vectocheck.vercel.app --scope user
```

</details>

<details open>
<summary><b>OpenAI Codex (CLI and App)</b></summary>

```bash
codex mcp add vectocheck --url https://vectocheck.vercel.app
```

Or add this to `~/.codex/config.toml`:

```toml
[mcp_servers.vectocheck]
url = "https://vectocheck.vercel.app"
```

</details>

<details open>
<summary><b>Google Antigravity</b></summary>

Add this to `~/.gemini/config/mcp_config.json`:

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

Once connected, try asking your AI: *"Use VectoCheck to scan this repository, show me the rules it can protect, and check what could go wrong."*

For full copy-paste local setup (including Windows PowerShell instructions), see [`docs/SETUP.md`](docs/SETUP.md) and [`docs/CONNECTOR.md`](docs/CONNECTOR.md).

---

## The 4 Built-In Skills (and Local Plugin)

Running locally from a clone (Python 3.11+, zero external packages) adds real execution (`vectocheck_run`, `vectocheck_audit`, `vectocheck_conform`, `vectocheck_save`, `vectocheck_doctor`), local `.vectocheck/` audit trails, and 4 workflow skills in [`skills/`](skills):

| Skill | What it does |
| :--- | :--- |
| `contract-first` | Turns plain-English rules into a verified `.air` contract and examples before code is written. |
| `vectocheck-scan` | Scans an existing codebase to find the rule-shaped code VectoCheck can protect. |
| `vectocheck-harden` | Runs mutation checks until examples pin down 100% of edge cases. |
| `vectocheck-review-code` | Exports native tests (Python, TypeScript, Go, Rust) and a drift guard so real code stays aligned with the contract. |

* **Claude Code (Plugin: installs local MCP, all 4 skills, and auto-verify hooks):**
  ```text
  /plugin marketplace add robbendana/vectocheck
  /plugin install vectocheck@vectocheck
  ```
  Verify the install with `bin/vectocheck doctor` (or ask Claude to call `vectocheck_doctor`):
  ```text
  VectoCheck 0.5.0: OK (Python 3.12, verifier and runtime load, plugin pinned 0.5.0); hooks ON (...)
  ```
  Hooks re-verify whenever a contract, manifest, or examples file changes and block finishing while a contract fails. Set `VECTOCHECK_HOOKS=off` in the environment to disable hooks.
* **Codex (Local MCP + 4 Skills):** Point `~/.codex/config.toml` at `bin/vectocheck mcp` and copy `skills/*` into `~/.agents/skills/` (or `.agents/skills/` per repo). Copy-paste commands are in [`docs/SETUP.md`](docs/SETUP.md).
* **Antigravity (Local MCP + 4 Skills):** Point `~/.gemini/config/mcp_config.json` at `bin/vectocheck mcp` and copy `skills/*` into `~/.gemini/config/skills/` (or `.agents/skills/` per repo). Copy-paste commands are in [`docs/SETUP.md`](docs/SETUP.md).

---

## Try the Allow / Block / Ask Gateway Demo

`vectocheck gateway` sits between your AI agent and any MCP server (email, payments, databases, GitHub), regardless of what language those servers use. Every tool call is checked by a pure, terminating `.air` policy and written to a hash-chained audit log before anything executes.

The repository includes an email-and-payments demo (`tools/vectocheck/examples/gateway_demo/policy.air`) enforcing the exact Allow / Ask / Block rules shown at the top of this page, using local mock servers so nothing real is sent:

```bash
bin/vectocheck gateway check tools/vectocheck/examples/gateway_demo/vectocheck-gateway.json
claude mcp add demo-gateway -- "$PWD/bin/vectocheck" gateway run "$PWD/tools/vectocheck/examples/gateway_demo/vectocheck-gateway.json"
```

See [`docs/SETUP.md`](docs/SETUP.md) for Codex and Antigravity gateway commands, and [`docs/GATEWAY.md`](docs/GATEWAY.md) for custom policies, human approvals, tool-definition pinning, remote HTTP hosting, and the threat model.

---

## Under the Hood

VectoCheck (`.air`) is a decidable, capability-safe intermediate representation for AI agent harnesses: strict DAG call graphs, no loops, no ambient authority, and `Result[T, E]` totality. This repository holds the formal spec, two parser-based static verifiers (Python and zero-dependency Rust), two interpreters with identical semantics (the Python reference runtime and a zero-dependency Rust engine that also compiles to WebAssembly, with JavaScript/TypeScript and Python bindings), a local trace inspector, and an adversarial red-team suite.

The contract is the program: `specs/contracts/agent_harness.air` is parsed, checked, and executed step by step. There is no hand-written harness beside it.

All Python packages target Python 3.10+ (3.11+ for the `vectocheck` CLI/MCP server) with zero third-party dependencies. The Rust crate has zero external crates.

<img src="docs/assets/vectocheck-verification-graph.png" alt="Dual-Engine Verification and Differential Parity across Python, Rust, and WebAssembly" width="100%" />

## Layout

| Path | Contents | Origin |
| :--- | :--- | :--- |
| `specs/` | v0.3 EBNF grammar, formal decidability spec, canonical `agent_harness.air` contract | Package 1 |
| `verifiers/python/` | `vectocheck_py`: lexer, parser, AST checker and `vectocheck-verify` CLI | Package 2 |
| `verifiers/rust/` | `vectocheck-validator` crate and `vectocheck-check` CLI (line-for-line port, same error codes) | Package 6 |
| `runtimes/python/` | `vectocheck_runtime`: contract interpreter, host capabilities, SQLite FTS5 vault, tamper-evident audit log | Package 3 |
| `runtimes/engine/` | Embed a contract in any app: the Rust interpreter as WebAssembly (JS/TS binding) and as a native library (Python ctypes binding, C ABI), plus examples | - |
| `inspector/dashboard/` | `vectocheck_dashboard` loopback trace inspector | Package 4 |
| `tools/vectocheck/` | VectoCheck (`vectocheck` CLI and MCP server): plain-English intent -> drafted `.air` contract -> verified -> run under enforcement | |
| `tools/vectocheck/vectocheck/gateway/` | VectoCheck gateway: verified policy in front of MCP servers (stdio and Streamable HTTP); demo in `tools/vectocheck/examples/gateway_demo/` | |
| `benchmark/` | The benchmark every new VectoCheck version must beat (`544/546` baseline): real tasks (VectoBots connector rules, test export, conformance, engine parity, the gateway), recorded in `BASELINE.json`, plus open "frontier" checks for the next version to solve | |
| `api/`, `vercel.json`, `deploy/vercel/` | Serverless entry points and hosted config for the connector (`/`) and the gateway (`/mcp`) on Vercel | |
| `.claude-plugin/`, `skills/`, `commands/`, `hooks/`, `bin/` | Claude Code plugin, marketplace, and 4 portable `SKILL.md` playbooks | |
| `tests/redteam/` | End-to-end red-team tests, the 250-iteration property fuzzer, the Python/Rust verifier and runtime differential fuzzers | Package 5 |
| `tests/fixtures/invalid_vectors/` | 54 exploit `.air` files both verifiers must reject, with the expected error code for each in `EXPECTED.tsv` | Package 1 |
| `tests/fixtures/valid_vectors/` | `.air` files both verifiers must accept | |
| `docs/SETUP.md`, `docs/CONNECTOR.md`, `docs/GATEWAY.md` | Setup guides for Claude Code, Codex, and Antigravity, hosted connector security, and MCP gateway policy guide | |
| `docs/assets/` | Downloadable vector logos (`vectocheck-logo.svg`, `vectocheck-logo-transparent.svg`, dark/light wordmarks), PNG marks, hero banner, architecture diagram, and parity graph | |
| `docs/ARCHITECTURE.md` | Repository architecture and design rationale | |
| `docs/VECTOCHECK_ASSESSMENT.md`, `docs/INDEPENDENT_ASSESSMENT.md` | First assessment, and the independent second assessment with what was hardened and what remains | |
| `docs/redteam/` | Red-team audit report for each package | Packages 1–6 |
| `.github/workflows/` | CI: `ci-verify` (ends with the benchmark gate), `fuzz-adversarial`, `rust-zero-dep-audit` | Package 6 |
| `ci/` | `verify_all.sh` (runs every check) and `check_zero_deps.py` | |
| `BRAND.md`, `CONTRIBUTING.md`, `SECURITY.md` | Brand kit with downloadable logos, contributor rules, and security policy | |
| `CLAUDE.md`, `AGENTS.md` | Instructions for AI coding assistants | |

## Running everything locally

One command runs every check, in the same order as CI:

```bash
ci/verify_all.sh
```

Or step by step:

```bash
export PYTHONPATH=$PWD/verifiers/python:$PWD/runtimes/python:$PWD/inspector/dashboard

# Verify the canonical contract (should pass) and an exploit vector (should be rejected)
python3 -m vectocheck_py.cli specs/contracts/agent_harness.air
python3 -m vectocheck_py.cli tests/fixtures/invalid_vectors/loop_attack.air

# Python unit tests
for d in verifiers/python runtimes/python inspector/dashboard; do (cd $d && python3 -m unittest discover -s tests -v); done

# Red-team suite and fuzzer
(cd tests/redteam && PYTHONPATH=$PYTHONPATH:. python3 -m unittest discover -s tests -v)

# Rust validator
(cd verifiers/rust && cargo test && cargo run -- ../../specs/contracts/agent_harness.air)

# Python and Rust must give the same verdict and error code on thousands of mutations
(cd verifiers/rust && cargo build) && python3 tests/redteam/fuzz/differential_fuzzer.py verifiers/rust/target/debug/vectocheck-check 3000

# The Rust engine must give the Python interpreter's exact answers (results, host calls, fuel)
python3 tests/redteam/fuzz/runtime_differential_fuzzer.py verifiers/rust/target/debug/vectocheck-run 400

# WebAssembly + native builds and the JS/TS and Python bindings (see runtimes/engine/README.md)
runtimes/engine/build.sh && node --test runtimes/engine/tests/engine.test.mjs

# The benchmark every new version must beat (after the engines are built; see benchmark/README.md)
bin/vectocheck bench check
```

The runtime, dashboard and red-team suites import the verifier package (the runtime has no parser of its own), so `PYTHONPATH` must include them as shown above.

## Audit log key

Set `VECTOCHECK_AUDIT_KEY` (hex, at least 32 hex characters) before starting the dashboard to make the audit log HMAC-keyed. Without it the log still detects edits, truncation and deletion by accident or by a naive attacker, but someone who can rewrite the log file and its `.head` anchor could forge it.

---

## The Vecto Lineup, Contributing, Security & License

Part of the open-source Vecto lineup by Roberto J. Bendana: **VectoBots** (multi-agent workspace), **VectoSpec** (workflow guardrails and shared memory), and **VectoCheck** (verified Allow / Ask / Block safety gate).

* [CONTRIBUTING.md](CONTRIBUTING.md) · [SECURITY.md](SECURITY.md) · [BRAND.md](BRAND.md) · [LICENSE](LICENSE) (MIT License, Copyright © 2026 Roberto J. Bendana)
