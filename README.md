<div align="center">

<img src="docs/assets/vectocheck-hero.png" alt="VectoCheck: Two Layers of Protection for Your AI: Check Your Code Before You Launch, and Guard Live Actions While AI Runs (Allow, Ask Human, Block)" width="100%" />

<br />

<img src="docs/assets/vectocheck-logo.png" alt="VectoCheck Logo" width="64" height="64" />

# VectoCheck

**Check business rules in your code before you ship, and guard live AI tool calls before they run.**

[![ci-verify](https://github.com/robbendana/vectocheck/actions/workflows/ci-verify.yml/badge.svg)](https://github.com/robbendana/vectocheck/actions/workflows/ci-verify.yml)
[![fuzz-adversarial](https://github.com/robbendana/vectocheck/actions/workflows/fuzz-adversarial.yml/badge.svg)](https://github.com/robbendana/vectocheck/actions/workflows/fuzz-adversarial.yml)
[![rust-zero-dep-audit](https://github.com/robbendana/vectocheck/actions/workflows/rust-zero-dep-audit.yml/badge.svg)](https://github.com/robbendana/vectocheck/actions/workflows/rust-zero-dep-audit.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-F59E0B.svg)](LICENSE)
[![Dependencies: Zero](https://img.shields.io/badge/Dependencies-Zero-10B981.svg)](ci/check_zero_deps.py)
[![Hosted MCP: Live](https://img.shields.io/badge/Hosted%20MCP-Live-0f766e.svg)](https://vectocheck.vercel.app)
[![Benchmark: 547/548](https://img.shields.io/badge/Benchmark-547%2F548-10B981.svg)](benchmark/README.md)

[In Plain English](#in-plain-english) · [Two Modes](#two-ways-to-use-vectocheck) · [A-to-Z Workflows](#how-both-tracks-work-from-a-to-z) · [Case Studies](#case-studies-and-real-proof) · [10 Real-World Use Cases](#who-can-use-vectocheck-10-real-world-sectors-and-use-cases) · [Point MCP at Your Code](#how-to-point-any-ai-harness-at-your-code-and-what-you-get) · [When to Use It](#when-to-use-it-vs-when-to-skip-it) · [Live Gateway Setup](#track-2-guard-live-agent-calls-with-the-mcp-gateway) · [Architecture](#under-the-hood)

</div>

---

## In Plain English

**AI models are great at writing code and calling tools, but unreliable at obeying hard rules.**

When a critical rule lives only inside a prompt, long conversations or untrusted text from outside data can push an agent past the boundaries you set. Commercial AI-guardrail platforms charge enterprise subscriptions to enforce those limits. VectoCheck gives you an open-source, self-hosted alternative with zero third-party dependencies.

VectoCheck uses a **dual architecture** that protects both your code and your live AI agents:

1. **Contract-First Code Guard (Before You Ship):** Connect the free hosted MCP at [`https://vectocheck.vercel.app`](https://vectocheck.vercel.app) (zero install, no sign-in) or run it locally. VectoCheck scans your codebase or takes your plain-English rules, asks short confirmation questions on edge cases, stress-tests every boundary, and exports standard unit tests with a drift guard. Once exported, your test suite catches rule regressions at zero AI token cost whenever code changes.
2. **Self-Hosted Runtime Safety Gate (While Agents Run):** Download and run `vectocheck gateway` on your own computer or VPS as a live relay between your AI agent and external tools (payments, email, CRM, cloud ops). Every live tool call hits a deterministic, loop-free policy returning **Allow**, **Ask Human**, or **Block**, and logs to a tamper-evident audit chain before the downstream service ever sees the request.

Because the runtime relay runs on your own hardware, traffic stays inside your infrastructure with no per-call gateway fees or vendor lock-in. Both layers share the same verified rule engine in Python and Rust (compiling to native C and WebAssembly), so the exact rules verified at build time are the rules enforced in production.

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

<img src="docs/assets/vectocheck-two-tracks-flow.png" alt="How Both Tracks Connect Your Tools: Track 1 Build-Time MCP Tools and Track 2 Runtime Safety Gateway Proxy" width="100%" />

---

## How Both Tracks Work From A to Z

> **Who creates the rule files?** **Nobody writes rule files by hand.** Your team decides the business rules in everyday English. **Any AI-assisted coding harness** (Antigravity, Claude Code, Codex, Cursor, ChatGPT, Windsurf, VS Code, or your own agent) uses VectoCheck's MCP tools and skills to draft, verify, and update the rule file for you.

### Track 1 (A to Z): Checking Rules Inside Your Own Code Before You Ship

<img src="docs/assets/vectocheck-track1-atoz.png" alt="VectoCheck Track 1 A-to-Z Workflow: Check Business Rules Inside Your Own Code with Any AI Harness" width="100%" />

Runs immediately on any existing codebase with **zero rules written beforehand**:

1. **Connect any AI coding harness:** Paste `https://vectocheck.vercel.app` (free, zero install) or install VectoCheck locally inside **Antigravity, Claude Code, Codex, Cursor, ChatGPT, Windsurf, VS Code**, or any custom agent.
2. **Tell your AI harness to scan your repository:** Your assistant calls VectoCheck's built-in scan skill to pull out money math, permission checks, limits, and risky actions, then generates a readable report plus up to five plain-English Yes/No or A/B questions (*"Is this what you meant?"*).
3. **Your team answers in everyday English; your AI writes the file:** As your product owner or tech lead confirms edge cases in chat, **your AI harness writes the `.air` rule file automatically**.
4. **Stress-test until zero loopholes stay open:** VectoCheck checks the rules and mutates edge cases (`>=` vs `>`, boolean logic, missing fields) until examples pin down 100% of intended behavior.
5. **Export permanent tests + CI drift guard:** VectoCheck writes standard-library unit tests (`Python`, `TypeScript`, `Go`, or `Rust`) straight into your project. Every future code edit gets checked automatically at **`$0` AI token cost**.

### Track 2 (A to Z): Guarding Live Tools While Any AI Harness Runs (Stripe, GitHub, Mail, Databases)

<img src="docs/assets/vectocheck-track2-atoz.png" alt="VectoCheck Track 2 A-to-Z Workflow: Guard Live External Tools with Any AI Harness" width="100%" />

> **Important:** Unlike Track 1, **Track 2 does nothing until it loads a verified `policy.air` rule file.** You create that file in two minutes using either a free starter pack or one plain-English sentence:

1. **Let your AI harness create or tune `policy.air`:** Either copy one of our verified MIT starter packs ([Stripe billing cap pack](docs/case-studies/stripe-ai/gateway/policy.air) or [GitHub branch & secret guard pack](docs/case-studies/github-mcp/gateway/policy.air)) and tell your AI *"Change the refund cap to $250,"* **or** state your company rules in one sentence (*"Allow reads, ask a manager on refunds up to $500, and block deletions"*). **Your AI harness writes `policy.air` and `policy_examples.json` for you.**
2. **Verify offline before touching live accounts:** Run `bin/vectocheck gateway check vectocheck-gateway.json` on your computer to prove zero contradictory branches or unguarded paths exist.
3. **Place VectoCheck between your AI harness and the live service:** Point Antigravity, Claude Code, Codex, Cursor, or your agent at `vectocheck gateway run`, which connects onward to Stripe, GitHub, email, or databases without editing a single line inside those upstream tools.
4. **Enforce every call automatically + keep a tamper-evident log:**
   * **ALLOW (Green):** Routine lookups (reading files, checking balances, listing customers) pass at full speed with zero interruption. Teams choose which harmless actions stay automatic so nobody gets bogged down by constant approvals.
   * **ASK HUMAN (Yellow):** Sensitive actions (such as bounded refunds or draft branch updates) pause and reach the team via an **in-chat approval popup**, a local **`/admin` browser approval page**, or a **terminal `approve` command** (single-use, 15-minute expiry by default).
   * **BLOCK (Red):** Over-cap payouts, protected-branch pushes, file deletions, or pasted secrets stop cold before reaching Stripe or GitHub. Every verdict writes to a hash-chained `audit.jsonl` file first.

---

## Who Can Use VectoCheck: 10 Real-World Sectors and Use Cases

Teams shipping AI agents or high-stakes business rules run into the same failure mode: a prompt looks fine in testing, then slips on an edge case or an untrusted input in production. The outline below maps 10 sectors and illustrative companies whose teams face these exact risks (listed as examples of fit, not current VectoCheck customers or endorsements).

| # | Sector | Example Companies (Illustrative Fit) | Concrete Use Case | VectoCheck Track |
| :--- | :--- | :--- | :--- | :--- |
| 1 | **Payments & Corporate Spend** | Stripe, Ramp, Brex | Keep routine charges automatic, hold refunds or payouts over a dollar cap for manager sign-off, and block disallowed account changes before the payment API runs. | Track 1 (verify fee/refund math) + Track 2 (live Allow / Ask / Block gateway) |
| 2 | **E-Commerce & Marketplaces** | Shopify, DoorDash, Airbnb | Pin down refund windows, promo caps, and order-state transitions in unit tests before shipping, and stop support bots from issuing credits above policy limits. | Track 1 + Track 2 |
| 3 | **Customer Support Automation** | Zendesk, Intercom, Klarna | Catch compound tool names (like `get_delete` or `search_and_forward`) that hide destructive calls behind read verbs, and require human sign-off on external emails or refunds. | Track 1 + Track 2 |
| 4 | **Enterprise CRM & Sales Ops** | Salesforce, HubSpot | Let AI sales agents draft outreach internally, pause bulk external sends for rep approval, and hard-block mass contact deletion or data exports across MCP connectors. | Track 2 (live gateway) + Track 1 (connector rules) |
| 5 | **Healthcare Operations & Digital Health** | Epic Systems, Teladoc Health, Oscar Health | Allow clinical or intake assistants to read local records, hold any outbound patient message for staff sign-off, block sensitive fields from external endpoints, and log every decision to a tamper-evident audit chain. | Track 2 + Track 1 |
| 6 | **Banking, Wealth & Insurance** | JPMorgan Chase, Robinhood, Lemonade | Verify eligibility rules, claim caps, and trade or transfer thresholds in loop-free contracts before deployment, and keep a hash-chained audit record for compliance review. | Track 1 + Track 2 |
| 7 | **Developer Platforms & Cloud Ops** | GitHub, Datadog, Cloudflare | Let AI ops agents run read-only diagnostics (`list_logs`, `get_status`) automatically, pause production deploys or config edits for an engineer, and block destructive commands (`drop`, `delete`, `rotate_key`). | Track 2 + Track 1 |
| 8 | **HR, Payroll & Recruiting** | Rippling, Gusto, Workday | Lock payroll math and role-permission rules with mutation-tested unit tests at build time, and gate AI HR bots before they edit compensation, send offer letters, or change access roles. | Track 1 + Track 2 |
| 9 | **Logistics, Procurement & Supply Chain** | Flexport, Coupa, Instacart | Cap automated restocking and dispatch agents with per-session call budgets and spend limits so routine reorders run while large vendor orders or route cancellations wait for buyer approval. | Track 2 + Track 1 |
| 10 | **Legal Tech, Accounting & Audit** | Harvey, Intuit, Clio | Enforce client-matter permissions, billing math, and filing gates so AI assistants draft internally, ask a partner before filing or sending anything outside, and preserve a verifiable audit log of every tool decision. | Track 1 + Track 2 |

---

## How to Point Any AI Harness at Your Code and What You Get

### Step 1: Connect the Build-Time MCP (`https://vectocheck.vercel.app`)

Paste **`https://vectocheck.vercel.app`** into **any AI-assisted coding harness**. Nothing installs on your machine, no sign-in is needed, and nothing you send is saved between calls.

**Fastest zero-terminal prompt** (paste into Antigravity, Claude Code, Codex, Cursor, ChatGPT, Windsurf, or any MCP-compatible harness):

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

## Case Studies and Real Proof

All case studies below are independent offline audits or live codebase checks with zero undisclosed vendor exploits and full honest limitations documented in [`docs/case-studies/README.md`](docs/case-studies/README.md):

* **Case Study #01 — Stripe Official AI Connector (`stripe/ai`):** [4-Page Executive Report (PDF)](docs/case-studies/stripe-ai/VectoCheck-Teardown-01-Stripe-AI-Report.pdf) · [7-Slide LinkedIn Carousel (PDF)](docs/case-studies/stripe-ai/VectoCheck-Teardown-01-Stripe-AI-LinkedIn-Carousel.pdf) · [Starter `policy.air` (MIT)](docs/case-studies/stripe-ai/gateway/policy.air) · [Technical Audit](docs/case-studies/stripe-ai/teardown-report.md)
  * `0` security bugs found in Stripe; mapped all `30` billing actions (`17` instant reads, `11` manager-approved writes under `$500` refund / `$1,000` link ceilings, `2` blocked calls) with **`45/45` gateway checks** and **`91/91` mutation checks (`100%`)**, modifying zero lines inside Stripe.
* **Case Study #02 — GitHub Official AI Connector (`github/github-mcp-server`):** [4-Page Executive Report (PDF)](docs/case-studies/github-mcp/VectoCheck-Teardown-02-GitHub-MCP-Report.pdf) · [7-Slide LinkedIn Carousel (PDF)](docs/case-studies/github-mcp/VectoCheck-Teardown-02-GitHub-MCP-LinkedIn-Carousel.pdf) · [Starter `policy.air` (MIT)](docs/case-studies/github-mcp/gateway/policy.air) · [Technical Audit](docs/case-studies/github-mcp/teardown-report.md)
  * `0` security bugs found in GitHub; showed read-only mode starts off (`20` live write tools open) and `78` of `81` write actions skip confirmation by default. Adding VectoCheck in front keeps **`69` reads instant**, pauses **`27` org-checked draft writes** for human sign-off, and blocks **`55` destructive/unlisted calls**, live `main` pushes, and leaked secrets (**`38/38` gateway checks**, **`100/100` mutation checks**).
* **Field Case Study — VectoBots Approval Bypass (Live Rust Code):** We tested VectoCheck on live VectoBots connector code (`review.rs`), which decides when an AI connector tool call runs automatically or pauses for an approval card ([`docs/case-studies/CASE_STUDY_MAP.md`](docs/case-studies/CASE_STUDY_MAP.md), [`docs/case-studies/vectobots-ab-test.md`](docs/case-studies/vectobots-ab-test.md)):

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

When you want an actual **Allow / Ask Human / Block** firewall between **any AI coding harness** and live MCP tools, run `vectocheck gateway` locally. Every call hits `decide()` in a verified, loop-free `.air` policy and writes to a hash-chained audit log (`audit.jsonl`) *before* reaching the downstream server.

### Step 0: Create or Tune Your `policy.air` in 2 Minutes (Any AI Harness)

Track 2 only enforces what is written in your `policy.air` file. You do **not** hand-code it:
* **Fastest path:** Copy a verified MIT starter policy ([Stripe billing gate](docs/case-studies/stripe-ai/gateway/policy.air) or [GitHub code gate](docs/case-studies/github-mcp/gateway/policy.air)) and ask any AI coding harness (*Antigravity, Claude Code, Codex, Cursor, ChatGPT, Windsurf*) to swap in your company dollar limits or approved branch names.
* **Custom rule path:** Paste your plain-English rules into your AI harness alongside [`docs/GATEWAY.md`](docs/GATEWAY.md) and ask it to generate `policy.air` + `policy_examples.json`, then run `bin/vectocheck gateway check vectocheck-gateway.json` to prove zero loopholes before going live.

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
  VectoCheck 0.7.0: OK (Python 3.12, verifier and runtime load, plugin pinned 0.7.0); hooks ON (...)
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
| `benchmark/` | 11 benchmark tasks recorded in `BASELINE.json` (`547/548` on `v0.7.0`: offline `vectocheck-proof/1` verifier, proof-required gateway activation/reload, and gateway `ensures` falsification; `1` open `v0.8.0` nonlinear frontier check) |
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
