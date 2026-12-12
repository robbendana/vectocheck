<p align="center">
  <img src="docs/assets/vectocheck-hero.png" alt="VectoCheck: Two Layers of Protection for Your AI: Check Your Code Before You Launch, and Guard Live Actions While AI Runs (Allow, Ask Human, Block)" width="760">
</p>

<p align="center">
  <img src="docs/assets/vectocheck-logo.png" alt="VectoCheck Logo" width="56" height="56">
</p>

<h1 align="center">VectoCheck</h1>

<p align="center">
  <strong>An open-source rule checker and live safety gate for AI agents, built with zero external dependencies.</strong><br>
  Check business rules in your code before you ship, and guard live AI tool calls (Allow, Ask Human, Block) before they run.
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-111111?style=flat-square" alt="MIT License"></a>
  <a href="benchmark/README.md"><img src="https://img.shields.io/badge/version-v0.7.0-f59e0b?style=flat-square" alt="VectoCheck v0.7.0"></a>
  <a href="ci/check_zero_deps.py"><img src="https://img.shields.io/badge/dependencies-zero-10b981?style=flat-square" alt="Zero Dependencies"></a>
  <a href="https://vectocheck.vercel.app"><img src="https://img.shields.io/badge/hosted%20MCP-live-0ea5e9?style=flat-square" alt="Hosted MCP Live"></a>
  <a href="benchmark/README.md"><img src="https://img.shields.io/badge/benchmark-547%2F548-10b981?style=flat-square" alt="Benchmark 547 of 548"></a>
</p>

<p align="center">
  <a href="#why-teams-add-vectocheck">Why VectoCheck</a> ·
  <a href="#two-ways-to-use-vectocheck">Two Tracks</a> ·
  <a href="#three-verdicts-and-tamper-evident-audit">Safety Gate</a> ·
  <a href="#how-both-tracks-work-from-a-to-z">A-to-Z Workflows</a> ·
  <a href="#case-studies-and-real-proof">Real Proof</a> ·
  <a href="#get-started-in-5-minutes">5-Minute Setup</a> ·
  <a href="#under-the-hood">Under the Hood</a> ·
  <a href="#the-vecto-open-source-suite">Vecto Suite</a> ·
  <a href="#brand-kit">Brand Kit</a>
</p>

---

## Why Teams Add VectoCheck

**What changed in v0.7.0:** Previously, a passing set of examples showed that the rule worked for those examples. The built-in verifier can now prove a supported AIR rule across the inputs it covers, show an exact input that breaks it, or say it couldn’t decide. If you turn on proof-required mode, the live gateway checks the proof against the exact policy it loads. Edit that policy and the old proof no longer applies. You can run the verifier locally without an external solver.

AI models write code fast and call live tools fast. When a hard company rule sits only inside a prompt, long chats or untrusted incoming text can push an agent right past the line you drew.

Commercial guardrail platforms charge enterprise subscriptions to enforce those limits. VectoCheck gives you an MIT-licensed, self-hosted alternative with zero third-party packages across both Python and Rust, protecting code rules before launch and gating live tool calls on your own machine.

| Scenario | Prompts &amp; Manual Tests | With VectoCheck |
| :--- | :--- | :--- |
| **Hard business rules** | Refund caps, fees, plus role limits slip as code edits pile up | Verified loop-free `.air` contracts export permanent unit tests plus a CI drift guard |
| **Live AI tool calls** | Agents fire live payments, emails, or repo writes without a deterministic firewall | Self-hosted `vectocheck gateway` enforces **Allow / Ask Human / Block** on every call |
| **Hidden edge cases** | Simple example tests miss `>=` vs `>` slips alongside sneaky names like `get_delete` | Mutation testing plus property falsification catch loopholes before shipping |
| **Cost &amp; privacy** | Per-seat SaaS markups, vendor lock-in, and ongoing AI token spend per review | `$0` middleman fees, zero external packages, `$0` AI tokens per CI check, runs on your hardware |

---

## Two Ways to Use VectoCheck

People sometimes mix up the free hosted URL (`https://vectocheck.vercel.app`) with the local safety proxy. Each track handles a separate job:

| | Track 1: Check Your Code &amp; Rules (Build-Time MCP) | Track 2: Guard Live Agent Calls (Runtime MCP Safety Gateway) |
| :--- | :--- | :--- |
| **Where it runs** | [`https://vectocheck.vercel.app`](https://vectocheck.vercel.app) (free, zero install, no sign-in) or local `bin/vectocheck mcp` | Local `bin/vectocheck gateway run` (stdio), `vectocheck gateway serve` (HTTP), or token-gated `/mcp` demo |
| **What it DOES** | Scans repos for business rules, turns plain-English rules into `.air` contracts, runs mutation checks, asks plain-English edge-case questions, builds shareable HTML reports, and exports native unit tests plus a CI drift guard | Sits between an AI agent and downstream MCP servers (email, payments, databases, GitHub). Checks every live call against a verified `.air` policy (**Allow**, **Ask Human**, **Block**), enforces session caps, pins tool definitions, and writes a hash-chained audit log first |
| **What it does NOT do** | Does **not** block live emails, payments, or database calls at runtime, keep your code, or run programs on your machine (local `vectocheck mcp` adds folder tools `save`, `run`, `audit`, `conform`, `doctor`) | Not built for scanning an existing app codebase or generating unit tests. Use Track 1 at build time, then run Track 2 when live agents call external tools |
| **Tools / interface** | 12 stateless MCP tools hosted (17 locally) plus 4 built-in playbooks | MCP proxy over stdio or Streamable HTTP with `decide(GatewayCall) -> Result[Verdict, String]` |

<p align="center">
  <img src="docs/assets/vectocheck-architecture.png" alt="VectoCheck Two-Layer Protection Architecture: Build-Time Contract Guard and Runtime MCP Safety Gateway" width="760">
</p>

---

## Three Verdicts and Tamper-Evident Audit

Every live tool call through `vectocheck gateway` runs through a verified, loop-free `.air` policy (`effects []`) before the downstream server ever sees it. Teams keep harmless lookups fast while holding risky actions for human sign-off:

| Verdict | What Happens | Typical Actions | What Never Turns Off |
| :--- | :--- | :--- | :--- |
| **ALLOW** | Forwarded unchanged at full speed | Routine lookups, balance checks, internal reads (`mail.list_inbox`, `pay.get_balance`, safe internal `@acme.test` mail) | Fail-closed logging to `audit.jsonl`, per-session call caps, and tool-definition pinning (`gateway lock`) |
| **ASK HUMAN** | Paused until a person approves that exact call | Bounded refunds (`$100.01` to `$1,000.00`), outside email recipients, or org-scoped draft GitHub writes via in-chat `elicit` popup, `/admin`, or terminal `approve` (single-use SHA-256 lock, 15-minute expiry) | Policy re-runs on every retry, duplicate JSON keys are blocked, and audit anchors write first |
| **BLOCK** | Stopped cold with a clear reason; downstream server never sees it | Over-cap payouts, protected `main` pushes, mass deletions, pasted secrets, or unlisted tools (`default deny`) | Fields over `64 KB` or `64` arguments fail closed without truncation, and any policy fault blocks the call |

> **Tamper-Evident Audit Locks (`SHA-256` / HMAC):** Every decision, human approval, and downstream result hashes into `audit.jsonl` (SHA-256 chain plus `.head` anchor) *before* the next step happens. If the audit file cannot be written, nothing forwards. Set `VECTOCHECK_AUDIT_KEY` (32+ hex characters) to make the chain HMAC-keyed so an editor without the key cannot forge log history.

<p align="center">
  <img src="docs/assets/vectocheck-two-tracks-flow.png" alt="How Both Tracks Connect Your Tools: Track 1 Build-Time MCP Tools and Track 2 Runtime Safety Gateway Proxy" width="760">
</p>

---

## How Both Tracks Work From A to Z

> **Who writes the rule files?** **Nobody writes rule files by hand.** Your team decides the business rules in everyday English. Any AI coding harness (Antigravity, Claude Code, Codex, Cursor, ChatGPT, Windsurf, VS Code, or your own agent) uses VectoCheck's MCP tools and skills to write and maintain the rule files for you.

### Track 1 (A to Z): Checking Rules Inside Your Own Code

<p align="center">
  <img src="docs/assets/vectocheck-track1-atoz.png" alt="VectoCheck Track 1 A-to-Z Workflow: Check Business Rules Inside Your Own Code with Any AI Harness" width="760">
</p>

Works right away on any existing codebase with **zero rules written beforehand**:

1. **Connect any AI coding harness:** Paste `https://vectocheck.vercel.app` (free, zero install) or install VectoCheck locally inside Antigravity, Claude Code, Codex, Cursor, ChatGPT, Windsurf, VS Code, or your own agent.
2. **Tell your AI harness to scan your repository:** Your assistant calls VectoCheck's scan tool to pull out money math, role checks, spending limits, plus risky actions, then builds a readable report alongside up to five plain-English Yes/No or A/B questions (*"Is this what you meant?"*).
3. **Your team answers in everyday English; your AI writes the file:** As your product owner or tech lead confirms edge cases in chat, your AI writes the `.air` rule file automatically.
4. **Stress-test until zero loopholes stay open:** VectoCheck checks types and mutates edge cases (`>=` vs `>`, boolean logic, word lists) until examples pin down 100% of intended behavior.
5. **Export permanent tests plus a CI drift guard:** VectoCheck writes standard-library unit tests (`Python`, `TypeScript`, `Go`, or `Rust`) straight into your repo. Every future code edit gets checked automatically at **`$0` AI token cost**.

### Track 2 (A to Z): Guarding Any Live MCP Tool With Your Own Rules

<p align="center">
  <img src="docs/assets/vectocheck-track2-atoz.png" alt="VectoCheck Track 2 A-to-Z Workflow: Guard Any Live MCP Tool With Your Own Custom Rules" width="760">
</p>

Unlike Track 1, **Track 2 does nothing until you give it your `policy.air` rules**. It works with **any** live MCP server (email, Slack, CRM, databases, billing, cloud tools, or your own internal API). Paste your rules into any AI coding harness alongside [`docs/GATEWAY.md`](docs/GATEWAY.md):

```text
Read docs/GATEWAY.md and create a custom policy.air, policy_examples.json, and vectocheck-gateway.json for my MCP server: allow read-only lookups, ask a human before sending outside messages or changing records, and block deletions.
```

1. **Describe your rules in plain English:** Give your AI harness your rules plus [`docs/GATEWAY.md`](docs/GATEWAY.md) (which defines the exact rule format). Your AI creates your rule file (`policy.air`), a checklist of fake test calls (`policy_examples.json`), and your gateway config (`vectocheck-gateway.json`). *(Want to see a working example first? Optional sample templates from our [Stripe](docs/case-studies/stripe-ai/gateway/policy.air) and [GitHub](docs/case-studies/github-mcp/gateway/policy.air) audits live in the repo.)*
2. **Test offline before touching live accounts:** Run `bin/vectocheck gateway check vectocheck-gateway.json` locally on your machine to prove your rules pass every test call before going live.
3. **Put VectoCheck in front of your live tool:** Point Antigravity, Claude Code, Codex, Cursor, or your agent at `vectocheck gateway run`. It guards any downstream MCP server with zero code edits inside that server.
4. **Enforce every call plus keep a tamper-evident log:** Safe lookups run automatically (**Allow**), sensitive calls pause for human sign-off (**Ask Human**), and prohibited calls stop cold before leaving your machine (**Block**).

### When to Use It vs When to Skip It

`vectocheck_triage` scores every change automatically, so you never have to guess:

| Situation | Triage verdict | Why |
| :--- | :--- | :--- |
| Money math, refunds, pricing, invoices, discounts | **FULL** | Catches off-by-one limits, rounding slips, and `Int32` overflows before billing ships |
| AI agent tool calls (`send`, `delete`, `pay`, `share`) | **FULL** | Pins word rules, argument shapes, and approval boundaries across all tool spellings |
| Roles, permissions, signups, order lifecycles | **LIGHT / FULL** | Checks state transitions (`Pending` to `Shipped`), email/password rules, and role checks |
| CSS, UI layout, colors, marketing copy, text tweaks | **SKIP** | Visual and copy tasks carry no rule logic; VectoCheck steps out of the way |
| Server uptime, latency, retry/race timing | **Out of scope** | Use load testing, monitoring, idempotency keys, or temporal model checking (`TLA+`) |

---

## Case Studies and Real Proof

<p align="center">
  <img src="docs/assets/vectocheck-case-studies-hero.png" alt="Case Studies and Real Proof: Stripe Official AI Connector, GitHub Official AI Connector, and VectoBots Live Rust Code" width="760">
</p>

Every study below is an independent offline audit or live codebase test with zero undisclosed vendor exploits and full honest limitations documented in [`docs/case-studies/README.md`](docs/case-studies/README.md).

| Study | What Was Tested | What VectoCheck Caught or Proved | Measured Results | Reports &amp; Files |
| :--- | :--- | :--- | :--- | :--- |
| **Case Study #01: Stripe AI Connector** | `stripe/ai` (`30` billing actions) | `0` bugs in Stripe; added `$500` refund and `$1,000` link ceilings without modifying Stripe code | `17` instant reads · `11` manager approvals · `2` blocked (`45/45` gateway, `91/91` mutations) | [Executive Report (PDF)](docs/case-studies/stripe-ai/VectoCheck-Teardown-01-Stripe-AI-Report.pdf) · [Technical Audit](docs/case-studies/stripe-ai/teardown-report.md) · [Sample `policy.air`](docs/case-studies/stripe-ai/gateway/policy.air) |
| **Case Study #02: GitHub AI Connector** | `github/github-mcp-server` (`151` actions) | `0` bugs in GitHub; showed read-only starts off (`20` live writes open, `78/81` skipping confirmation) and added org/branch/secret rules | `69` instant reads · `27` draft writes · `55` blocked (`38/38` gateway, `100/100` mutations) | [Executive Report (PDF)](docs/case-studies/github-mcp/VectoCheck-Teardown-02-GitHub-MCP-Report.pdf) · [Technical Audit](docs/case-studies/github-mcp/teardown-report.md) · [Sample `policy.air`](docs/case-studies/github-mcp/gateway/policy.air) |
| **Field Study: VectoBots Live Code** | `review.rs` (live Rust approval check) | Exposed read-verb bypasses (`get_delete`, `get_pay`, `search_and_forward`); a **1-line fix** made all `49/49` exported tests pass (`1,628` suite green) | `23/49` bugs exposed · `217/217` mutations (`100%`) · **`0` AI tokens** (`15–48s`) vs `807,751` tokens with manual AI | [Case Study Map](docs/case-studies/CASE_STUDY_MAP.md) · [A/B Test Report](docs/case-studies/vectobots-ab-test.md) |

<details>
<summary>See 10 real-world sectors and illustrative use cases (examples of fit, not customer endorsements)</summary>

| # | Sector | Example Companies (Illustrative Fit) | Concrete Use Case | VectoCheck Track |
| :--- | :--- | :--- | :--- | :--- |
| 1 | **Payments &amp; Corporate Spend** | Stripe, Ramp, Brex | Keep routine balance checks automatic, hold refunds or payouts over a dollar cap for manager sign-off, and block disallowed account changes before the payment API runs. | Track 1 (verify fee/refund math) + Track 2 (live Allow / Ask / Block gateway) |
| 2 | **E-Commerce &amp; Marketplaces** | Shopify, DoorDash, Airbnb | Pin down refund windows, promo caps, and order-state transitions in unit tests before shipping, and stop support bots from issuing credits above policy limits. | Track 1 + Track 2 |
| 3 | **Customer Support Automation** | Zendesk, Intercom, Klarna | Catch compound tool names (like `get_delete` or `search_and_forward`) that hide destructive calls behind read verbs, and require human sign-off on external emails or refunds. | Track 1 + Track 2 |
| 4 | **Enterprise CRM &amp; Sales Ops** | Salesforce, HubSpot | Let AI sales agents draft outreach internally, pause bulk external sends for rep approval, and hard-block mass contact deletion or data exports across MCP connectors. | Track 2 (live gateway) + Track 1 (connector rules) |
| 5 | **Healthcare Operations &amp; Digital Health** | Epic Systems, Teladoc Health, Oscar Health | Allow clinical or intake assistants to read local records, hold any outbound patient message for staff sign-off, block sensitive fields from external endpoints, and log every decision to a tamper-evident audit chain. | Track 2 + Track 1 |
| 6 | **Banking, Wealth &amp; Insurance** | JPMorgan Chase, Robinhood, Lemonade | Verify eligibility rules, claim caps, and trade or transfer thresholds in loop-free contracts before deployment, and keep a hash-chained audit record for compliance review. | Track 1 + Track 2 |
| 7 | **Developer Platforms &amp; Cloud Ops** | GitHub, Datadog, Cloudflare | Let AI ops agents run read-only diagnostics (`list_logs`, `get_status`) automatically, pause production deploys or config edits for an engineer, and block destructive commands (`drop`, `delete`, `rotate_key`). | Track 2 + Track 1 |
| 8 | **HR, Payroll &amp; Recruiting** | Rippling, Gusto, Workday | Lock payroll math and role-permission rules with mutation-tested unit tests at build time, and gate AI HR bots before they edit compensation, send offer letters, or change access roles. | Track 1 + Track 2 |
| 9 | **Logistics, Procurement &amp; Supply Chain** | Flexport, Coupa, Instacart | Cap automated restocking and dispatch agents with per-session call budgets and spend limits so routine reorders run while large vendor orders or route cancellations wait for buyer approval. | Track 2 + Track 1 |
| 10 | **Legal Tech, Accounting &amp; Audit** | Harvey, Intuit, Clio | Enforce client-matter permissions, billing math, and filing gates so AI assistants draft internally, ask a partner before filing or sending anything outside, and preserve a verifiable audit log of every tool decision. | Track 1 + Track 2 |

</details>

---

## Get Started in 5 Minutes

### Option 1: Zero-Install Hosted MCP (Track 1: Check Code &amp; Rules)

Paste **`https://vectocheck.vercel.app`** into any AI coding harness. Nothing installs locally, no sign-in is required, and nothing you send stays saved between calls.

**Fastest zero-terminal prompt** (paste into Antigravity, Claude Code, Codex, Cursor, ChatGPT, Windsurf, or any MCP client):

```text
Connect VectoCheck from https://github.com/robbendana/vectocheck (or https://vectocheck.vercel.app for zero-install hosted tools) and set it up for my coding tool following docs/SETUP.md.
```

Once connected, try either starter prompt:

* **Audit existing code:** `"Scan this codebase with VectoCheck and tell me which rules need protecting."`
* **Lock down a new rule:** `"Use VectoCheck to check my refund rules: up to 30 days, never more than what the customer paid, and anything over $500 asks a manager first."`

**What you get back:**
1. **Coverage score plus plain-English questions (`vectocheck_scan` + `vectocheck_confirm`):** Spots limits, formulas, role checks, state flows, and tool boundaries, then asks up to five A-or-B questions in everyday terms.
2. **Shareable HTML &amp; Markdown report (`report: true`):** Builds `vectocheck-report.html` and `vectocheck-report.md` with Yes/No checkboxes and a copy-ready fix prompt.
3. **Mutation stress-test (`vectocheck_verify` + `vectocheck_mutate`):** Flips operators (`>=` to `>`) and boolean checks until examples pin down 100% of intended paths.
4. **Permanent unit tests plus CI drift guard (`vectocheck_export_tests`):** Outputs standard-library Python (`unittest`), TypeScript (`node:test`), Go (`testing`), Rust (`#[test]`), or neutral JSON (`vectocheck-testvectors/1`) alongside `vectocheck.lock.json` and `vectocheck_guard.py`.

<details>
<summary>Manual client setup: Claude Web/Desktop/Code, ChatGPT, Codex &amp; Google Antigravity</summary>

* **Claude Web / Desktop (3 clicks):** Open **Settings -> Connectors -> Add custom connector**, name it `VectoCheck`, paste `https://vectocheck.vercel.app`, and switch it on in the chat tools menu.
* **Claude Code (CLI):**
  ```bash
  claude mcp add --transport http vectocheck https://vectocheck.vercel.app --scope user
  ```
* **ChatGPT (Web &amp; Desktop):** Open **Settings -> Apps &amp; Connectors** (turn on Developer mode if shown), click **Create**, set Name to `VectoCheck`, URL to `https://vectocheck.vercel.app`, Authentication to **None**, save, and switch it on in your chat tools menu.
* **OpenAI Codex (CLI &amp; App):**
  ```bash
  codex mcp add vectocheck --url https://vectocheck.vercel.app
  ```
  Or add `[mcp_servers.vectocheck]` with `url = "https://vectocheck.vercel.app"` to `~/.codex/config.toml`.
* **Google Antigravity, Cursor, Windsurf, VS Code, Cline:** Add to `~/.gemini/config/mcp_config.json` (Antigravity) or your editor's MCP config:
  ```json
  {
    "mcpServers": {
      "vectocheck": {
        "url": "https://vectocheck.vercel.app"
      }
    }
  }
  ```

See [`docs/SETUP.md`](docs/SETUP.md) for Windows PowerShell commands and [`docs/CONNECTOR.md`](docs/CONNECTOR.md) for hosted server details.

</details>

### Option 2: Self-Hosted Live Safety Gateway &amp; Local Plugin (Track 2 + All 17 Tools)

Run `vectocheck gateway` locally when you want an actual **Allow / Ask Human / Block** firewall in front of live MCP servers. Try the built-in mock email-and-payments demo (`tools/vectocheck/examples/gateway_demo/policy.air`) with nothing real sent:

| What the AI tries to do | Verdict | What happens |
| :--- | :--- | :--- |
| Email a teammate (`sam@acme.test`) | **ALLOW** | Forwarded unchanged (up to `5` per session) |
| Email an outside address (`stranger@evil.example`) | **ASK HUMAN** | Held until a human approves that exact call |
| Send a `$50` payment to `acct-42` | **ALLOW** | Whole dollars/cents up to `$100` run automatically (up to `10` per session) |
| Send a `$500` payment to `acct-42` | **ASK HUMAN** | Amounts from `$100.01` to `$1,000.00` pause for sign-off |
| Pay `$1,500`, leak a password, or close an account | **BLOCK** | Stopped cold; the downstream server never sees it |

```bash
git clone https://github.com/robbendana/vectocheck.git
cd vectocheck
bin/vectocheck gateway check tools/vectocheck/examples/gateway_demo/vectocheck-gateway.json
bin/vectocheck gateway run tools/vectocheck/examples/gateway_demo/vectocheck-gateway.json
```

Cloning the repo (Python 3.11+, zero external packages) also gives you all 17 local MCP tools (`save`, `run`, `audit`, `conform`, `doctor` alongside the 12 hosted tools), local `.vectocheck/` audit trails, and 4 workflow skills in [`skills/`](skills): `contract-first`, `vectocheck-scan`, `vectocheck-harden`, and `vectocheck-review-code`.

In Claude Code, install everything (local MCP, all 4 skills, and auto-verify hooks) with two lines (set `VECTOCHECK_HOOKS=off` to pause hooks anytime):

```text
/plugin marketplace add robbendana/vectocheck
/plugin install vectocheck@vectocheck
```

For Windows PowerShell plus Codex and Antigravity local wiring, see [`docs/SETUP.md`](docs/SETUP.md). For human approval modes (`elicit`, `queue`, `/admin`), tool pinning (`gateway lock`), and HTTP hosting, see [`docs/GATEWAY.md`](docs/GATEWAY.md).

### Verify Your Setup in 30 Seconds

Run these checks from the v0.7.0 checkout:

| Check | Command | What you should see |
| :--- | :--- | :--- |
| **Local CLI** | `bin/vectocheck doctor` | VectoCheck 0.7.0 reports that the verifier and runtime load. |
| **Local gateway demo** | `bin/vectocheck gateway check tools/vectocheck/examples/gateway_demo/vectocheck-gateway.json` | The policy and its mock examples pass validation. |

The hosted MCP service is separate from your local checkout and may run a different version. See [Setup](docs/SETUP.md) for local integration and Windows commands.

---

## Under the Hood

VectoCheck (`.air`) is a decidable, capability-safe intermediate representation: strict DAG call graphs, no loops or recursion, explicit `effects [...]`, and `Result[T, E]` totality. The repository ships the formal grammar, two matching static verifiers (Python and zero-dependency Rust), and two interpreters with identical behavior across Python, native C ABI, and WebAssembly.

The contract itself is the program: `specs/contracts/agent_harness.air` is verified first and executed step by step with no hand-written harness beside it. Every Python package targets Python 3.10+ (`3.11+` for the `vectocheck` CLI, MCP server, and gateway) with zero third-party packages, and the Rust crate uses zero external crates.

<p align="center">
  <img src="docs/assets/vectocheck-verification-graph.png" alt="Dual-Engine Verification and Differential Parity across Python, Rust, WebAssembly, and C ABI" width="760">
</p>

<details>
<summary>Repository Layout</summary>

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
| `.github/` | `CODEOWNERS`, issue template, and workflows (`ci-verify.yml`, `fuzz-adversarial.yml`, `rust-zero-dep-audit.yml`, `release-to-vercel.yml`) |
| `ci/` | `verify_all.py` (Windows/macOS/Linux), `verify_all.sh`, `check_vectors.sh`, `check_zero_deps.py` |
| `BRAND.md`, `CONTRIBUTING.md`, `SECURITY.md`, `CLAUDE.md`, `AGENTS.md` | Brand kit, contributor rules, security policy, and assistant invariants |

</details>

<details>
<summary>CI Status, Local Verification Commands &amp; Audit Key</summary>

[![ci-verify](https://github.com/robbendana/vectocheck/actions/workflows/ci-verify.yml/badge.svg)](https://github.com/robbendana/vectocheck/actions/workflows/ci-verify.yml)
[![fuzz-adversarial](https://github.com/robbendana/vectocheck/actions/workflows/fuzz-adversarial.yml/badge.svg)](https://github.com/robbendana/vectocheck/actions/workflows/fuzz-adversarial.yml)
[![rust-zero-dep-audit](https://github.com/robbendana/vectocheck/actions/workflows/rust-zero-dep-audit.yml/badge.svg)](https://github.com/robbendana/vectocheck/actions/workflows/rust-zero-dep-audit.yml)

**Run everything in CI order** (`python ci/verify_all.py` on Windows/macOS/Linux, or `ci/verify_all.sh` on POSIX):

```bash
python ci/verify_all.py   # or ci/verify_all.sh on macOS/Linux
```

Or run individual steps (on Windows PowerShell, separate `PYTHONPATH` paths with `;` and invoke `python`):

```bash
export PYTHONPATH=$PWD/verifiers/python:$PWD/runtimes/python:$PWD/inspector/dashboard

# Verify the canonical contract (passes) and an exploit vector (rejected)
python -m vectocheck_py.cli specs/contracts/agent_harness.air
python -m vectocheck_py.cli tests/fixtures/invalid_vectors/loop_attack.air

# Python unit tests & red-team suite
for d in verifiers/python runtimes/python inspector/dashboard; do (cd $d && python -m unittest discover -s tests -v); done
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

Set `VECTOCHECK_AUDIT_KEY` (hex, at least 32 hex characters) before starting the dashboard or gateway to make the audit log HMAC-keyed. Without it, the log still catches edits, truncation, or deletion through its SHA-256 chain and `.head` anchor, though an attacker with write access to both files could rebuild them together.

</details>

---

## New in v0.7.0

VectoCheck can verify supported AIR rules without an external solver. **Verified** means an independent checker accepted the proof. **Refuted** means a counterexample was replayed by the interpreter. **Inconclusive** means VectoCheck did not establish either result.

A proof-required gateway can activate the exact policy checked before deployment. See the [release evidence and supported scope](docs/RELEASE_EVIDENCE_v0.7.0.md) and the [gateway setup guide](docs/GATEWAY.md).

---

## The Vecto Open-Source Suite

VectoCheck belongs to an ecosystem of free, MIT-licensed tools built around bring-your-own AI intelligence with zero vendor markups:

<p align="center">
  <img src="docs/assets/vecto-suite-roadmap.png" alt="The Vecto Open-Source Suite: VectoBots (Live), VectoCheck (Live), VectoSpec (Live), and VectoCode (Coming Next, Local-First AI Coding Harness)" width="760">
</p>

| Tool | What It Does | Status | Link |
| :--- | :--- | :--- | :--- |
| **VectoBots** | Self-hosted multi-bot AI headquarters with live virtual desktops, live voice calls, visual review boards, and automated workflows | `LIVE` | [github.com/robbendana/vectobots](https://github.com/robbendana/vectobots) |
| **VectoCheck** *(This Repo)* | Deterministic build-time rule checker plus self-hosted **Allow / Ask Human / Block** MCP safety gateway | `LIVE` | [github.com/robbendana/vectocheck](https://github.com/robbendana/vectocheck) · [vectocheck.vercel.app](https://vectocheck.vercel.app) |
| **VectoSpec** | Structured AI build contracts, shared memory, plus specification templates | `LIVE` | [github.com/robbendana/vectospec](https://github.com/robbendana/vectospec) |
| **VectoCode** | Local-first AI coding harness with isolated worktree tasks, multi-mode voice steering, and interactive previews | `COMING NEXT` | Standalone Repo |

---

## Documentation and License

* [Setup Guide](docs/SETUP.md): Quick setup for Claude Code, Codex, Antigravity, plus Windows PowerShell.
* [Hosted MCP Guide](docs/CONNECTOR.md): How the zero-install connector works, rate caps, and local testing.
* [Runtime Safety Gateway](docs/GATEWAY.md): Writing custom `policy.air` files, approvals, tool pinning, and HTTP hosting.
* [Repository Architecture](docs/ARCHITECTURE.md) &amp; [Case Studies Index](docs/case-studies/README.md).
* [Benchmark Rules](benchmark/README.md): How the `546/547` score bar and frontier checks work.
* [Contributing](CONTRIBUTING.md), [Security Policy](SECURITY.md), &amp; [MIT License](LICENSE) (Copyright © 2026 Roberto J. Bendana).

---

## Brand Kit

Official VectoCheck vector logos, wordmarks, diagrams, plus color palette rules live in [`BRAND.md`](BRAND.md) and [`docs/assets/`](docs/assets) under the MIT License:

| Asset | SVG | PNG |
| :--- | :---: | :---: |
| **App Icon (Obsidian Tile)** | [SVG](docs/assets/vectocheck-logo.svg) | [PNG](docs/assets/vectocheck-logo.png) |
| **App Icon (Transparent)** | [SVG](docs/assets/vectocheck-logo-transparent.svg) | · |
| **Wordmark Lockup (Dark &amp; Light)** | [Dark SVG](docs/assets/vectocheck-wordmark-dark.svg) · [Light SVG](docs/assets/vectocheck-wordmark-light.svg) | · |
| **Hero &amp; Architecture Visuals** | · | [Hero](docs/assets/vectocheck-hero.png) · [Architecture](docs/assets/vectocheck-architecture.png) · [Two Tracks](docs/assets/vectocheck-two-tracks-flow.png) · [Track 1](docs/assets/vectocheck-track1-atoz.png) · [Track 2](docs/assets/vectocheck-track2-atoz.png) · [Case Studies](docs/assets/vectocheck-case-studies-hero.png) · [Verification](docs/assets/vectocheck-verification-graph.png) |
| **Vecto Open-Source Suite Card** | · | [PNG](docs/assets/vecto-suite-roadmap.png) |

When sharing VectoCheck visuals, include: `VectoCheck by Roberto J. Bendana | https://github.com/robbendana/vectocheck (MIT License)`.
