# VectoCheck Teardown #01 — Stripe Official AI Toolkit (`stripe/ai`)

**Target:** [`stripe/ai`](https://github.com/stripe/ai)
**Audit Date:** 2026-12-09
**Primary Clone (`main`):** `7ba87e3ea0352ad8616ce6d516aacfcf5f8bf44e` (`2026-12-09T00:31:12Z`, commit message: `sync skills`) `[Measured]`
**Archived Packages Snapshot (`ai-packages-final`, linked in `README.md:16` & `tools/README.md:5,13`):** `a3196df9925589ec7dd96c90692d13ea1c453cae` (`2026-11-04T11:23:56-05:00`, commit message: `Prepare final releases for retired Agent Toolkit, MCP, and LLM packages (#601)`) `[Measured]`
**License:** MIT (`LICENSE:1-21`, Copyright (c) 2024–2025 Stripe) `[Cited]`
**Disclosure Status:** `PUBLIC SAFE — ARCHITECTURAL GAPS & MISSING RUNTIME GATES ONLY (NO UNDISCLOSED EXPLOIT)` `[Measured]`
**Companion Briefs:** [Executive 4-Page Report (PDF)](VectoCheck-Teardown-01-Stripe-AI-Report.pdf) · [7-Slide LinkedIn Carousel (PDF)](VectoCheck-Teardown-01-Stripe-AI-LinkedIn-Carousel.pdf)

---

## 1. Executive Summary

1. **Stripe retired all local toolkit and MCP proxy code from `main`:** On `main` (`7ba87e3ea0352ad8616ce6d516aacfcf5f8bf44e`), `tools/` contains only `tools/README.md` (13 lines), marking `@stripe/agent-toolkit`, `stripe-agent-toolkit`, `@stripe/mcp`, `@stripe/ai-sdk`, and `@stripe/token-meter` deprecated with no further updates or security fixes (`README.md:7-16`, `tools/README.md:1-13`). `[Cited]`
2. **All 6 editor plugins delegate execution to closed-source `https://mcp.stripe.com`:** Plugins for Agent Plugins (`providers/agent-plugins/plugin/mcp.json:6`), Antigravity (`providers/antigravity/plugin/mcp-config.json:6`), Claude (`providers/claude/plugin/.mcp.json:5`), Cursor (`providers/cursor/plugin/mcp.json:5`), Gemini (`providers/gemini/plugin/.mcp.json:5`, `gemini-extension.json:6`), and Grok (`providers/grok/plugin/.mcp.json:5`) point straight to Stripe's remote Streamable HTTP MCP server. `[Cited]`
3. **Client-side `actions` flags and `--tools` filtering were removed—leaving a silent footgun:** In the final package snapshot (`ai-packages-final`), Stripe explicitly states *"The old `configuration.actions` option is not an authorization boundary; use restricted-key permissions and any controls your client provides"* (`tools/typescript/MIGRATION.md:8`, `tools/python/MIGRATION.md:8`), and removed `--tools` (`tools/modelcontextprotocol/src/cli.ts:17-24`). Yet `tools/typescript/src/modelcontextprotocol/toolkit.ts:134` still documents `configuration: { actions: { customers: { create: true } } }` in JSDoc while `Configuration` (`tools/typescript/src/shared/configuration.ts:18-20`) only accepts `context`—meaning untyped JavaScript callers passing `actions` get **zero filtering** silently. `[Measured]`
4. **Zero pre-execution approval, dollar caps, or session limits in repo code:** Across `providers/claude/plugin/hooks/hooks.json:3-103`, every hook runs *after* or *outside* tool execution (`SessionStart`, `PostToolUse`, `PostToolUseFailure`, `PostToolBatch`, `UserPromptSubmit`) strictly for CLI guidance and feedback sampling—there is **no `PreToolUse` hook**. `skills/stripe-projects/SKILL.md:17-27` pre-allows `mcp__stripe__stripe_api_write` and `Bash(stripe *)`, while `skills/stripe-pay/SKILL.md:32-40` relies solely on Markdown prose rules to stop unapproved money transfers. `[Measured]`
5. **VectoCheck closes the gap without waiting on remote server changes:** Putting a Track 2 VectoCheck Gateway (`gateway/policy.air`) in front of `https://mcp.stripe.com` enforces deterministic read allowlisting, human-in-the-loop approval (`Ask`) for bounded mutations, hard blocks on `cancel_subscription`, unbounded `stripe_api_write`, over-cap refunds (`>$500.00`), over-cap payments (`>$1,000.00`), session bursts, `org_` scope smuggling, and leaked Stripe secrets—verified at **45/45 gateway checks (0 unreached branches)** and **100% strict mutation score (91/91 mutants caught)** on the companion Track 1 contract. `[Measured]`

---

## 2. Repository Structure & Build-Time VectoCheck Scan (Track 1)

### File Structure (`stripe-ai` at `7ba87e3ea0352ad8616ce6d516aacfcf5f8bf44e`) `[Measured]`
- `providers/` — 6 provider plugins (`agent-plugins`, `antigravity`, `claude`, `cursor`, `gemini`, `grok`); `providers/claude/plugin/` adds hooks (`hooks/hooks.json`) and 11 `.mjs` lifecycle/telemetry scripts plus 6 `.mjs` test files under `tests/providers/claude/plugin/scripts/`.
- `skills/` — 8 synced Markdown skill directories (`connect-recommend`, `connect-required-verification-information`, `metronome`, `stripe-apps`, `stripe-best-practices`, `stripe-bfcm-dashboard`, `stripe-directory`, `stripe-docs`, `stripe-implementation-planner`, `stripe-pay`, `stripe-projects` — 11 top-level skill folders), duplicated into each provider directory via `scripts/sync.js`.
- `tools/` — Only `tools/README.md` (deprecation notice pointing to `ai-packages-final`).
- File extension breakdown on `main` (excluding `.git`): **305 `.md`**, **22 `.json`**, **17 `.mjs`**, **7 `.yml`**, **3 `.png`**, **3 extensionless**, **3 `.gitkeep`**, **1 `.js`**, **1 `.gitignore`**, **1 `.gitattributes`**.

### Build-Time `vectocheck scan` Results `[Measured]`
1. **Primary clone (`main`):**
   - Command: `python -m vectocheck scan <stripe-ai> --json --report <out_dir>`
   - Output: `found: 2` rules in `2` areas (`actions`, `limits`), `share_percent: 7` (`8 of 113` code lines).
   - `scan-act1` (`scripts/sync.js:9`): `return execSync(` — `exec sync only after the right go-ahead`
   - `scan-lim1` (`scripts/sync.js:143`): `if (errors > 0) {` — `errors is more than 0`
   - Outputs verified locally: `vectocheck-report.md`, `vectocheck-report.html`, `scan.json`.
2. **Archived packages (`ai-packages-final/tools`):**
   - Command: `python -m vectocheck scan <stripe-ai-packages-final/tools> --json`
   - Output: `found: 30` rules in `3` areas (`actions`: 8, `limits`: 3, `validation`: 13 shown/counted; total 30 rules across 2,008 code lines = `5%`, `109 of 2008` lines). `[Measured]`
   - Highlighted action finding `scan-act2` (`tools/typescript/src/ai-sdk/toolkit.ts:31`): `return this.mcpClient.callTool(remoteTool.name, args);` — tool calls forward straight to `https://mcp.stripe.com` with no local policy gate.

---

## 3. Complete Tool Inventory & Classification (`30` MCP Tools Audited)

Because `main` moves the live MCP server to closed-source `https://mcp.stripe.com`, we audited **all 30 unique Stripe MCP tools** observable in the repository:
- **23 tools** explicitly declared in `ai-packages-final/tools/modelcontextprotocol/manifest.json:32-56` (classic `@stripe/mcp` toolset).
- **7 additional hosted MCP tools** referenced in `stripe/ai` `main` (`providers/agent-plugins/plugin/plugin.json`, `skills/stripe-projects/SKILL.md`, `skills/stripe-bfcm-dashboard/SKILL.md`, `skills/stripe-implementation-planner/SKILL.md`), plus the corrected/expanded names for 2 manifest entries (`get_stripe_account_info` fixing truncated `get_stripe_account_in`, and `search_stripe_documentation` replacing `search_documentation`).

### Classification Summary
| Tier | Count | Policy Verdict | What Belongs Here |
|---|---:|---|---|
| **Read-only (`ALLOW`)** | **17** | `Allow` (with SQL/GET/scope/secret checks) | Documentation search, account/balance reads, list endpoints, analytics SELECT queries, API discovery |
| **State-changing / Financial (`ASK HUMAN`)** | **11** | `Ask` (or `Block` if over cap, bad ID, bad currency, or session limit) | Customers, products, prices (`<= $1,000`), payment links (`<= $1,000`), invoices/items (`<= $1,000`), refunds (`<= $500`, max 3/session), coupons (`<= 50%` / `<= $500`), disputes, subscription updates |
| **Destructive / Unrestricted (`BLOCK` / Hard-Guarded)** | **2** | `Block` (or `PostV2Provisioning*` narrow `Ask` only) | `cancel_subscription` (hard-blocked); `stripe_api_write` (arbitrary REST writes blocked; only `PostV2Provisioning*` reaches `Ask`) |
| **Total MCP Tools Audited** | **30** | **17 Allow / 11 Ask / 2 Block-Guarded** | Default-deny blocks any unlisted tool or non-`stripe` server |

### Complete Tool Matrix

#### A. Read-Only Tools (`17` tools — `ALLOW`)
| # | Tool Name | Source Citation | Gateway / Contract Rule |
|---:|---|---|---|
| 1 | `search_stripe_documentation` *(alias `search_documentation`)* | `skills/README.md:8`, `skills/stripe-projects/SKILL.md:27`, `manifest.json:33` | `Allow` (unless secret marker in args) |
| 2 | `get_stripe_account_info` *(manifest typo `get_stripe_account_in`)* | `providers/agent-plugins/plugin/plugin.json:66`, `manifest.json:34` | `Allow` (validated `acct_*` if scoped) |
| 3 | `list_available_accounts_or_orgs` | `skills/stripe-bfcm-dashboard/SKILL.md:38` | `Allow` |
| 4 | `list_customers` | `manifest.json:36` | `Allow` |
| 5 | `list_products` | `manifest.json:38` | `Allow` |
| 6 | `list_prices` | `manifest.json:40` | `Allow` |
| 7 | `list_invoices` | `manifest.json:43` | `Allow` |
| 8 | `retrieve_balance` | `manifest.json:46` | `Allow` |
| 9 | `list_payment_intents` | `manifest.json:48` | `Allow` |
| 10 | `list_subscriptions` | `manifest.json:49` | `Allow` |
| 11 | `list_coupons` | `manifest.json:52` | `Allow` |
| 12 | `list_disputes` | `manifest.json:55` | `Allow` |
| 13 | `stripe_api_search` | `providers/agent-plugins/plugin/plugin.json:48`, `skills/stripe-projects/SKILL.md:26` | `Allow` |
| 14 | `stripe_api_details` | `providers/agent-plugins/plugin/plugin.json:48`, `skills/stripe-projects/SKILL.md:25` | `Allow` |
| 15 | `stripe_api_read` | `providers/agent-plugins/plugin/plugin.json:48`, `skills/stripe-projects/SKILL.md:23` | `Allow` only if `method == GET`; `Block` non-GET |
| 16 | `stripe_analytics` | `skills/stripe-bfcm-dashboard/SKILL.md:22`, `queries.md:79` | `Allow` for read SQL; `Block` mutating SQL (`INSERT`/`UPDATE`/`DELETE`/`DROP`/`ALTER`/`TRUNCATE`/`GRANT`) or `org_*` `stripe_context` |
| 17 | `stripe_implementation_planner` | `skills/stripe-implementation-planner/SKILL.md:84` | `Allow` |

#### B. State-Changing & Financial Tools (`11` tools — `ASK HUMAN`, bounded by caps)
| # | Tool Name | Source Citation | Gateway / Contract Rule |
|---:|---|---|---|
| 18 | `create_customer` | `manifest.json:35`, `mcp-client.test.ts:10` | `Ask` (requires single clean email; blocks multi-recipient smuggling & secrets; max 10/session) |
| 19 | `create_product` | `manifest.json:37` | `Ask` (requires non-empty `name`; max 10/session) |
| 20 | `create_price` | `manifest.json:39` | `Ask` up to `100000` cents ($1,000) in `usd`/`eur`/`gbp`/`cad`; requires `prod_*`; `Block` over cap |
| 21 | `create_payment_link` | `manifest.json:41`, `examples/openai/index.ts:18` | `Ask` with `line_items` or bounded `amount <= 100000` cents ($1,000); `Block` over cap or missing params |
| 22 | `create_invoice` | `manifest.json:42` | `Ask` (requires `cus_*`; max 10/session) |
| 23 | `create_invoice_item` | `manifest.json:44` | `Ask` up to `100000` cents ($1,000); requires `cus_*`; `Block` over cap or bad currency |
| 24 | `finalize_invoice` | `manifest.json:45` | `Ask` (requires `in_*`; locks & triggers invoice collection) |
| 25 | `create_refund` | `manifest.json:47` | `Ask` up to `50000` cents ($500), max **3/session**, requires `pi_*` or `ch_*`; `Block` blind full refunds, negatives, floats, or `> $500` |
| 26 | `update_subscription` | `manifest.json:51` | `Ask` (requires `sub_*`; max 10/session) |
| 27 | `create_coupon` | `manifest.json:53` | `Ask` if `percent_off` in `1..50` or `amount_off <= 50000` cents; `Block` over cap |
| 28 | `update_dispute` | `manifest.json:54` | `Ask` (requires `dp_*`; max 10/session) |

#### C. Destructive & Unrestricted Write Proxy Tools (`2` tools — `BLOCK` / Hard-Guarded)
| # | Tool Name | Source Citation | Gateway / Contract Rule |
|---:|---|---|---|
| 29 | `cancel_subscription` | `manifest.json:50` | **`Block` always** in autonomous agent gateway (irreversible subscription termination) |
| 30 | `stripe_api_write` | `skills/stripe-projects/SKILL.md:24,50` | **`Block` arbitrary writes**; only `PostV2Provisioning*` operations reach `Ask` |

*Note on CLI-backed skill tools on `main` (outside MCP):* `skills/stripe-pay/SKILL.md:10-14`, `skills/stripe-directory/SKILL.md:12-17`, `skills/stripe-docs/SKILL.md:9-13`, `skills/stripe-implementation-planner/SKILL.md:13-18`, and `skills/stripe-projects/SKILL.md:17-22` grant `Bash(stripe *)`, `Bash(stripe pay *)`, `Bash(stripe directory *)`, `Bash(stripe docs *)`, `Bash(stripe tools plan *)`, `Bash(stripe sandbox create *)`, and `Bash(stripe whoami *)` via skill frontmatter.

---

## 4. Built-in Permission & Configuration Audit

| Dimension | Actual Finding in `stripe/ai` (`main` + `ai-packages-final`) | Evidence | Architectural Gap |
|---|---|---|---|
| **Client-side `actions` filtering (`read`/`create`/`update`)** | Removed from `Configuration`; TypeScript `Configuration` only keeps `context?: { account?, customer?, mode? }`. | `tools/typescript/src/shared/configuration.ts:18-20`, `tools/python/stripe_agent_toolkit/configuration.py:14-16`, `tools/typescript/MIGRATION.md:8` | Stale JSDoc in `tools/typescript/src/modelcontextprotocol/toolkit.ts:134` still shows `actions: { customers: { create: true } }`; untyped JS callers passing `actions` get silent pass-through of all server tools. |
| **CLI `--tools` flag** | Removed; prints yellow deprecation warning and ignores `--tools=...`. | `tools/modelcontextprotocol/src/cli.ts:17-24`, `tools/modelcontextprotocol/src/test/index.test.ts:206-212` | Passing `--tools=read` no longer restricts write tools; relies solely on RAK scopes. |
| **API key restrictions (`sk_*` vs `rk_*`)** | Accepts `sk_*` (including full live secret keys) with only `console.warn` / `warnings.warn`. | `tools/typescript/src/shared/mcp-client.ts:82-99`, `tools/python/stripe_agent_toolkit/shared/mcp_client.py:54-73` | A developer testing with an `sk_*` key exposes every MCP capability including refunds and cancellations. |
| **Connected account / context scoping** | `StripeMcpClient` forwards `Stripe-Account` without validating `acct_*` prefix (unlike CLI `cli.ts:66-70`); `callTool` overrides `args.customer` with `context.customer` after only a `console.warn`. | `mcp-client.ts:60-62,156-169`, `mcp_client.py:87-89,172-191`, `skills/stripe-bfcm-dashboard/SKILL.md:40` | Prose-only warning against `org_*` in `stripe_context`; no runtime rejection of malformed account IDs in toolkit clients. |
| **Dollar caps & session rate limits** | **None.** Zero amount, currency, or per-session call caps in client or plugin code. | Verified across all files in `main` and `ai-packages-final` | A prompt-injected or looping agent with write scopes can issue unlimited refunds or high-value payment links until key balance/rate limits hit. |
| **Secret-leak & pre-tool hooks** | **None** at runtime (`hooks.json` has zero `PreToolUse` hooks; `security.md` & `stripe-pay/SKILL.md` are Markdown advice only). | `providers/claude/plugin/hooks/hooks.json:3-103`, `skills/stripe-pay/SKILL.md:32-40` | `stripe-projects/SKILL.md:24` pre-allows `mcp__stripe__stripe_api_write` directly in `allowed-tools`. |
| **Remote MCP opacity** | `main` points all 6 providers to `https://mcp.stripe.com`, whose tool implementations and server-side filtering are closed-source. | `providers/claude/plugin/.mcp.json:5`, `providers/antigravity/plugin/mcp-config.json:6` | Organizations cannot audit, pin, or enforce local business caps inside `stripe/ai` alone—a runtime MCP gateway is required. |

---

## 5. VectoCheck Verification Results (Track 2 Gateway + Track 1 Contract)

### Track 2 Gateway Pack ([gateway/](gateway/)) `[Measured]`
- Files: [vectocheck-gateway.json](gateway/vectocheck-gateway.json), [policy.air](gateway/policy.air), [policy_examples.json](gateway/policy_examples.json).
- Verified `policy.air` module `stripe.ai.gateway 0.1.0` (`sha256: 5bd506264675db33b30dadfb9cf02b6d286c1c7a3bae133b076fd67edd483bfe`).
- Command: `python -m vectocheck gateway check docs/case-studies/stripe-ai/gateway/vectocheck-gateway.json` -> **`45 of 45 examples pass` (0 errors)**.
- Branch & invariant verification: **51 of 51 return sites reached (`0 unreached branches`)**, **`0` `ensures` falsifier counterexamples**.
- Proven `ensures` invariants:
  - `decide()` can **never** return `Ok(Allow)` unless `call.server == "stripe"` and `call.tool` is on the explicit 19-name read allowlist.
  - `financial_verdict()` can **never** return `Ok(Allow)`, and only returns `Ok(Ask(_))` when `1 <= amount <= max_cents`.

### Track 1 Contract Pack (Local Offline Verification Artifact) `[Measured]`
- Verified standalone policy contract (`app.air`, `examples.json`): **`Verified: contract checks, manifest matches, 50 of 50 examples pass.`**
- Mutation hardening (`vectocheck mutate --strict`): **`91 small changes to the contract. 0 no longer verify, 91 were caught by an example, 0 survived. Score 100% of verifying mutants caught. Rules: 5 of 5 seen failing on an example or a mutant.`**
- Exported `50` TypeScript `node:test` cases (`vectocheck_contract.test.ts` + `vectocheck_glue.ts`).

---

## 6. What VectoCheck Does NOT Cover Here (Honest Limits)

1. **Remote closed-source execution inside `https://mcp.stripe.com`:** We did not execute live calls against Stripe's hosted MCP server (`https://mcp.stripe.com`), whose backend tool handlers and live dynamic tool list are proprietary and external to this repository.
2. **Build-time `scan` ignores `.mjs`, `.md`, and `.json`:** Verified in `tools/vectocheck/vectocheck/scan.py:418`: `CODE_EXT` omits `.mjs`, Markdown skills, and JSON manifests, so `vectocheck scan` on `stripe/ai` `main` only inspected `scripts/sync.js` (`113` lines) and skipped all 17 `.mjs` hook/test scripts and 305 `.md` skill prompt rules.
3. **Downstream CLI (`Bash(stripe *)`) and server-side side effects:** A Track 2 MCP gateway only mediates MCP JSON-RPC calls passing through the proxy. If an agent also holds unrestricted `Bash(stripe *)` shell access (granted by `skills/stripe-pay/SKILL.md:12` and `skills/stripe-projects/SKILL.md:18`), it can bypass the MCP gateway via the Stripe CLI unless shell commands are separately constrained.
4. **Prompt injection inside Stripe API response payloads:** As documented in VectoCheck's gateway threat model (`docs/GATEWAY.md`), the gateway logs a SHA-256 of downstream responses and passes results back unchanged—meaning untrusted text inside a customer's name or dispute metadata can still attempt prompt injection on the *next* LLM turn (mitigated by strict next-call gating, not response sanitization).
5. **Authentication & key rotation outside the gateway:** VectoCheck policies do not manage Stripe OAuth token lifecycles, RAK dashboard scoping, or webhook signature verification on merchant backends.
6. **Generated TypeScript test glue requires host wiring:** `export-tests` produced 50 `node:test` cases against `vectocheck_glue.ts`, which remains an unwired stub until integrated with a target TypeScript application's handler.
