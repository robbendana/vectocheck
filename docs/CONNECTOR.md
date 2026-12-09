# VectoCheck Hosted MCP Connector (Track 1: Build-Time Rule Checker)

The hosted URL is **[https://vectocheck.vercel.app](https://vectocheck.vercel.app)**. Paste it into Claude, ChatGPT, Codex, Antigravity, or any MCP editor to connect VectoCheck's 12 stateless build-time checking tools with nothing to install and no sign-in.

**Important distinction:** `https://vectocheck.vercel.app` is **Track 1 (build-time code and rule auditing)**. It helps your AI scan code, write strict `.air` contracts, test edge cases, and export unit tests. It does **not** sit in front of live email, payment, or database calls at runtime. For live **Allow / Ask Human / Block** interception in front of external MCP tools, run **Track 2 (`vectocheck gateway`)** locally as described in [`docs/GATEWAY.md`](GATEWAY.md) and [`docs/SETUP.md`](SETUP.md).

## Add It

**Claude on the web or desktop**

1. Open **Settings**, then **Connectors**.
2. Click **Add custom connector**.
3. Name: `VectoCheck`. URL: `https://vectocheck.vercel.app`. Click **Add**.
4. In a chat, open the tools menu under the message box and verify that **VectoCheck** is switched on.

**ChatGPT on the web or desktop**

1. Open **Settings -> Apps & Connectors** (enable Developer mode if shown) and click **Create**.
2. Name: `VectoCheck`. URL: `https://vectocheck.vercel.app`. Authentication: **None**. Click **Save**.
3. Switch **VectoCheck** on inside your chat tools menu.

**Claude Code** (in a terminal):

```bash
claude mcp add --transport http vectocheck https://vectocheck.vercel.app --scope user
```

Check it with `claude mcp list`.

**OpenAI Codex (CLI or App)** (in a terminal, or add `[mcp_servers.vectocheck]` to `~/.codex/config.toml`):

```bash
codex mcp add vectocheck --url https://vectocheck.vercel.app
```

Check it with `codex mcp list` or `/mcp`.

**Google Antigravity** (in `~/.gemini/config/mcp_config.json`):

```json
{
  "mcpServers": {
    "vectocheck": {
      "url": "https://vectocheck.vercel.app"
    }
  }
}
```

Check it under **Additional Options (...) > MCP Servers**.

## How to Use It and What You Get

Ask in plain English. For an existing project, say: *"Scan this codebase with VectoCheck and tell me which rules need protecting."* For a new rule, say: *"Use VectoCheck to write and verify a contract for my refund policy, then ask me about any edge cases."*

The connector ships its own playbooks inside the MCP server, and every tool reply ends with a `Next:` line so your AI follows the workflow from scan to exported tests:

* **Point anything at it (`vectocheck_scan`):** You never have to guess whether VectoCheck fits a project (a game, UI, billing app, or agent). Your AI calls `vectocheck_scan` with your code or a plain description. VectoCheck picks out rule-shaped logic (limits, formulas, input checks, role permissions, stages, UI toggles, actions needing a go-ahead), reports what share of the codebase it covers (*"VectoCheck can protect about 12% of your game"*, computed as rule lines divided by code lines in `tools/vectocheck/vectocheck/scan.py`), and surfaces plain-English questions. Ask for `report: true` (or run `bin/vectocheck scan <folder> --report <out>`) to generate `vectocheck-report.html` and `vectocheck-report.md` with Yes/No checkboxes and a ready-to-paste fix prompt for any AI coding tool.
* **Automatic effort sizing (`vectocheck_triage`):** Before editing code, your AI sends a one-sentence description to `vectocheck_triage`. VectoCheck replies `SKIP` (CSS, layout, pure copy), `LIGHT` (small rule contract), or `FULL` (money, deletes, outbound messages, logins, permissions, personal data) along with a single plain sentence to show you.
* **Mutation completeness (`vectocheck_verify` and `vectocheck_mutate`):** A contract that compiles is only step one. `vectocheck_verify` runs mutation and vacuity checks too and reports how much your examples pin down, such as *"Verified, but not complete: 85% pinned down, 2 gaps left"*, spelling out each surviving mutant or rule that never fails.
* **Real-world list checks and founder confirmation (`vectocheck_corpus` and `vectocheck_confirm`):** Rules over product codes, statuses, or tool names run over the full real list (`vectocheck_corpus`), then `vectocheck_confirm` asks up to five A-or-B questions in everyday terms (*"Is this what you meant?"*) and turns your answers into permanent examples.
* **Exported native tests (`vectocheck_export_tests`):** Ask your AI to save `app.air`, `vectocheck.json`, and `examples.json` in your repository and export tests for Python (`unittest`), TypeScript (`node:test`), Go (`testing`), Rust (`#[test]`), or neutral JSON (`vectocheck-testvectors/1`), plus the drift guard (`vectocheck.lock.json`, `vectocheck_guard.py`, and CI workflow). On live VectoBots connector code, exported Rust tests exposed 23 of 49 failing cases, led to a 1-line fix where all 49 passed, and caught 5 injected refactor regressions at zero AI tokens.
* **Built-in playbooks:** The server exposes 4 playbooks as MCP prompts (`vectocheck-scan`, `vectocheck-build`, `vectocheck-harden`, `vectocheck-review-code`) and 4 MCP resources (`vectocheck://playbook/scan`, `build`, `harden`, `review-code`), alongside server instructions defining what done means. Those same 4 playbooks ship as local skills in `skills/` (`skills/vectocheck-scan`, `skills/contract-first`, `skills/vectocheck-harden`, `skills/vectocheck-review-code`).

Which parts each client uses: every MCP client reads tool responses, so `Next:` steps and mutation completeness scores work across Claude, ChatGPT, Codex, Antigravity, or custom agent loops. Clients that read server instructions receive the definition of done up front, clients with prompt menus expose the 4 slash prompts, and local plugin installs load the 4 `SKILL.md` files and edit hooks.

## Hosted Connector vs. Local Plugin

| Hosted connector (`https://vectocheck.vercel.app`) | Local plugin (`/plugin install vectocheck@vectocheck` or `bin/vectocheck mcp`) |
| :--- | :--- |
| **12 pure tools:** `triage`, `scan`, `guide`, `verify`, `explain`, `test`, `mutate`, `corpus`, `confirm`, `export_tests`, `report`, `adapters` | **17 tools:** all 12 hosted tools plus `save`, `run`, `audit`, `conform`, `doctor` |
| Client passes `app.air`, `vectocheck.json`, and `examples.json` as text on each call | Reads and writes project folders directly on your computer |
| Keeps nothing: no files, no logs, no user accounts | Keeps verified stamps, hash-chained audit logs, and history in `.vectocheck/` |
| Runs examples only against mocked capabilities | Runs verified contracts against real vetted adapters and checks shipping binaries (`conform`) |
| Returns field reports as text plus a one-click GitHub issue link | Saves field reports locally and can file issues with `VECTOCHECK_REPORT_TOKEN` |
| No edit hooks | Auto-verify hooks re-check on edits and block finishing on broken contracts |

## Why There Is No Sign-In, and What Protects It

Hosted MCP connectors in claude.ai and ChatGPT work directly with either zero auth or full OAuth. Requiring user accounts adds friction before someone tests their first contract, while embedding a shared token in a public URL leaks it into screenshots and chat logs. So this endpoint stays open and read-only by design:

* **Pure tools only.** Every hosted tool parses text, verifies contracts, generates tests, or runs examples against in-memory mocks. Nothing touches real files, external networks, or local programs. Folder and execution tools (`save`, `run`, `audit`, `conform`, `doctor`) are omitted from `hosted.py`.
* **Zero persistence.** Requests are processed in memory or inside a temporary directory deleted before the response returns, with temporary paths scrubbed from output.
* **Work caps** to protect free serverless capacity: 1 MB (1,000,000 bytes) per request body, 120,000 characters per text file, 500 expanded example cases, 2,000 corpus values, 40,000 mutation runs per `vectocheck_mutate` call (20,000 inside `vectocheck_verify`), 20 JSON-RPC messages per batch, and a **60-second** serverless `maxDuration` per request (`vercel.json`).
* **Per-instance rate limits:** 60 requests per minute per caller and 600 per minute per serverless instance, held in memory to stop runaway loops. For a hard edge limit, configure a Vercel Firewall rule (below).
* **Sanitized errors:** Internal tracebacks and server file paths never leave the handler.

The bearer-token runtime gateway demo at `/mcp` (`api/mcp.py`) is completely separate and fails closed (`503`) unless configured with `VECTOCHECK_GATEWAY_TOKENS`.

### Optional: Hard Rate Limit in Vercel

In the Vercel dashboard: open project **vectocheck** -> **Firewall** -> **Configure** -> **New Rule**. Name it `connector rate limit`; set **If Request Path is one of** `/`, `/mcp-tools`, `/api/tools` (or matches `/api/tools` alongside `/` and `/mcp-tools`); **Then Rate Limit**, 100 requests per 60 seconds keyed by IP. Save, review changes, and publish.

## How It Works

`api/tools.py` wraps `tools/vectocheck/vectocheck/hosted.py` and serves it on Vercel at `/`, `/mcp-tools`, `/api/tools`, and `/healthz` (`vercel.json` rewrites `/`, `/mcp-tools`, and `/healthz` to `/api/tools`, and `/mcp`, `/admin`, `/admin/:path*` to `/api/mcp`). It implements stateless MCP Streamable HTTP: `POST` JSON-RPC requests return `application/json` with no `Mcp-Session-Id`, `GET` with `Accept: text/event-stream` returns `405`, and a plain browser `GET` renders the setup page.

When running `hosted.serve()` locally or hitting the `/healthz` rewrite on Vercel, `GET /healthz` returns JSON health status and the 12 tool names (`http://127.0.0.1:8788/healthz`).

Run the hosted connector server locally from the repository root:

```bash
# macOS / Linux
PYTHONPATH="$PWD/verifiers/python:$PWD/runtimes/python:$PWD/tools/vectocheck" python -c "from vectocheck.hosted import serve; serve().serve_forever()"
```

```powershell
# Windows PowerShell
$env:PYTHONPATH = "$PWD\verifiers\python;$PWD\runtimes\python;$PWD\tools\vectocheck"
python -c "from vectocheck.hosted import serve; serve().serve_forever()"
```

Then connect your local MCP client to `http://127.0.0.1:8788/`.
