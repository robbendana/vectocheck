# VectoCheck hosted MCP connector

The link is **https://vectocheck.vercel.app**. Paste it into Claude Code, Codex, Antigravity, or Claude on the web and VectoCheck's authoring tools are ready. Nothing to install and no sign-in.

For full local setup (including the 4 built-in skills and the Allow / Block / Ask safety gateway), see [`docs/SETUP.md`](SETUP.md).

## Add it

**Claude on the web or the desktop app**

1. Open **Settings**, then **Connectors**.
2. Click **Add custom connector**.
3. Name: `VectoCheck`. URL: `https://vectocheck.vercel.app`. Click **Add**.
4. In a chat, open the tools menu (the sliders icon under the message box) and check that
   VectoCheck is switched on.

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

## Use it

Ask in plain words, for example: *"Use VectoCheck to write and verify a contract for a tip
splitter, then explain it to me."* Claude reads the guide, writes the contract, the manifest and the
examples, verifies them until they pass, and shows you the plain-English report before building.

You don't have to tell the AI to run the deeper checks. The connector carries its own playbook (a
"skill inside the MCP server"), and every answer ends with the next step, so any AI follows it to the
end:

- **Point anything at it.** You don't decide whether VectoCheck fits your project (a game, a screen,
  a shop, an agent). The AI's first call is `vectocheck_scan` with your code (or its own description of
  it). VectoCheck picks out the rule-shaped parts it is good at (limits, formulas, checks on input, who
  can do what, stages, what switches on or off, actions that need a go-ahead), says how much of the code
  that is ("VectoCheck can protect about 12% of your game"), and asks plain "is this what you meant?"
  questions. The share is rule lines divided by code lines (see `tools/vectocheck/vectocheck/scan.py`).
  Ask for `report: true` (or run `vectocheck scan <folder> --report <out>`) to get a shareable page for
  non-developers, with a box to paste into any AI coding tool so it fixes everything until the checks pass.
- **It decides how careful to be.** The AI's first call is `vectocheck_triage`: it describes the
  change in a sentence, and VectoCheck answers skip (look and feel, no extra checks), light (a small
  contract for the key rules) or full (the whole workflow, for money, deleting, sending messages,
  logins and permissions, and personal data), with one plain sentence the AI passes on to you, such
  as *"This touches money, so I'm checking it fully."* You never have to decide.
- **Verified is not done.** Once a contract verifies, `vectocheck_verify` also runs the mutation and
  rule checks and says how much of the contract the examples pin down, for example *"Verified, but not
  complete: 85% pinned down, 2 gaps left"*, with each gap spelled out. Only 100% (or gaps the person
  accepted) counts as done.
- **Every answer ends with `Next:`**: add the missing examples, run the corpus on the real list, show
  the person the explanation, export the tests, and finally file the field report.
- **Playbooks**: the server offers three as MCP prompts and as resources
  (`vectocheck://playbook/build`, `harden`, `review-code`), and its instructions list what done means.
  The same playbooks ship as skills in the plugin (`skills/vectocheck-harden`,
  `skills/vectocheck-review-code`, and `skills/contract-first`).

Which part each client uses: every client reads the tool answers, so the `Next:` lines and the
completeness score work everywhere (Claude, ChatGPT, Vectobots or any MCP client). Clients that read
server instructions (Claude, and most agent frameworks) also get the definition of done up front.
Clients with a prompt menu (Claude Desktop, Claude Code's `/` menu) show the playbooks as commands, and
clients that load skills (Claude Code with the plugin) use the SKILL.md files.

In a code project, ask Claude to keep the three files (`app.air`, `vectocheck.json`,
`examples.json`) in the repo and to export the examples as tests for the app with
`vectocheck_export_tests`. Then the app's own test command keeps the code and the contract in step.

## What it can and can't do

| Hosted connector (this link) | Local plugin (`/plugin install vectocheck@vectocheck`) |
|---|---|
| triage, guide, verify, explain, test, mutate, corpus, export tests, report, adapters | all of those, plus run, audit, conform, save, doctor |
| Claude passes the project as text on every call | works on project folders on your computer |
| keeps nothing: no files, no logs, no accounts | keeps the verified stamp, audit log and history in `.vectocheck/` |
| never runs real actions (examples run against mocks) | runs verified contracts for real through vetted adapters |
| field reports come back as a one-click GitHub link | field reports are saved locally, optionally filed with a token |
| no hooks | hooks re-verify on every change and block finishing on a failing contract |

## Why there is no sign-in, and what protects it

claude.ai connectors accept either no sign-in or a full OAuth login. OAuth means building accounts,
which is deferred. A secret in the URL would be copied into chats and screenshots and can't be
revoked per person. So the hosted connector is open, and is made safe by what it is:

* **Pure tools only.** Every tool parses text, checks it and runs examples against mocks. Nothing
  touches files, programs, networks or real adapters, so there is nothing to steal or break. The
  tools that do touch real things (run, audit, conform, save, doctor) are not offered here.
* **Nothing kept.** Each request is answered and forgotten. Tools that need a folder internally use a
  throwaway temporary folder that is deleted before the answer goes out, and its path is removed
  from every answer.
* **Caps on work**, to protect the free hosting budget: 1 MB per request, 120,000 characters per
  file, 500 example cases, 2,000 corpus values, 40,000 mutation runs, 20 messages per batch, and a
  20-second time limit per request.
* **Rate limits**: 60 requests a minute per caller and 600 a minute per server instance. They are
  kept in memory, so each Vercel instance counts on its own; they stop runaway loops, not a
  determined attacker. For a hard limit, add a Vercel Firewall rate-limit rule (below).
* **No stack traces or server paths** in error messages.

The bearer-token gateway at `/mcp` is separate and unchanged.

### Optional: a hard rate limit in Vercel

In the Vercel dashboard: project **vectocheck**, **Firewall**, **Configure**, **New Rule**. Name it
`connector rate limit`; If **Request Path** **equals** `/`; Then **Rate Limit**, 100 requests per 60
seconds, keyed by IP. Save, then **Review Changes** and **Publish**.

## How it works

`api/tools.py` serves `tools/vectocheck/vectocheck/hosted.py` at `/` (also `/mcp-tools` and
`/api/tools`). It speaks MCP Streamable HTTP in stateless mode: a POST with JSON-RPC is answered with
JSON, there is no `Mcp-Session-Id`, and a GET asking for an event stream gets 405. A plain GET in a
browser shows a short page with the steps above. `GET /healthz` lists the tools. The tools reuse the
local server's code (`mcp_server.py`), so a contract verifies the same way in both.

Run it on your computer: `python3 -c "from vectocheck.hosted import serve; serve().serve_forever()"`
from `tools/vectocheck` with the repo's Python paths set, then use `http://127.0.0.1:8788/`.
