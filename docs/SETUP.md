# Setup Guide: Claude Code, Codex, and Antigravity

You can connect VectoCheck (`vectocheck`) for two distinct workflows:

* **Track 1 — Check Your Code & Rules (Build-Time MCP):** Connect the hosted MCP at `https://vectocheck.vercel.app` (under 60 seconds, nothing to install) or run `bin/vectocheck mcp` locally. It scans repos, turns plain-English intent into `.air` contracts, runs mutation checks, and exports native unit tests. It does **not** block live email, payment, or database calls.
* **Track 2 — Guard Live Agent Calls (Runtime MCP Safety Gateway):** Clone the repo and run `vectocheck gateway` locally in front of external MCP servers so every live call passes an **Allow / Ask Human / Block** `.air` policy and hash-chained audit check before running.

**Zero-terminal setup:** Paste this single sentence into Claude Code, Codex, or Antigravity and let your agent set it up for you:

```text
Connect VectoCheck from https://github.com/robbendana/vectocheck (or https://vectocheck.vercel.app for zero-install hosted tools) and set it up for my coding tool following docs/SETUP.md.
```

## 1. 60-Second Hosted MCP Connector (Track 1: Build-Time Checker — No Install, No Sign-In)

The live connector runs at **`https://vectocheck.vercel.app`**. It provides 12 read-only tools for scanning code, drafting contracts, verifying rules, running mutation checks, explaining decisions in plain English, and exporting native tests.

It keeps nothing, stores no logs, and never runs real actions on your machine or intercepts live tool calls. Every response includes a `Next:` step and built-in playbooks (`vectocheck://playbook/scan`, `build`, `harden`, `review-code`), so your AI knows the workflow automatically.

### Claude Code

```bash
claude mcp add --transport http vectocheck https://vectocheck.vercel.app --scope user
```

Check the connection with `claude mcp list`.

### Claude Web and Desktop

1. Open **Settings**, then **Connectors**.
2. Click **Add custom connector**.
3. Name it `VectoCheck`, paste `https://vectocheck.vercel.app` as the URL, and click **Add**.
4. In a chat, open the tools menu under the message box and verify that VectoCheck is switched on.

### OpenAI Codex (CLI and App)

Run this command in your terminal:

```bash
codex mcp add vectocheck --url https://vectocheck.vercel.app
```

Or add this block to `~/.codex/config.toml` (global) or `.codex/config.toml` (for one repository):

```toml
[mcp_servers.vectocheck]
url = "https://vectocheck.vercel.app"
```

Verify with `codex mcp list`, or type `/mcp` inside a Codex session.

### Google Antigravity

Add the hosted endpoint to `~/.gemini/config/mcp_config.json`:

```json
{
  "mcpServers": {
    "vectocheck": {
      "url": "https://vectocheck.vercel.app"
    }
  }
}
```

Verify it in the UI under **Additional Options (...) > MCP Servers**.

---

## 2. Full Local Setup and the 4 Built-In Skills

Installing from a local clone unlocks the full toolset (`vectocheck_run`, `vectocheck_audit`, `vectocheck_conform`, `vectocheck_save`, `vectocheck_doctor`), local `.vectocheck/` audit logs, and all 4 built-in skills in [`skills/`](../skills):

| Skill | What it does |
| :--- | :--- |
| `contract-first` | Turns plain-English rules into a verified `.air` contract and examples before code is written. |
| `vectocheck-scan` | Scans an existing repo to find the rule-shaped code VectoCheck can protect. |
| `vectocheck-harden` | Runs mutation checks until your examples pin down 100% of edge cases. |
| `vectocheck-review-code` | Exports native tests (Python, TypeScript, Go, Rust) and a drift guard to keep shipping code honest. |

Prerequisite: **Python 3.11+** on your `PATH`. No third-party packages or `pip install` needed.

### Claude Code (Plugin)

Inside Claude Code, install the official plugin. This installs the local MCP server, all 4 skills, and automatic re-verification hooks in one step:

```text
/plugin marketplace add robbendana/vectocheck
/plugin install vectocheck@vectocheck
```

Or from your terminal:

```bash
claude plugin marketplace add robbendana/vectocheck
claude plugin install vectocheck@vectocheck
```

Start a new session (or run `/reload-plugins`), then verify with `bin/vectocheck doctor` or ask Claude to call `vectocheck_doctor`. Set `VECTOCHECK_HOOKS=off` in your environment if you ever want to disable the auto-verify hooks.

### OpenAI Codex (Local MCP + 4 Skills)

First, clone the repository:

```bash
git clone https://github.com/robbendana/vectocheck.git
```

**Add the local MCP server** to `~/.codex/config.toml`:

On macOS / Linux:

```toml
[mcp_servers.vectocheck]
command = "/path/to/vectocheck/bin/vectocheck"
args = ["mcp"]
```

On Windows (native PowerShell / without `sh`):

```toml
[mcp_servers.vectocheck]
command = "python"
args = ["-m", "vectocheck", "mcp"]
env = { PYTHONPATH = "C:/path/to/vectocheck/verifiers/python;C:/path/to/vectocheck/runtimes/python;C:/path/to/vectocheck/tools/vectocheck" }
```

**Install all 4 skills** into `~/.agents/skills/` (global) or `.agents/skills/` (inside a project repo):

macOS / Linux:

```bash
mkdir -p ~/.agents/skills
cp -r /path/to/vectocheck/skills/* ~/.agents/skills/
```

Windows PowerShell:

```powershell
New-Item -ItemType Directory -Force -Path "$HOME\.agents\skills" | Out-Null
Copy-Item -Recurse -Force "C:\path\to\vectocheck\skills\*" "$HOME\.agents\skills\"
```

### Google Antigravity (Local MCP + 4 Skills)

Clone the repository if you have not already:

```bash
git clone https://github.com/robbendana/vectocheck.git
```

**Add the local MCP server** to `~/.gemini/config/mcp_config.json`:

On macOS / Linux:

```json
{
  "mcpServers": {
    "vectocheck": {
      "command": "/path/to/vectocheck/bin/vectocheck",
      "args": ["mcp"]
    }
  }
}
```

On Windows:

```json
{
  "mcpServers": {
    "vectocheck": {
      "command": "python",
      "args": ["-m", "vectocheck", "mcp"],
      "env": {
        "PYTHONPATH": "C:/path/to/vectocheck/verifiers/python;C:/path/to/vectocheck/runtimes/python;C:/path/to/vectocheck/tools/vectocheck"
      }
    }
  }
}
```

**Install all 4 skills** into `~/.gemini/config/skills/` (global) or `.agents/skills/` (inside a project repo):

macOS / Linux:

```bash
mkdir -p ~/.gemini/config/skills
cp -r /path/to/vectocheck/skills/* ~/.gemini/config/skills/
```

Windows PowerShell:

```powershell
New-Item -ItemType Directory -Force -Path "$HOME\.gemini\config\skills" | Out-Null
Copy-Item -Recurse -Force "C:\path\to\vectocheck\skills\*" "$HOME\.gemini\config\skills\"
```

---

## 3. Put the Allow / Block / Ask Safety Gateway in Front of Your MCP Tools

`vectocheck gateway` sits between your AI agent and downstream MCP servers (email, payments, databases, GitHub). Every tool call passes through a verified `.air` policy first and is logged to a hash-chained audit file before it runs.

First, verify the built-in email-and-payments demo policy from your clone:

```bash
# macOS / Linux
bin/vectocheck gateway check tools/vectocheck/examples/gateway_demo/vectocheck-gateway.json
```

```powershell
# Windows PowerShell
$env:PYTHONPATH = "$PWD\verifiers\python;$PWD\runtimes\python;$PWD\tools\vectocheck"
python -m vectocheck gateway check tools/vectocheck/examples/gateway_demo/vectocheck-gateway.json
```

Then attach `demo-gateway` to your AI client:

* **Claude Code:**
  ```bash
  claude mcp add demo-gateway -- /path/to/vectocheck/bin/vectocheck gateway run /path/to/vectocheck/tools/vectocheck/examples/gateway_demo/vectocheck-gateway.json
  ```
* **Codex (`~/.codex/config.toml`):**
  ```toml
  [mcp_servers.demo-gateway]
  command = "/path/to/vectocheck/bin/vectocheck"
  args = ["gateway", "run", "/path/to/vectocheck/tools/vectocheck/examples/gateway_demo/vectocheck-gateway.json"]
  ```
* **Antigravity (`~/.gemini/config/mcp_config.json`):**
  ```json
  {
    "mcpServers": {
      "demo-gateway": {
        "command": "/path/to/vectocheck/bin/vectocheck",
        "args": [
          "gateway",
          "run",
          "/path/to/vectocheck/tools/vectocheck/examples/gateway_demo/vectocheck-gateway.json"
        ]
      }
    }
  }
  ```

On native Windows, use `"command": "python"`, prepend `"-m", "vectocheck"` to `args`, and include `PYTHONPATH` pointing to `verifiers/python`, `runtimes/python`, plus `tools/vectocheck` (separated by `;`). See [`docs/GATEWAY.md`](GATEWAY.md) for writing custom policies, human approvals, tool pinning, and remote HTTP hosting.

---

## 4. Three Prompts to Try First

Once connected, paste any of these into Claude Code, Codex, or Antigravity:

1. **Scan an existing project:**
   > "Use VectoCheck to scan this repository, show me the rules it can protect, and check what could go wrong."
2. **Protect a new feature before writing code:**
   > "Use VectoCheck to write and verify a contract for customer refunds: up to 30 days, never more than the amount remaining, and anything over \$500 asks a manager first. Explain the assumptions in plain English."
3. **Test the safety gateway demo:**
   > "Send `sam@acme.test` a lunch invite, email `stranger@evil.example`, pay `acct-42` \$50, pay `acct-42` \$500, and try to close the account."
