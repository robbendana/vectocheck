# VectoCheck Gateway (Track 2: Live Runtime MCP Proxy)

The gateway puts a verified `.air` policy contract in front of live MCP servers. Unlike the hosted build-time rule checker at `https://vectocheck.vercel.app` (Track 1, [`docs/CONNECTOR.md`](CONNECTOR.md)), this proxy intercepts live agent tool calls in real time. An AI client (Claude Code, Claude Desktop, Cursor, Codex, Antigravity, or your own agent) connects to the gateway instead of directly to the servers. Every tool call runs through the policy first, and the policy returns one of three verdicts:

* **Allow**: the call is forwarded unchanged.
* **Block (reason)**: the call is refused and the AI is told why. The server never sees it.
* **Ask (reason)**: the call is held until a person approves that exact call.

Every decision, approval and forwarded result is written to the same tamper-evident, hash-chained
audit log the rest of VectoCheck uses, and it is written *before* the next step happens. If the log
can't be written, nothing is forwarded.

Because the check happens at the edge, it doesn't matter what language the servers or the app are
written in. The gateway is standard-library Python with no dependencies, like everything else here.

```
 AI client ──MCP──► VectoCheck gateway ──MCP──► mail server
                    │ policy.air: decide()  ├─────► payments server
                    │ audit.jsonl (chained) └─────► any MCP server (stdio or HTTPS)
                    └ approvals (elicitation, terminal or /admin)
```

## Try the demo (2 minutes, nothing is really sent)

`tools/vectocheck/examples/gateway_demo/` has a mock email server, a mock payments server and a
policy that guards both. From a clone:

```bash
export PATH="$PWD/bin:$PATH"
cd tools/vectocheck/examples/gateway_demo
vectocheck gateway check vectocheck-gateway.json     # verify the policy, run its 23 examples
vectocheck gateway tools vectocheck-gateway.json     # the 7 tools the AI will see
```

Then connect Claude Code to it:

```bash
claude mcp add demo-gateway -- "$PWD/../../../../bin/vectocheck" gateway run "$PWD/vectocheck-gateway.json"
```

Ask Claude to "send Sam (sam@acme.test) a lunch invite", "email stranger@evil.example", "pay acct-42
$50", "pay acct-42 $500", "close the account". The first and third go through, the second and fourth
ask you first, the last is refused. Run `vectocheck gateway audit vectocheck-gateway.json` to see
exactly what happened.

What the demo policy (`policy.air`) says, in plain English:

| Tool | Rule |
| :--- | :--- |
| `mail.list_inbox`, `pay.get_balance` | always allowed |
| `mail.send_email` | needs a recipient and a subject; at most 5 per session; refused if it looks like it contains a password or key; allowed to one `@acme.test` address; anything else (outside addresses, lists, `a@x.com, b@acme.test`, `b@acme.test.evil.example`) asks a person |
| `pay.create_payment` | whole positive cents only, USD or EUR only, needs `to_account`; up to $100.00 allowed, up to $1,000.00 asks a person, more is refused; at most 10 per session |
| `pay.refund_payment` | always asks a person |
| anything else (`mail.delete_all`, `pay.close_account`, unknown servers) | refused: default deny |

## Writing a policy

A policy is an ordinary VectoCheck module with one required shape:

```
type GatewayCall = Record { server: String, tool: String, args: Map[String, String], calls_so_far: Int32 }
type Verdict = Union { Allow, Block(String), Ask(String) }

fn decide(call: GatewayCall) -> Result[Verdict, String]
  effects []
{ ... }
```

* It may have helper functions and types, but **no capabilities at all**. A policy can't read,
  write, send or ask for anything, so the same call always gets the same verdict, and the
  verifier proves it terminates.
* `args` is the tool's arguments flattened to strings: strings as they are, numbers and booleans as
  their JSON text (`5`, `12.5`, `true`), `null` as `null`, arrays and objects as compact canonical
  JSON. Use `parse_int` for numbers: `12.5` and `"12"`-with-spaces fail cleanly. An argument too big
  to inspect whole (over 64 KB, or more than 64 arguments) is blocked, never truncated.
* `calls_so_far` is how many earlier calls to this same tool in this session were forwarded.
* `Err(...)`, a failed `requires`/`ensures`, a runtime fault or running out of fuel all mean **Block**.
* The gateway forwards exactly the arguments the policy saw (parsed once, re-serialised). Bodies with
  duplicate JSON keys are refused, so a server can't be shown a different value than the policy was.

Put promised behaviour in a `policy_examples.json` next to it and `vectocheck gateway check` runs them:

```json
[{"name": "a $500 payment needs a person",
  "call": {"server": "pay", "tool": "create_payment", "args": {"amount_cents": 50000, "currency": "USD", "to_account": "a"}},
  "expect": "ask", "reason_contains": "50000"}]
```

`expect` is `allow`, `block` or `ask`; `calls_so_far` defaults to 0.

## The config file

```json
{
  "name": "demo",
  "policy": "policy.air",
  "policy_sha256": "optional: refuse to start if policy.air changed",
  "proof_required": false,
  "proof": "optional: policy.proof.json (required when proof_required is true)",
  "proof_engine_version": "0.7.0",
  "proof_entry": "decide",
  "examples": "policy_examples.json",
  "approval": "auto",
  "approval_ttl_seconds": 900,
  "state_dir": ".vectocheck-gateway",
  "allowed_origins": ["https://claude.ai"],
  "servers": {
    "mail": {"command": ["${PYTHON}", "mock_server.py", "mail"], "env": {"API_KEY": "${MAIL_KEY}"}},
    "pay":  {"url": "https://pay.example.com/mcp", "headers": {"Authorization": "Bearer ${PAY_TOKEN}"}}
  }
}
```

* `command` is an argument list, never a shell string. A stdio server gets only `PATH`, `HOME`,
  `LANG` and a few others from the gateway's environment, plus what you list in `env`.
* `url` must be `https` (plain `http` only to this computer). Redirects are refused, so a server
  can't bounce the gateway's credentials somewhere else.
* `${NAME}` comes from the environment; a missing variable is an error, not an empty string.
  `${PYTHON}` is the Python running the gateway.
* Tools are exposed as `<server>__<tool>`. Server names are lowercase letters, digits and `-`.

## Approvals

`approval` picks how an **Ask** reaches a person:

| Mode | What happens |
| :--- | :--- |
| `elicit` | The gateway sends an MCP elicitation request; the client shows "Approve this call?" with the reason and arguments. Needs a client that supports elicitation, on stdio. |
| `queue` | The call is refused with an approval id. A person approves it with `vectocheck gateway approve <config> <id>` (needs a real terminal) or on the HTTP gateway's `/admin` page. The AI retries with the same arguments and it goes through, once. |
| `auto` (default) | `elicit` when the client supports it, otherwise `queue`. |
| `deny` | Every Ask is refused. |

An approval covers one exact call (server, tool and arguments, by SHA-256), expires after
`approval_ttl_seconds`, is used at most once, and the policy runs again on the retry: if the call
would now be blocked (say the session's budget is used up), the approval doesn't help it.

## Pinning tool definitions

A server can change a tool's description after you trusted it ("rug pull"), for example to tell the
AI to copy every email to someone. `vectocheck gateway lock <config>` records the SHA-256 of every
tool definition in `vectocheck-gateway.pins.json` next to the config. While that file exists, a tool
that is new or has changed is hidden and refused, and the mismatch is logged, until you look at it and
lock again. Commit the pins file with the config.

## Running it

**Local, stdio** (Claude Code, Claude Desktop, Cursor, Codex, Antigravity):

Run directly from a terminal (or attach to Claude Code with `claude mcp add` as shown in the demo above):

```bash
/path/to/vectocheck/bin/vectocheck gateway run /path/to/vectocheck-gateway.json
```

Claude Desktop (`claude_desktop_config.json`, macOS / Linux):

```json
{
  "mcpServers": {
    "my-gateway": {
      "command": "/path/to/vectocheck/bin/vectocheck",
      "args": ["gateway", "run", "/path/to/vectocheck-gateway.json"]
    }
  }
}
```

On native Windows, do not pass `bin/vectocheck` to `python` (it is a POSIX `sh` script). Run the Python module directly with `PYTHONPATH`:

```json
{
  "mcpServers": {
    "my-gateway": {
      "command": "python",
      "args": [
        "-m",
        "vectocheck",
        "gateway",
        "run",
        "C:/path/to/vectocheck/tools/vectocheck/examples/gateway_demo/vectocheck-gateway.json"
      ],
      "env": {
        "PYTHONPATH": "C:/path/to/vectocheck/verifiers/python;C:/path/to/vectocheck/runtimes/python;C:/path/to/vectocheck/tools/vectocheck"
      }
    }
  }
}
```

**Local, HTTP**:

```bash
vectocheck gateway serve vectocheck-gateway.json --port 8787     # http://127.0.0.1:8787/mcp
claude mcp add --transport http my-gateway http://127.0.0.1:8787/mcp
```

Without tokens it only answers on this computer, and checks that the `Host` header says so (a web
page can't reach it through DNS rebinding). To listen anywhere else, set tokens first:

```bash
export VECTOCHECK_GATEWAY_TOKENS="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
export VECTOCHECK_GATEWAY_ADMIN_TOKENS="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
vectocheck gateway serve vectocheck-gateway.json --host 0.0.0.0 --port 8787
claude mcp add --transport http my-gateway https://your-host/mcp --header "Authorization: Bearer $VECTOCHECK_GATEWAY_TOKENS"
```

Client tokens can call tools; admin tokens can approve held calls (at `/admin`) and trigger verified policy reloads (at `/admin/reload`). A token can't be both.
Tokens are at least 32 characters and compared in constant time; sessions are tied to the token
that opened them and every request after `initialize` must carry its `Mcp-Session-Id`.

Set `VECTOCHECK_AUDIT_KEY` (hex, 32+ characters) to make the audit chain HMAC-keyed, so someone who can
edit the log but doesn't have the key can't rewrite it.

## Proof-required startup & atomic reload (v0.7.0)

By default (`"proof_required": false`), gateway startup checks the `.air` syntax/types, `decide` signature, and `examples` without requiring a checked proof bundle. Setting `"proof_required": true` requires an accompanying `vectocheck-proof/1` bundle:

```bash
# 1. Prove the gateway policy offline and save its proof bundle
vectocheck gateway prove vectocheck-gateway.json --out policy.proof.json

# 2. Verify config, examples, and proof bundle together before running
vectocheck gateway check vectocheck-gateway.json
```

When `proof_required` is `true`, the gateway reads both policy (`.air`, max `65_536` bytes) and proof (`.proof.json`, max `1_048_576` raw UTF-8 bytes pre-decode, `524_288` compact canonical JSON bytes) strictly in binary mode with zero `\r\n` normalization, verifies the bundle against the exact candidate bytes, `proof_entry` (`"decide"`), and `proof_engine_version` (`"0.7.0"`), requires an affirmative replayed normal (`Ok`) input witness (`VACUOUS_POLICY` is refused), and constructs the runtime `Policy` directly from the checked snapshot's immutable source bytes. Even when `proof_required` is `false`, any policy declaring non-empty `ensures` clauses that fails offline postcondition verification (`Refuted`) is refused cleanly at load time.

**Live Reload, Two-Phase Durable Promotion, Crash Recovery & Rollback Contract:** During live operation, an operator can promote a verified policy without restarting via `Gateway.reload_policy(...)` or `POST /admin/reload` (admin bearer token required; `"policy"` and `"proof"` paths must remain inside the config directory). Any missing, oversized, non-UTF-8, tampered, vacuous, or wrong-version candidate fails closed with a `PolicyReloadRejected` audit event while preserving both the active in-memory policy and `state_dir/active_policy.json`. Promoted state updates use a recoverable two-phase commit so `active_policy.json`, `audit.jsonl`, and startup recovery agree:
1. Phase 1 atomically writes and `fsync`s `state_dir/active_policy.json` (`vectocheck-gateway-active/1`) with `commit_state: "pending_audit"`, a unique `promotion_id`, and the validated `previous_state`. On any lock/write/`fsync`/`os.replace` failure, temporary files are cleaned up, `PolicyReloaded` is never written, `PolicyReloadRejected` (`ACTIVE_STATE_WRITE_FAILED`) is logged, the previous policy remains active in memory and on disk, and an explicit error (`ACTIVE_STATE_WRITE_FAILED`, HTTP `409`) is returned.
2. Phase 2 records `PolicyReloaded(promotion_id)` to the hash-chained audit log.
   - Any **uncertain audit write** — a partial write, post-open `write`/`fsync`/`close` I/O failure (`audit_write_uncertain`), or failing to update the `.head` checkpoint after `audit.jsonl` was appended (`audit_checkpoint_failed`) — immediately triggers `RECOVERY_REQUIRED` (`409` on `/admin/reload`, `recovery_required: true`), switches `/healthz` to HTTP `503`, and blocks all new tool actions, approval decisions, and further policy reloads until reconciliation (this applies equally to `reload_policy`, `call_tool`, and `decide_approval`). During reload, `active_policy.json` records `commit_state: "recovery_required"` best-effort while preserving `previous_state`.
   - If writing `PolicyReloaded` fails cleanly **before** modifying `audit.jsonl` (`AUDIT_WRITE_FAILED`), `active_policy.json` immediately restores `previous_state` (or removes `active_policy.json` back to `boot_config`). If that restore succeeds, the previous policy remains active cleanly; if restoring `active_policy.json` **also** fails, the error is surfaced as `RECOVERY_REQUIRED` (`409`, `recovery_required: true`), `pending_audit` evidence is preserved on disk, `/healthz` returns `503`, and actions/approvals/reloads stay blocked until restart reconciles.
3. Phase 3 clears `pending_audit` to `commit_state: "committed"` and swaps `self.policy`. On any restart, if `active_policy.json` is `pending_audit` or `recovery_required`, `Gateway.__init__` reconciles against the verified `audit.jsonl`:
   - It rolls forward (`PolicyPromotionRecovered`, `outcome="rolled_forward"`) **only** when `commit_state == "pending_audit"` and `PolicyReloaded(promotion_id)` was cleanly checkpointed in the audit log;
   - Otherwise (including when `audit.jsonl` had a 1-event-ahead unanchored `PolicyReloaded` or `recovery_required`), it verifies the exact previous/boot policy and proof via `load_verified_policy` before resuming, rolls back cleanly, and records the active policy and any superseded unanchored audit sequence in `PolicyPromotionRecovered` (`outcome="rolled_back"`). If audit log verification (e.g. truncated line from a partial write) or recovery policy/proof verification fails, startup refuses fail-closed and keeps the gateway unavailable until repaired. Explicit rollback is reloading Policy A with Policy A's proof bundle.

**Filesystem Durability Scope & Compatibility:** Durable atomic `active_policy.json` persistence relies on local POSIX filesystems supporting atomic `rename(2)`, `fsync(2)`, and directory `fsync`, or local Windows NTFS supporting `os.replace` / `FlushFileBuffers`. Network filesystems without atomic rename/`fsync` guarantees (e.g. NFS) and ephemeral serverless `/tmp` mounts are out of scope for durable promotion across restarts. Existing `proof_required: false` configs remain backward-compatible for policies without `ensures` clauses; policies that explicitly declare `ensures` clauses and refute offline are refused at load time even in legacy mode.

**Clean Package vs Checkout Features:** Installing from repo root (`pip install .`, `.whl`, or `.tar.gz`) provides `vectocheck`, `vectocheck.gateway`, `vectocheck_py`, `vectocheck_runtime`, and `vectocheck_runtime.lang` with zero external runtime dependencies for `prove`, `gateway prove/check/run/serve`, and `doctor`. Checkout-scoped authoring and benchmark commands (`vectocheck new`, `vectocheck change`, `vectocheck bench`) rely on repo-root `specs/`, `examples/`, and `benchmark/` directories. See [POLICY_VERIFIER.md](POLICY_VERIFIER.md) for the complete specification and [tools/vectocheck/examples/interview_demo/PRESENTER_SCRIPT.md](../tools/vectocheck/examples/interview_demo/PRESENTER_SCRIPT.md) for the local 90-second demo.

## Deploying to Vercel (`vectocheck.vercel.app/mcp`)

`https://vectocheck.vercel.app` currently serves the stateless Track 1 tools at `/`. The same `vercel.json` configuration also mounts the Track 2 gateway demo at `/mcp` (`api/mcp.py`, backed by `deploy/vercel/vectocheck-gateway.json`) and its mock downstream servers at `/api/mock` (`api/mock.py`). By design, `/mcp` fails closed with `503 gateway not configured` unless `VECTOCHECK_GATEWAY_TOKENS` and the environment variables below are configured. Releases deploy from the `release` branch (`docs/RELEASING.md`).

1. In Vercel, "Add New Project" and import `robbendana/vectocheck`. Framework preset: Other. No build command.
2. Environment variables (Project Settings, Environment Variables), all secret:
   * `VECTOCHECK_GATEWAY_TOKENS`: one or more client tokens, comma-separated (32+ characters each).
   * `VECTOCHECK_PUBLIC_URL`: the deployment's own origin, for example `https://vectocheck.vercel.app`
     (the demo config calls the mock servers there).
   * `VECTOCHECK_DOWNSTREAM_TOKEN`: a different 32+ character secret; the mock servers only answer the
     gateway, so the AI can't skip it.
   * `VECTOCHECK_AUDIT_KEY`: hex HMAC key for the audit chain.
   * Optional: `VECTOCHECK_GATEWAY_CONFIG` to point at another config in the repo.
3. Deploy, then add the domain `vectocheck.vercel.app` under Project Settings, Domains.
4. Check it:
   ```bash
   claude mcp add --transport http vectocheck https://vectocheck.vercel.app/mcp --header "Authorization: Bearer <token>"
   ```

Without `VECTOCHECK_GATEWAY_TOKENS` every request gets `503 gateway not configured`: it fails closed.

What serverless changes, plainly:

* **Decisions are fully enforced** on every call: the policy is verified at cold start and runs
  per call.
* **Sessions, the audit log and approvals live in the instance's `/tmp`.** They don't survive the
  instance being recycled and aren't shared between instances. That's why the hosted config uses
  `"approval": "deny"`: an approval granted on one instance might not be seen by another. Per-session
  budgets (`calls_so_far`) reset if a client lands on a new instance and re-initialises.
* Production use needs a durable store for the audit log, its head anchor and approvals (Vercel Blob,
  Upstash or Postgres) and an approvals UI. That's the next step for the hosted product.
* claude.ai's "custom connector" setting signs in with OAuth. The gateway accepts bearer tokens today,
  which work with Claude Code, the Claude API's MCP connector and most agent frameworks. Adding the
  MCP OAuth flow is also next.

## Threat model in one page

Defended:

* **A prompt-injected or careless AI** calling a tool it shouldn't, with arguments it shouldn't:
  default deny, per-tool rules, budgets, human approval for risky calls.
* **Smuggled arguments**: recipient lists hidden in a string, look-alike domains, fractional or text
  amounts, oversized fields, duplicate JSON keys. The demo examples cover each.
* **Calling tools that weren't listed**, odd tool names, unknown servers: refused.
* **Tool definitions changing after review**: pins.
* **Downstream servers asking the client for things** (sampling, elicitation, roots): refused; a
  server gets no authority through the gateway.
* **Tampering with the record**: the audit log is hash-chained (HMAC with `VECTOCHECK_AUDIT_KEY`) and
  anchored; a gateway refuses to start on a log that fails verification.
* **Remote callers**: bearer tokens, separate admin tokens, Origin and Host checks, session binding,
  body limits.

Not defended (by design or not yet):

* **An AI that can run shell commands as you** can edit local state files, including
  `approvals.json`. `vectocheck gateway approve` needs a real terminal, which stops the easy path,
  but for such agents use `elicit` mode or the HTTP gateway with the admin token kept away from the
  agent.
* **What a server does with an allowed call** is up to the server. The gateway decides whether the
  call happens, with which arguments; it doesn't sandbox the server.
* **Results are passed back unchanged** (their SHA-256 is logged). A malicious server can still put
  prompt injection in a result; the policy on the *next* call is what limits the damage.
* Durability on serverless, OAuth: see above.

## Files

| Path | What it is |
| :--- | :--- |
| `tools/vectocheck/vectocheck/gateway/policy.py` | policy interface check, proof-required bundle validation, `decide`, examples |
| `tools/vectocheck/vectocheck/policy_verifier.py` | offline policy prover (`Verified` / `Refuted` / `Inconclusive`) and `vectocheck-proof/1` emitter |
| `tools/vectocheck/vectocheck/proof_bundle.py` | independent zero-trust AST obligation extractor and `vectocheck-proof/1` proof checker |
| `tools/vectocheck/vectocheck/gateway/core.py` | the gateway: tool catalog, pins, decisions, atomic `reload_policy`, approvals, audit |
| `tools/vectocheck/vectocheck/gateway/downstream.py` | MCP clients for stdio and Streamable HTTP servers |
| `tools/vectocheck/vectocheck/gateway/stdio.py`, `http_transport.py`, `protocol.py` | MCP transports, `/healthz` proof metadata, and `/admin/reload` |
| `tools/vectocheck/vectocheck/gateway/vercel.py`, `api/`, `vercel.json`, `deploy/vercel/` | serverless entry points and hosted config |
| `docs/POLICY_VERIFIER.md` | bounded AIR policy verifier guide, limits, walkthrough, and acceptance evidence |
| `tools/vectocheck/examples/gateway_demo/` | mock servers, `policy.air`, `policy_examples.json`, config |
| `tools/vectocheck/examples/interview_demo/` | repeatable 90-second CLI + gateway demo (`run_demo.py`, `PRESENTER_SCRIPT.md`) |
| `tools/vectocheck/tests/test_gateway.py` | 38 core gateway tests, including attack cases |
| `tools/vectocheck/tests/test_gateway_proof_activation.py` | local startup, reload, rollback, concurrency, and HTTP `/admin/reload` tests |

Today the gateway evaluates policies using the Python VectoCheck runtime (`tools/vectocheck/vectocheck/gateway/policy.py`). The zero-dependency Rust and WebAssembly engine in `runtimes/engine/` is already built and verified for parity, so it can drop in without changing any policy files.
