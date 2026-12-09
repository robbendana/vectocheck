# VectoCheck Teardown #02 — GitHub Official MCP Server (`github/github-mcp-server`)

- **Audit Date:** 2026-12-09
- **Repository:** `github/github-mcp-server` (`https://github.com/github/github-mcp-server`)
- **Commit Audited:** `0f01201313c2858dd127010aa04262747054463c` (`2026-12-04 14:47:11 +0100` — `build(deps): bump the minor-actions-dependencies group with 5 updates (#4021)`)
- **License / Language:** MIT (`LICENSE:1-21`) / Go `1.27.4` (`go.mod:3`)
- **VectoCheck Version:** `0.6.0` (`tools/vectocheck/vectocheck/__init__.py:15`)
- **Disclosure Status:** `NO EXPLOITABLE VULNERABILITY FOUND — ARCHITECTURAL POLICY GAPS DOCUMENTED` (All findings below reflect expected architectural boundary gaps when operating an authenticated MCP server in write mode rather than a covert vulnerability; path traversal and off-host token redirect protections are already implemented.)
- **Companion Briefs:** [Executive 4-Page Report (PDF)](VectoCheck-Teardown-02-GitHub-MCP-Report.pdf) · [7-Slide LinkedIn Carousel (PDF)](VectoCheck-Teardown-02-GitHub-MCP-LinkedIn-Carousel.pdf)

---

## 1. Executive Summary

`github/github-mcp-server` is GitHub's official Go MCP server exposing **152 tool registrations** (**151 unique tool names** across **23 toolsets**, with `get_label` registered in both `issues` and `labels`). It is well-engineered around transport hygiene, path normalization, OAuth scope challenges, and optional read-side protections (`--read-only`, `--lockdown-mode`, `pkg/sanitize`, and `ReadOnlyHint` AST validation).

However, **out of the box (`cmd/github-mcp-server/main.go:247,253`) both `--read-only` and `--lockdown-mode` default to `false`**. Under the default configuration (6 default toolsets, no opt-in feature flags), **47 tool definitions** are active—**20 of which perform writes or deletions**, including `create_or_update_file`, `push_files`, `delete_file`, `delete_repository`, `merge_pull_request`, `create_branch`, `create_repository`, and `issue_write`. Across the entire 152-constructor catalog:

- **78 of 81 mutating/destructive tool constructors execute immediately with zero server-side human confirmation**; only **3** tools (`delete_repository`, `delete_automation`, and `pull_request_artifact_write` for `method=delete`) use MCP form elicitation.
- **No repository/org allowlist, no protected-branch guard (`main`/`master`/`release*`), no `.github/workflows/` write block, no outgoing secret-in-content scanning, and no per-session write caps** exist inside the MCP server itself.
- **Fine-grained PAT (`github_pat_*`) and GitHub App installation tokens bypass startup scope filtering** (`internal/ghmcp/server.go:349-363`), leaving only remote GitHub API permissions as the backstop.
- **29 of 81 non-read-only tools omit `DestructiveHint` (`nil`)**, including `merge_pull_request`, `push_files`, `create_or_update_file`, `create_repository_ruleset`, and `enable_pull_request_auto_merge`, while **4 `copilot_automations` tools omit explicit `ReadOnlyHint`** in their top-level struct literal (`pkg/github/agent_automations.go:776,838,898,945`), slipping past the helper-wrapper AST check in `pkg/toolvalidation/readonlyhint.go:59-147`.

Pairing `github-mcp-server` behind a **VectoCheck v0.6.0 Track 2 Gateway** (`gateway/policy.air`) enforces default-deny allowlisting, auto-allows all **69 model-visible read tools**, pauses **27 write tools** for human approval inside an approved org allowlist, and hard-blocks **55 tools** (**11 explicit destructive/high-risk tools + 44 unlisted/opt-in/app-only tools**) plus runtime policy blocks on protected branches, `.github/workflows/` edits, leaked credentials, public gists, delete methods, and session caps.

---

## 2. Repository Layout & Measured Tool Inventory

### Key Codebase Layout (`Cited`)
- `cmd/github-mcp-server/main.go`: CLI flags (`stdio`, `http`, `--read-only`, `--lockdown-mode`, `--toolsets`, `--tools`, `--exclude-tools`, `--features`).
- `internal/ghmcp/server.go`: Stdio server wiring, `CreateToolScopeFilter` PAT scope check (`348-363`), and inventory construction (`211-230`).
- `pkg/github/tools.go`: All **23 toolsets** (`23-194`) and `AllTools(...)` registration of **152 tool constructors** (`224-426`).
- `pkg/inventory/`: Static & per-request filtering (`filters.go:25-66`), `IsReadOnly()` (`server_tool.go:173-175`), and MCP Apps `ui` visibility stripping (`builder.go:381-400`).
- `pkg/toolvalidation/readonlyhint.go`: AST static scanner requiring explicit `ReadOnlyHint` on `mcp.Tool` literals (`59-147`), enforced by `pkg/github/tools_static_validation_test.go:27-36`.
- `pkg/lockdown/lockdown.go`: Author push-access / repo-privacy cache (`135-164`) used when `--lockdown-mode` is enabled.
- `pkg/sanitize/sanitize.go`: Invisible Unicode & HTML sanitization for display outputs (`22-76`).
- `pkg/http/handler.go` & `pkg/http/server.go`: Streamable HTTP handler and multi-round-trip key enforcement (`disableDeleteRepository` / `disableDeleteAutomation` when `GITHUB_MCP_MRTR_STATE_KEY` is unset, `pkg/http/server.go:284-296`).

### Complete Toolset & Annotation Breakdown (`Measured` across `pkg/github/*.go`)

| Toolset | Default? | Total Defs | `ReadOnlyHint: true` | `ReadOnlyHint: false` | Notable Mutating / High-Risk Tools |
| :--- | :---: | :---: | :---: | :---: | :--- |
| `context` | Yes | 4 | 4 (`ui_get` is app-only) | 0 | — |
| `repos` | Yes | 21 | 14 | 7 | `create_or_update_file`, `push_files`, `delete_file`, `delete_repository`, `create_branch`, `create_repository`, `fork_repository` |
| `issues` | Yes | 33 | 9 | 24 | `issue_write`, `add_issue_comment`, `sub_issue_write`, `issue_artifact_write`, 18 granular tools (flag-gated) |
| `pull_requests` | Yes | 30 | 4 | 26 | `merge_pull_request`, `create_pull_request`, `update_pull_request_branch`, `pull_request_review_write`, `enable_pull_request_auto_merge`, 18 granular tools (flag-gated) |
| `users` | Yes | 1 | 1 | 0 | — |
| `copilot` | Yes | 2 | 0 | 2 | `assign_copilot_to_issue`, `request_copilot_review` |
| `actions` | No | 4 | 3 | 1 | `actions_run_trigger` (includes `run_workflow` & `delete_workflow_run_logs`) |
| `copilot_automations` | No | 11 | 7 | 4 (implicit `false`) | `create_automation`, `update_automation`, `delete_automation`, `run_automation` |
| `copilot_issue_intents` | No | 1 | 0 | 1 | `assign_copilot_to_issue_with_intent` |
| `code_quality` | No | 2 | 2 | 0 | — |
| `code_security` | No | 3 | 2 | 1 | `update_code_scanning_alert` |
| `secret_protection` | No | 3 | 2 | 1 | `update_secret_scanning_alert` |
| `dependabot` | No | 3 | 2 | 1 | `update_dependabot_alert` |
| `security_advisories` | No | 4 | 4 | 0 | — |
| `governance` | No | 4 | 2 | 2 | `create_repository_ruleset`, `custom_properties_write` |
| `discussions` | No | 5 | 4 | 1 | `discussion_comment_write` |
| `gists` | No | 4 | 2 | 2 | `create_gist`, `update_gist` |
| `git` | No | 1 | 1 | 0 | — |
| `labels` | No | 3 | 2 (`get_label` dup) | 1 | `label_write` |
| `notifications` | No | 6 | 2 | 4 | `dismiss_notification`, `mark_all_notifications_read`, `manage_notification_subscription`, `manage_repository_notification_subscription` |
| `orgs` | No | 1 | 1 | 0 | — |
| `projects` | No | 3 | 2 | 1 | `projects_write` |
| `stargazers` | No | 3 | 1 | 2 | `star_repository`, `unstar_repository` |
| **Total** | **6 / 23** | **152 (151 unique)** | **71 (70 unique)** | **81** | **20 default-active writes; 81 total write defs** |

> **Default Runtime Exposure (`Measured`):** With default flags (`--read-only=false`, default toolsets, no opt-in feature flags), **47 constructors** are active: **27 read-only** (`26` model-visible + `1` app-only `ui_get`) and **20 write/destructive** (`create_or_update_file`, `create_repository`, `delete_repository`, `fork_repository`, `create_branch`, `push_files`, `delete_file`, `issue_write`, `add_issue_comment`, `update_issue_comment`, `sub_issue_write`, `merge_pull_request`, `update_pull_request_branch`, `create_pull_request`, `update_pull_request`, `pull_request_review_write`, `add_comment_to_pending_review`, `add_reply_to_pull_request_comment`, `assign_copilot_to_issue`, `request_copilot_review`).

---

## 3. Architectural Audit Findings

### Gap 1 — `--read-only` and `--lockdown-mode` are opt-in (`false` by default) [`Cited`]
- **Evidence:** `cmd/github-mcp-server/main.go:247` (`Bool("read-only", false, ...)`) and `cmd/github-mcp-server/main.go:253` (`Bool("lockdown-mode", false, ...)`).
- **Impact:** Any user or IDE running `github-mcp-server stdio` with default settings exposes **20 write/destructive tools** (`push_files`, `create_or_update_file`, `delete_file`, `delete_repository`, `merge_pull_request`, etc.) immediately, while also reading unvetted public repo issue/PR content without lockdown filtering.

### Gap 2 — 78 of 81 mutating tools have zero server-side human approval [`Cited`]
- **Evidence:**
  - Only **3 tools** enforce MCP form elicitation with AES-GCM sealed `RequestState`:
    1. `delete_repository` (`pkg/github/repositories.go:788-947`, requiring `ProtocolVersionMultiRoundTrip` & `ElicitationModeForm`)
    2. `delete_automation` (`pkg/github/agent_automations.go:886-921`, calling `agentAutomationConfirmationRequired`)
    3. `pull_request_artifact_write` when `method == "delete"` (`pkg/github/pull_request_artifacts.go:169-268`)
  - The remaining **78** mutating constructors—including `delete_file` (`pkg/github/repositories.go:1333-1526`), `push_files` (`1639-1865`), `create_or_update_file` (`448-672`), `merge_pull_request` (`pkg/github/pullrequests.go:1679-1803`), `actions_run_trigger` (`pkg/github/actions.go:479-565`, including `delete_workflow_run_logs`), `run_automation` (`pkg/github/agent_automations.go:923-971`), `create_repository_ruleset` (`pkg/github/rulesets.go:643-715`), `update_secret_scanning_alert` (`pkg/github/update_secret_scanning_alert.go:54-140`), and `create_gist` (`pkg/github/gists.go:175-265`)—execute directly in one round-trip.
  - Notably, `pkg/skills/catalog/skills/repository-content-changes/references/irreversible-operations.md:1-88` attempts to enforce human confirmation for `delete_file`, `create_or_update_file`, `push_files`, and `create_repository` via LLM prompt instructions rather than Go code.

### Gap 3 — No protected-branch or `.github/workflows/` write block inside the server [`Cited`]
- **Evidence:** `CreateOrUpdateFile` (`pkg/github/repositories.go:448-672`), `PushFiles` (`1639-1865`), `DeleteFile` (`1333-1526`), and `CreateBranch` (`1529-1636`) never check whether `branch` is `main`, `master`, or `release*`, nor do they prevent edits to `.github/workflows/*` (CI workflow hijacking). Note: `workflowScopeChallengeForPath` (`pkg/github/repository_path.go:40-53`) only adds an OAuth `workflow` scope challenge in HTTP mode (`--scope-challenge`), not a write block in stdio mode or when the token already holds `workflow`.

### Gap 4 — No repository/org allowlist and skipped PAT scope filter for fine-grained tokens [`Cited`]
- **Evidence:** `cmd/github-mcp-server/main.go:243-256` offers toolset/tool filtering (`--toolsets`, `--tools`, `--exclude-tools`) but no `--allowed-owners` or `--allowed-repos` guardrail. Furthermore, `internal/ghmcp/server.go:349-363` only fetches `X-OAuth-Scopes` when `strings.HasPrefix(cfg.Token, "ghp_")`; for fine-grained PATs (`github_pat_...`) and GitHub App installation tokens (`TokenProvider`), `CreateToolScopeFilter` (`pkg/github/scope_filter.go:31-38`) is skipped.

### Gap 5 — No outgoing secret scanning or session mutation caps [`Cited`]
- **Evidence:** `pkg/sanitize/sanitize.go:22-76` sanitizes invisible Unicode characters and HTML tags/code-fence metadata for display safety, but neither `pkg/sanitize` nor write handlers (`create_or_update_file`, `push_files`, `add_issue_comment`, `create_pull_request`, `create_gist`) inspect outgoing payloads for leaked tokens (`ghp_`, `github_pat_`, `sk-`, private keys) or enforce per-session call caps.

### Gap 6 — Annotation inconsistencies (`DestructiveHint: nil` on 29 writes; AST bypass on 4 automation tools) [`Cited`]
- **Evidence:**
  - **29 of 81** non-read-only tools omit `DestructiveHint` (`nil`), including `create_or_update_file`, `push_files`, `merge_pull_request`, `create_repository`, `create_repository_ruleset`, `custom_properties_write`, `issue_write`, `create_pull_request`, `enable_pull_request_auto_merge`, and `create_gist`.
  - **4 tools** in `pkg/github/agent_automations.go` (`CreateAutomation:776`, `UpdateAutomation:838`, `DeleteAutomation:898`, `RunAutomation:945`) construct `mcp.ToolAnnotations{...}` without setting `ReadOnlyHint` explicitly, passing `pkg/toolvalidation/readonlyhint.go:59-147` (`ScanReadOnlyHint`) only because `newAgentAutomationTool` (`157-163`) builds the `mcp.Tool` literal via a parameter struct (relying on Go's `bool` zero value `false`).

### Existing Controls Verified Working [`Cited`]
- **Path traversal validation:** `validateRelativePath` (`pkg/github/repository_path.go:14-34`) rejects leading/embedded backslashes, `..` traversal segments, and `.` paths.
- **Off-host bearer token protection:** `BearerAuthTransport` (`internal/ghmcp/server.go:68-73`) restricts bearer tokens to resolved GitHub API/upload/GraphQL/raw hosts.
- **HTTP multi-round-trip fail-closed guard:** `configureRequestState` (`pkg/http/server.go:284-296`) and `buildStaticInventory` (`pkg/http/handler.go:401-411`) disable `delete_repository` and `delete_automation` when `GITHUB_MCP_MRTR_STATE_KEY` is unset.

---

## 4. VectoCheck Verification Results

### Track 1 Build-Time Scan (`vectocheck scan` — `Measured`)
- Command: `python -m vectocheck scan <clone_dir> --json --report <out_dir>`
- Output (`vectocheck-scan.json`):
  - **33 decision rules found** across 4 areas (`actions`: 3, `permissions`: 5, `calculations`: 5, `limits`: 4 displayed; `17` shown items, `33` total found) covering **`6%` (`75` of `1,218` scanned code lines)**.
  - Local scan outputs verified cleanly (`vectocheck-scan.json`, `vectocheck-report.md`, `vectocheck-report.html`).

### Track 2 Live MCP Gateway Pack ([gateway/](gateway/) — `Measured`)
- Files: [policy.air](gateway/policy.air), [policy_examples.json](gateway/policy_examples.json), [vectocheck-gateway.json](gateway/vectocheck-gateway.json).
- Command: `python -m vectocheck gateway check docs/case-studies/github-mcp/gateway/vectocheck-gateway.json`
- Result:
  - **Policy verified (`github.mcp.gateway.policy 0.1.0`)**, `0` capabilities (`effects []`), verified `ensures` invariant prohibiting `Allow` on non-GitHub servers or mutating/destructive tools (`delete_repository`, `delete_file`, `delete_automation`, `create_or_update_file`, `push_files`, `merge_pull_request`, `actions_run_trigger`, `issue_write`, `create_pull_request`).
  - **`38 of 38` examples pass** (exit code `0`, `0` errors).
  - Branch coverage check across all `26` `return` sites in `policy.air`: **`0` unreached branches**.
- Policy classification across GitHub MCP's `151` unique tools:
  - **69 Auto-Allowed (`Allow`)**: All 69 model-visible `ReadOnlyHint: true` tools.
  - **27 Human-Approved (`Ask`)**: 25 repo/issue/PR/CI write tools + 2 gist write tools (gated by org allowlist `acme-org` / `acme-sandbox`, protected-branch check, `.github/workflows/` guard, secret scan, non-delete method check, private-gist requirement, and session caps of `5` branch/file/gist writes and `10` general writes).
  - **55 Hard-Blocked / Default-Denied (`Block`)**: 11 explicit destructive/high-risk tools (`delete_repository`, `delete_file`, `delete_automation`, `delete_pending_pull_request_review`, `create_repository`, `create_repository_ruleset`, `custom_properties_write`, `update_secret_scanning_alert`, `update_code_scanning_alert`, `update_dependabot_alert`, `run_automation`) + 44 unlisted/opt-in/app-only tools (including `ui_get`) via default deny, plus dynamic blocks on `main`/`master`/`release*`/`production`, `.github/workflows/`, credential markers (`ghp_`, `github_pat_`, `sk-`, `AKIA`, `-----BEGIN`, `api_key`, `password=`, `secret=`), public gists, `delete*` methods, unapproved owners, and session caps.

### Track 1 Contract Pack & Exported Go Tests (Local Offline Verification Artifact — `Measured`)
- `vectocheck check` -> **`Verified: contract checks, manifest matches, 53 of 53 examples pass`**, `0` unreached branches (exit `0`).
- `vectocheck mutate --strict` -> **`100%` mutation score (`100` of `100` verifying mutants caught, `0` survived, `0` did not verify; `6` of `6` rules seen failing / `0` vacuous)** (exit `0`).
- `vectocheck export-tests --lang go --go-package githubguard` -> Exported **`53` Go test cases** (`package githubguard`) into `vectocheck_contract_test.go` and `vectocheck_glue_test.go` (exit `0`).

---

## 5. What VectoCheck Does NOT Cover Here

1. **`vectocheck scan` file cap and Go-idiom noise:** `vectocheck scan` is capped at `MAX_FILES = 60` (`tools/vectocheck/vectocheck/scan.py:24`), so it inspected only `1,218` lines (`6%`) across early files and flagged benign Go idioms such as `delete(args, field)` (`pkg/github/typed_read_normalizers.go:52`) and `removeTimeAttr` (`pkg/log/io_test.go:60`) as action rules. Manual AST/source review was required to audit all 152 tool constructors in `pkg/github/`.
2. **Go test execution & glue wiring:** Because `go` is not installed in this offline audit environment and the upstream clone was kept strictly unmodified, `go test` was not run against `vectocheck_contract_test.go`; wiring `vectocheck_glue_test.go` to `github-mcp-server`'s handler dispatch is left to adopters.
3. **Remote GitHub repository state & server-side rulesets:** VectoCheck's pure gateway policy (`effects []`) inspects only the tool name, arguments, and session call count before forwarding. It cannot query GitHub at decision time to learn whether a custom branch name (outside `main`/`master`/`release*`/`production`) has remote branch-protection rulesets, or whether a token's fine-grained PAT permissions allow a given repository.
4. **Indirect prompt injection inside read responses:** Since verified read tools are auto-allowed (`Allow`), VectoCheck passes returned issue/PR/file text back to the model unchanged (logging the response SHA-256). GitHub's `--lockdown-mode` (`pkg/lockdown/lockdown.go`) mitigates untrusted public issue/PR reads, while VectoCheck constrains the *subsequent* write/destructive tool call triggered by poisoned context.
5. **High-entropy / obfuscated secret exfiltration:** The policy's substring markers (`ghp_`, `github_pat_`, `sk-`, `AKIA`, `-----BEGIN`, `api_key`, `password=`, `secret=`) catch common credential leaks quickly without false positives, not encoded or arbitrary high-entropy secrets.
