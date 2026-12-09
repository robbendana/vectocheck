# VectoCheck Protocol: GitHub Repository Design & Organization

## 1. Architectural Philosophy

The **VectoCheck (`vectocheck-protocol`)** repository is designed as a **deterministic, AI-native monorepo**. Consolidating all six hardened protocol packages into a single unified repository provides three major advantages:

1. **Atomic Verification:** Any change to the formal specifications or static verifiers is immediately tested against both the Python and Rust runtimes in a single Continuous Integration (CI) run.
2. **Zero Manual Overhead:** Automated GitHub Actions pipelines execute unit tests, fuzzing suites, and Rust builds automatically, removing the need for manual command-line testing.
3. **AI-Agent Discoverability:** Dedicated root-level instruction files (`CLAUDE.md` and `AGENTS.md`) allow AI coding assistants to immediately understand capability boundaries and verify invariants autonomously.

---

## 2. Mapping the Six Hardened Packages

To keep the repository modular and auditable, each of the six hardened ZIP archives maps directly to a dedicated workspace directory:

| Package Archive | Target Directory | Primary Responsibility |
| :--- | :--- | :--- |
| **Package 1: Protocol Specs & Proofs** | `/specs` | Formal grammar definitions, algebraic types, capability schemas, and mathematical decidability proofs. |
| **Package 2: Static Verifiers** | `/verifiers` | Static analysis engines that validate contracts and reject ambient authority prior to runtime. |
| **Package 3: Hardened Runtimes** | `/runtimes` | Deterministic execution environments implemented in Python and zero-dependency Rust. |
| **Package 4: Dashboard Inspectors** | `/inspector` | Visual and telemetry tools for auditing capability grants, contract states, and execution traces. |
| **Package 5: Adversarial Suites** | `/tests` | Cross-language unit tests, boundary-condition checks, and the 250-iteration property fuzzer. |
| **Package 6: Rust CI & Tooling** | `/.github` & `/ci` | Zero-dependency Rust validator scripts and automated Continuous Integration workflows. |

---

## 3. Repository Directory Structure

```text
vectocheck/
|-- .github/
|   |-- workflows/
|   |   |-- ci-verify.yml            # Master CI pipeline: verifiers, unit tests, parity, benchmark gate
|   |   |-- fuzz-adversarial.yml     # Automated 250-iteration property fuzzer workflow
|   |   |-- rust-zero-dep-audit.yml  # Enforces zero external crates in Rust core
|   |   `-- release-to-vercel.yml    # Manual batch release promotion from main to release
|   |-- ISSUE_TEMPLATE/
|   |   `-- field-report.md          # Template for AI and developer field reports
|   `-- CODEOWNERS                   # Review rules for specs, verifiers, fixtures, CI
|
|-- api/
|   |-- tools.py                     # Vercel entrypoint for hosted build-time MCP (/, /mcp-tools)
|   |-- mcp.py                       # Vercel entrypoint for token-gated gateway (/mcp)
|   `-- mock.py                      # Vercel mock mail/pay downstream servers for gateway demo
|
|-- benchmark/
|   |-- BASELINE.json                # Recorded score bar (546/547 on v0.6.0 across 11 tasks)
|   |-- README.md                    # Benchmark rules and frontier check documentation
|   `-- tasks/                       # 11 real-world and domain tasks with holdout cases
|
|-- bin/
|   `-- vectocheck                   # POSIX launcher for the VectoCheck CLI and MCP server
|
|-- ci/
|   |-- verify_all.py                # Cross-platform verification runner (Windows, macOS, Linux)
|   |-- verify_all.sh                # POSIX verification script for local runs and CI parity
|   |-- check_vectors.sh             # Runs a verifier over valid and invalid .air fixtures
|   `-- check_zero_deps.py           # Audits manifests, Cargo.lock, and all Python imports for zero deps
|
|-- specs/
|   |-- README.md                    # Guide to VectoCheck formal semantics
|   |-- contracts/                   # Canonical agent_harness.air contract
|   |-- grammar/                     # EBNF definitions (vectocheck_v0_3.ebnf)
|   `-- proofs/                      # Formal decidability and termination proofs
|
|-- verifiers/
|   |-- python/                      # Reference static lexer, parser, and AST verifier (vectocheck_py)
|   `-- rust/                        # Zero-dependency Rust verifier and execution engine
|       |-- Cargo.toml               # Two binaries: vectocheck-check and vectocheck-run
|       `-- src/                     # lib.rs (verifier), runtime.rs (interpreter), ffi.rs (C/Wasm ABI)
|
|-- runtimes/
|   |-- python/                      # Python contract interpreter, host capabilities, vault, audit log
|   `-- engine/                      # Embeddable Rust/Wasm engine + JS/TS and Python ctypes bindings
|
|-- inspector/
|   `-- dashboard/                   # Loopback trace inspector UI (vectocheck_dashboard)
|
|-- tools/
|   `-- vectocheck/                  # Build-time MCP, CLI, scanner, mutator, test exporter, and runtime MCP gateway
|
|-- tests/
|   |-- fixtures/
|   |   |-- valid_vectors/           # 5 valid .air modules accepted by both verifiers
|   |   `-- invalid_vectors/         # 71 exploit .air files + EXPECTED.tsv error codes
|   `-- redteam/                     # End-to-end red-team suite, property fuzzer, verifier & runtime diff fuzzers
|
|-- .claude-plugin/, commands/, hooks/, skills/   # Claude Code plugin, 4 portable SKILL.md playbooks, auto-verify hooks
|-- deploy/vercel/, vercel.json      # Vercel routing and demo gateway config
|-- docs/                            # Setup, connector, gateway, architecture, assessments, case studies
|-- CLAUDE.md, AGENTS.md             # Operational instructions for AI coding assistants
|-- BRAND.md, CONTRIBUTING.md, LICENSE, SECURITY.md, README.md
```

---

## 4. Component Design & Boundaries

### 4.1 `/specs` (The Source of Truth)
All code in the repository is subordinate to `/specs`. Any modification to how an AI agent translates intent into capabilities must first be defined here. Storing formal decidability proofs alongside machine-readable schemas allows AI assistants to cross-reference mathematical invariants directly against implementation code.

### 4.2 `/verifiers` & `/runtimes` (Dual-Ecosystem Parity)
Separating static verification (`/verifiers`) from execution (`/runtimes`) mirrors VectoCheck's core security guarantee: **invalid or over-privileged contracts fail statically before execution begins**. Since v0.3 the runtime has no parser of its own: it imports the Python verifier's front end and interprets the AST that was verified, so the checked program and the executed program cannot differ.
* **Python Implementation:** Reference verifier (`verifiers/python/`) and reference contract interpreter (`runtimes/python/`), used by the VectoCheck CLI, hosted MCP server, and local MCP gateway.
* **Rust Implementation & Embeddable Engine:** `verifiers/rust/` provides a line-for-line port of the Python verifier (`vectocheck-check`) AND a full deterministic Rust execution engine (`verifiers/rust/src/runtime.rs`, exposed via `vectocheck-run`, C ABI in `src/ffi.rs`, and WebAssembly + Python ctypes wrappers in `runtimes/engine/`). Strictly zero-dependency (`Cargo.toml` has no `[dependencies]`). Both the Python and Rust engines produce identical return values, `Err` strings, capability call logs, fuel exhaustion, and depth bounds, enforced on every CI run by `tests/redteam/fuzz/runtime_differential_fuzzer.py`.

### 4.3 `/tests` (Adversarial & Fuzzing Quarantine)
Housing all adversarial payloads, exploit vectors (`tests/fixtures/invalid_vectors/`), and differential/property fuzzers (`tests/redteam/fuzz/`) in a top-level `/tests` directory ensures that intentionally malformed contracts used to test security boundaries are cleanly isolated from production runtime modules.

### 4.4 `/inspector` (Observability)
Provides human-readable loopback trace visibility into what an agent is permitted to do versus what was blocked, writing tamper-evident SHA-256 / HMAC hash-chained audit trails.

### 4.5 `/tools/vectocheck` (Build-Time Rule Checker & Runtime MCP Gateway)
* **Build-Time Rule Checker (`mcp_server.py`, `hosted.py`, `scan.py`, `mutate.py`, `export.py`):** Scans existing code, drafts and checks `.air` contracts, measures mutation coverage, asks founder confirmation questions, and exports standard-library tests with a drift guard.
* **Runtime MCP Safety Gateway (`gateway/`):** Sits as a proxy between an AI client and downstream MCP servers, running a pure `.air` `decide()` policy on every tool call with per-session budgets, tool-definition pinning, single-use approvals, and hash-chained audit logs.

---

## 5. AI-Native Configuration (`CLAUDE.md` & `AGENTS.md`)

Because VectoCheck is built for AI-native workflows, the root directory includes `CLAUDE.md` and `AGENTS.md`. When an AI coding assistant opens this repository, it reads those rules directly:

1. **Specs Lead Code:** Update `specs/` before changing parser, checker, or verifier logic.
2. **Self-Verification:** Run `ci/verify_all.sh` (zero-dependency audit, vector checks, Python unit tests, red-team suite, Rust tests, verifier and runtime differential fuzzers, Wasm/ctypes engine tests, and `vectocheck bench check`) locally before reporting completion.
3. **Zero-Dependency Guardrail:** Never add third-party Python packages or external Rust crates.
4. **No Ambient Authority & Lockstep Parity:** Maintain explicit capability passing and identical Python/Rust verification and runtime behavior.

---

## 6. Continuous Integration (GitHub Actions) Design

The workflows inside `.github/workflows/` act as an automatic gatekeeper on pushes and pull requests:

* **Stage 1: Zero-Dependency Audit (`rust-zero-dep-audit.yml`)**
  Scans `Cargo.toml` and `pyproject.toml` files to confirm no external libraries were introduced.
* **Stage 2: Static, Parity, Engine & Benchmark Verification (`ci-verify.yml`)**
  Runs both verifiers over the canonical contract and all valid/invalid fixtures via `ci/check_vectors.sh`, runs Python unit tests (`verifiers/python`, `runtimes/python`, `inspector/dashboard`, `tools/vectocheck`), runs Rust `cargo test --locked`, executes the verifier and runtime differential fuzzers across native Rust, WebAssembly, and Python ctypes builds, and finishes with the `vectocheck bench check` regression gate.
* **Stage 3: Adversarial & Property Fuzzing (`fuzz-adversarial.yml`)**
  Executes the 250-iteration property fuzzer and red-team test suite against hostile host capabilities.
* **Batch Release (`release-to-vercel.yml`)**
  Manually promotes `main` to `release` so Vercel performs a single batched production deployment (`docs/RELEASING.md`).

---

## 7. Recommended Repository Settings on GitHub

* **Default Branch:** `main` (Protected).
* **Branch Protection Rules:**
  * Require a Pull Request before merging changes into `main`.
  * Require status checks to pass (`ci-verify`, `fuzz-adversarial`, `rust-zero-dep-audit`) before merging.
* **Issues & Discussions:** Enable GitHub Issues for tracking field reports (`vectocheck_report`) and capability extensions.

---

## 8. Status of this document

Sections 1 and 2 capture the original six-package scaffold from v0.1/v0.2. Section 3 reflects the current repository layout on disk. Legacy planned paths that were superseded or never created: `runtimes/rust/` (implemented instead as `verifiers/rust/src/runtime.rs` plus `runtimes/engine/`), `inspector/trace-parser/`, `specs/capabilities/`, `docs/SECURITY_MODEL.md` (covered by `SECURITY.md`, `docs/GATEWAY.md`, and `docs/CONNECTOR.md`), and `docs/NON_DEVELOPER_GUIDE.md` (covered by `README.md` and `docs/SETUP.md`). `.github/CODEOWNERS` is implemented and active.
