# VectoCheck Protocol: GitHub Repository Design & Organization

## 1. Architectural Philosophy

The **VectoCheck (`vectocheck-protocol`)** repository is designed as a **deterministic, AI-native monorepo**. Consolidating all six hardened protocol packages into a single unified repository provides three major advantages:

1. **Atomic Verification:** Any change to the formal specifications or static verifiers is immediately tested against both the Python and Rust runtimes in a single Continuous Integration (CI) run.
2. **Zero Manual Overhead:** Automated GitHub Actions pipelines execute unit tests, fuzzing suites, and Rust builds automatically, removing the need for manual command-line testing.
3. **AI-Agent Discoverability:** Dedicated root-level instruction files (`CLAUDE.md` and `AGENTS.md`) allow AI coding assistants to immediately understand capability boundaries, unpack archives, and verify invariants autonomously.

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

## 3. Proposed Directory Structure

```text
vectocheck-protocol/
|-- .github/
|   |-- workflows/
|   |   |-- ci-verify.yml            # Master CI pipeline triggered on every push/PR
|   |   |-- fuzz-adversarial.yml     # Automated 250-iteration property fuzzer workflow
|   |   `-- rust-zero-dep-audit.yml  # Enforces zero external crates in Rust core
|   `-- CODEOWNERS                   # Enforces review rules for critical security specs
|
|-- ci/
|   |-- verify_all.sh                # Single-entry orchestration script for AI/CI runners
|   `-- check_zero_deps.py           # Verifies Cargo.toml / pyproject.toml purity
|
|-- specs/
|   |-- README.md                    # Human & LLM guide to VectoCheck formal semantics
|   |-- grammar/                     # EBNF / schema definitions for verifiable contracts
|   |-- proofs/                      # Formal decidability & termination proofs
|   `-- capabilities/                # Explicit capability token & authority models
|
|-- verifiers/
|   |-- python/                      # Reference static contract & type verifier
|   `-- rust/                        # High-assurance zero-dependency Rust validator
|       |-- Cargo.toml
|       `-- src/
|
|-- runtimes/
|   |-- python/                      # Hardened Python sandbox & contract executor
|   |   |-- pyproject.toml
|   |   `-- vectocheck_runtime/
|   `-- rust/                        # Hardened zero-dependency Rust execution engine
|       |-- Cargo.toml
|       `-- src/
|
|-- inspector/
|   |-- README.md                    # Guide to trace inspection and capability auditing
|   |-- dashboard/                   # UI/Web inspector for visualizing agent boundaries
|   `-- trace-parser/                # Deterministic execution log analyzer
|
|-- tests/
|   |-- unit/                        # Core Python unittest suites for verifier & runtime
|   |-- adversarial/                 # Privilege-escalation & ambient-authority attack vectors
|   |-- fuzzer/                      # 250-iteration property-based fuzzer
|   `-- fixtures/                    # Shared valid/invalid VectoCheck contract samples
|
|-- docs/
|   |-- ARCHITECTURE.md              # High-level overview of VectoCheck guarantees
|   |-- SECURITY_MODEL.md            # Threat model & capability-security explanation
|   `-- NON_DEVELOPER_GUIDE.md       # Plain-language guide for managing the repo via AI
|
|-- CLAUDE.md                        # Direct operational instructions for Claude Code
|-- AGENTS.md                        # Universal context file for AI coding assistants
|-- LICENSE                          # Open-source or proprietary license file
`-- README.md                        # Project landing page & status badges
```

---

## 4. Component Design & Boundaries

### 4.1 `/specs` (The Source of Truth)
All code in the repository is subordinate to `/specs`. Any modification to how an AI agent translates intent into capabilities must first be defined here. Storing formal decidability proofs alongside machine-readable schemas allows AI assistants to cross-reference mathematical invariants directly against implementation code.

### 4.2 `/verifiers` & `/runtimes` (Dual-Ecosystem Parity)
Separating static verification (`/verifiers`) from execution (`/runtimes`) mirrors VectoCheck's core security guarantee: **invalid or over-privileged contracts fail statically before execution begins**. Since v0.3 the runtime has no parser of its own: it imports the Python verifier's front end and interprets the AST that was verified, so the checked program and the executed program cannot differ.
* **Python Implementation:** Optimized for rapid AI-agent integration, LLM tool-calling hooks, and readable reference logic.
* **Rust Implementation:** A line-for-line port of the Python verifier (verification only; contracts are executed by the Python runtime). Strictly zero-dependency (`Cargo.toml` contains `[dependencies]` with zero external crates) to eliminate supply-chain risk and guarantee memory-safe, deterministic validation.

### 4.3 `/tests` (Adversarial & Fuzzing Quarantine)
Housing all adversarial payloads and the 250-iteration fuzzer in a top-level `/tests` directory ensures that intentionally malformed contracts used to test security boundaries are cleanly isolated from production runtime modules.

### 4.4 `/inspector` (Observability)
Provides human-readable visibility into what an LLM is permitted to do versus what was blocked, translating strict algebraic capability checks into clear audit trails.

---

## 5. AI-Native Configuration (`CLAUDE.md` & `AGENTS.md`)

Because VectoCheck is built for AI-native workflows—and so you do not have to run terminal commands manually—the root directory includes `CLAUDE.md`. When Claude Code opens this repository, it automatically reads `CLAUDE.md` and follows strict operational rules:

1. **Unpack & Map:** Automatically extract the six ZIP packages into their designated folders above without altering security invariants.
2. **Self-Verification:** Run Python `unittest` suites, execute the 250-iteration fuzzer, and run `cargo test` on the Rust validator inside its own sandboxed environment, reporting results in plain English.
3. **Zero-Dependency Guardrail:** Never add third-party packages or external Rust crates when proposing fixes or updates.
4. **No Ambient Authority:** Maintain strict capability passing across all modules.

---

## 6. Continuous Integration (GitHub Actions) Design

Once hosted on GitHub, the workflows inside `/.github/workflows/` act as an automatic gatekeeper every time an AI assistant or contributor proposes a change:

* **Stage 1: Zero-Dependency Audit (`rust-zero-dep-audit.yml`)**
  Scans `Cargo.toml` and `pyproject.toml` to confirm no unauthorized external libraries were introduced.
* **Stage 2: Static & Unit Verification (`ci-verify.yml`)**
  Runs both verifiers over the canonical contract, the valid fixtures and every exploit vector (checking the expected error code), the Python `unittest` suites, the Rust tests (`cargo test --locked`), and the Python/Rust differential fuzzer.
* **Stage 3: Adversarial & Property Fuzzing (`fuzz-adversarial.yml`)**
  Executes the 250-iteration fuzzer and adversarial attack fixtures to confirm capability boundaries cannot be bypassed.

If all three stages pass, GitHub displays a green checkmark on the repository, giving you visual confirmation that the protocol remains mathematically sound without writing or running a single line of code yourself.

---

## 7. Recommended Repository Settings on GitHub

When initializing this repository on GitHub (which Claude Code can also configure via the GitHub CLI if desired), apply the following settings:

* **Default Branch:** `main` (Protected).
* **Branch Protection Rules:**
  * Require a Pull Request before merging changes into `main`.
  * Require status checks to pass (`ci-verify`, `fuzz-adversarial`, `rust-zero-dep-audit`) before merging.
* **Issues & Discussions:** Enable GitHub Issues for tracking future capability extensions or LLM adapter integrations.

---

## 8. Status of this document

Sections 2 and 3 describe the planned layout from the original six packages. Directories that were planned but do not exist yet (`runtimes/rust`, `inspector/trace-parser`, `specs/capabilities`, `docs/SECURITY_MODEL.md`, `docs/NON_DEVELOPER_GUIDE.md`, `CODEOWNERS`) are not implemented. `README.md` lists what the repository actually contains.
