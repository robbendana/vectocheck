# VectoCheck Case Studies

Real-world audits and offline teardowns proving what VectoCheck catches, how teams add local rules without modifying upstream tools, and what remains out of scope.

---

## Published Executive Briefs & Starter Policy Packs (MIT License)

### 1. Case Study #01 — Stripe Official AI Connector (`stripe/ai`)
- **[4-Page Executive Report (PDF)](stripe-ai/VectoCheck-Teardown-01-Stripe-AI-Report.pdf)** · **[7-Slide LinkedIn Carousel (PDF)](stripe-ai/VectoCheck-Teardown-01-Stripe-AI-LinkedIn-Carousel.pdf)**
- **[Full Technical Audit Report](stripe-ai/teardown-report.md)** · **[Verified Gateway Starter Pack (`policy.air`)](stripe-ai/gateway/policy.air)** · **[Example Tests (`45/45` pass)](stripe-ai/gateway/policy_examples.json)**
- **Summary:** Audited all `30` Stripe actions offline (`17` instant reads, `11` manager-approved billing writes under `$500` refund / `$1,000` payment link caps, `2` blocked calls). Zero security flaws found in Stripe; dropping VectoCheck in front adds local dollar caps and human sign-off with zero edits to Stripe (`45/45` gateway checks, `91/91` mutation checks).

### 2. Case Study #02 — GitHub Official AI Connector (`github/github-mcp-server`)
- **[4-Page Executive Report (PDF)](github-mcp/VectoCheck-Teardown-02-GitHub-MCP-Report.pdf)** · **[7-Slide LinkedIn Carousel (PDF)](github-mcp/VectoCheck-Teardown-02-GitHub-MCP-LinkedIn-Carousel.pdf)**
- **[Full Technical Audit Report](github-mcp/teardown-report.md)** · **[Verified Gateway Starter Pack (`policy.air`)](github-mcp/gateway/policy.air)** · **[Example Tests (`38/38` pass)](github-mcp/gateway/policy_examples.json)**
- **Summary:** Audited all `151` unique actions (`23` toolsets) offline at GitHub's December 4, 2026 release. Out of the box, read-only mode starts off (`20` live write tools open) and `78` of `81` mutating calls run without confirmation. Zero security flaws found in GitHub; placing VectoCheck in front auto-allows `69` reads, pauses `27` org-checked draft writes for human sign-off, and blocks `55` destructive/unlisted calls, main-branch pushes, launch-folder edits, and leaked secrets (`38/38` gateway checks, `100/100` mutation checks).

---

## Live Field Case Studies & Benchmarks

- **[Case Study Map (`CASE_STUDY_MAP.md`)](CASE_STUDY_MAP.md)** — Evidence ledger, bug classes caught, honest gaps, and ROI model.
- **[VectoBots Field Report & A/B Test (`vectobots-ab-test.md`)](vectobots-ab-test.md)** — Exposed **`23 / 49`** failing approval bypasses (`get_delete`, `get_pay`, `search_and_forward`) on live Rust harness code; a 1-line fix made all `49 / 49` pass (`1,628` suite tests green, `217 / 217` mutations caught, `$0` AI token cost per regression run vs. `807,751` tokens with manual AI review).
- **[Evidence Log (`LOG.md`)](LOG.md)** — Ongoing real-code catch tracker.
