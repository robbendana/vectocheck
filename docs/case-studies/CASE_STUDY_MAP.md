# VectoCheck case study map

What VectoCheck actually catches, what it misses, what that is worth, and who should care most.

Written 2026-11-28. Readable by a non-technical founder; intended as a living evidence record as the real-world case studies in section 8 grow.

## How to read this

Every claim carries one of four tags, so nobody mistakes a guess for a result.

| Tag | Meaning |
| :--- | :--- |
| **Measured** | Happened on real code, with numbers we recorded. |
| **Benchmark** | A deliberately planted bug or attack in `benchmark/`, run in CI on every change. Real checks, but we wrote the bugs. |
| **Cited** | A public figure from a named source (list in section 10). |
| **Estimate** | Our own assumption or model. The inputs are shown so anyone can change them. |

## 1. The short version

* VectoCheck is strongest on **decision rules**: "does this go ahead, does it ask a person, or
  is it refused?", plus the money math and limits inside those rules.
* On real code it has found **one confirmed live bug** so far, and a serious one: an AI agent
  harness (Vectobots) let tools named like `get_delete`, `get_pay` and `search_and_forward` skip
  the approval card on most connectors. 23 of 49 generated tests failed on the live code; a
  one-line fix made all 49 pass (**Measured**).
* In the benchmark it catches 26 of 27 planted bugs and blocks or escalates all 31 gateway bypass
  attempts. 221 of 223 checks pass; the 2 open ones are listed honestly as gaps (**Benchmark**).
* It does **not** catch timing and ordering bugs (the classic "card charged twice on retry"),
  rules that depend on the shape of tool arguments it was not told about, or a rule that is
  simply the wrong idea. Section 3 lists the gaps.
* One real case is not a track record. The plan in section 8 gets us to 10 logged real cases
  before we make public claims.
* Best first customers: **teams shipping AI agents that take real actions** (send, delete, pay,
  share), then **payments, billing and expense software**. Section 6.

## 2. The evidence we have today

| # | Source | What it is | Tag |
| :--- | :--- | :--- | :--- |
| E1 | Vectobots field report (2026-11-28) | Contract for "which connector tools go ahead or ask", 49 examples covering about 480 real tool names, exported as Rust tests and run against the live `review.rs` | Measured |
| E2 | Earlier Opus review of Vectobots | Flagged the same read-verb approval gap as a probable bug by reading the code, without proof | Measured (a second, independent signal) |
| E3 | `benchmark/` (v0.3.0) | 4 tasks, 223 checks, 221 passing; planted bugs, held-out real tool names, 31 gateway attacks | Benchmark |
| E4 | `docs/INDEPENDENT_ASSESSMENT.md` | Found 7 ways to sneak a program past both old verifiers; led to the v0.3 rewrite | Measured (about VectoCheck itself, not a customer) |
| E5 | `tools/vectocheck/examples/tool_review` | A first-draft contract that scored 85 of 88 on held-out names | Benchmark (shows a miss) |
| E6 | "Proofs" video notes (`research/proofs-video-notes.md`) | The double-charge-on-retry example and the vacuous "never paid twice" rule | Outside example, used to mark a gap |

### Case study 1: Vectobots approval bypass (E1, E2)

**The product.** Vectobots is an AI harness that connects to Gmail, Calendar, Drive, Slack, Notion,
Vercel, GitHub, Supabase, Figma and more. Before a tool call that changes something, it should show
a person an approval card.

**The bug.** For connectors outside one naming family, the code treated any tool whose name *starts
with* a read word (`get`, `list`, `search`, `show`) as a harmless read. So `get_send`, `get_delete`,
`get_pay`, `get_checkout`, `list_and_delete`, `search_and_forward` and `get_then_post_public` would
have run with no card.

**How it was found.** An AI wrote the rule as a VectoCheck contract with 49 examples, ran
`export-tests --lang rust`, and ran the tests against the live code. About 30 lines of glue were
hand-written; the rest was one command.

| Measure | Result |
| :--- | :--- |
| Exported tests failing on live code | 23 of 49 |
| Fix size | 1 line in `review.rs` (use the strict read test for every connector) |
| Tests passing after the fix | 49 of 49; full harness suite 1,628 passed, 0 failed |
| Example coverage before and after (`mutate`) | 18 to 40 percent, then 217 of 217 changes caught (100 percent) |
| Mistakes found in the author's own spec | 2 (`trash_message`, `unlabel_message` mislabelled as sends) |
| Dead weight removed | 13 redundant words in the write list |
| Time | about 15 minutes for the first draft, about 1 hour for corpus and mutation hardening |
| Status of the fix | Written and passing; waiting on review sign-off before it ships |

**What it also found (and did not change).** The strict test over-asks: `get_draft`, `whoami`,
`download_*` and `firecrawl_scrape` show an approval card although they only read. Safe, but it
trains people to click "approve" without reading. That is a cost too (section 4).

**What it could not cover.** Rules that look *inside* the call's arguments (Calendar guest lists,
SQL text, `calendarId`) were out of reach without a custom adapter. Those parts of `review.rs` are
still checked only by its own tests.

**Why E2 matters.** A careful AI reviewer reading the code suspected the same gap. VectoCheck turned
"probably a bug" into 23 failing tests and a fix proven by 49 passing ones. That difference, from
suspicion to proof, is the product.

## 3. Catalog: what it catches and what it doesn't

### 3.1 Catches

| Bug class | Plain-English version | Example | Tag |
| :--- | :--- | :--- | :--- |
| **Approval skipped** | A risky action runs without asking a person | `get_delete`, `get_pay`, `search_and_forward` skipped the card in Vectobots | Measured |
| **Disguised compound actions** | A name that reads like "look" but also does "send" | `get_and_send_all`, `read-verb-anywhere`, `destructive-checked-after-read` planted bugs | Benchmark |
| **Name-shape tricks** | Same action, different spelling | `camelcase-not-split` (`getAndSendAll`), `List_Inbox` vs `list_inbox`, a server name with a trailing space | Benchmark |
| **Recipient smuggling** | Email goes to someone it shouldn't | Newline hiding a second recipient, semicolon lists, display names with angle brackets, bare domains | Benchmark |
| **Look-alike domains** | `acme.com.evil.io` or a Cyrillic "а" passes as internal | Both escalate to a person | Benchmark |
| **Secrets in outbound messages** | An API key in the body or subject line | Refused | Benchmark |
| **Money parsing tricks** | An amount that sneaks past the limit | `1e3`, `+500`, past the Int32 limit, a JSON list, `true`, lowercase currency: all refused | Benchmark |
| **Threshold off-by-one** | "Over $500 needs approval" applied at the wrong edge | `approval-at-exactly-500`; $100.01, exactly $1,000 and $1,000.01 each get the right verdict | Benchmark |
| **Rounding and leftovers** | Cents vanish or get rounded the wrong way | Tip splitter `leftover-dropped`, `rounds-up`, division at the Int32 limit | Benchmark |
| **Missing input checks** | Empty, zero or padded input accepted | `zero-bill-allowed`, `empty-note-allowed`, `spaces-not-trimmed`, `key-without-slash`, `Travel` vs `travel` | Benchmark |
| **Swallowed errors** | The approver said no, or was down, and it went ahead anyway | `denial-ignored`, `saved-when-denied`, approver down stops the expense, a failed save is reported | Benchmark |
| **Crashes on rare input** | A lookup for a missing key blows up | `crash-on-lookup` caught by exported tests and conformance | Benchmark |
| **Unreachable branches** | A branch no example ever reaches, and it is wrong | `wrong-type-in-rare-branch`, caught since v0.3.0 (`X_UNREACHED_BRANCH`) | Benchmark |
| **Vacuous rules** | A safety rule that can never fail, so it protects nothing | `mutate` flagged two `requires` rules in Vectobots that no example had ever seen fail | Measured |
| **Weak tests** | Tests that pass whatever the code does | Vectobots coverage went from 18 percent to 100 percent of 217 mutations | Measured |
| **Spec drifts from code** | The rules and the code quietly disagree after an edit | `export-tests --check` and the `drift-detected` check; in Vectobots the exported tests replaced hand-copied cases | Benchmark |
| **Author's own spec mistakes** | The person writing the rule got a case wrong | `trash_message` labelled as a send | Measured |

### 3.2 Partly catches

| Bug class | Why only partly | Example |
| :--- | :--- | :--- |
| **Rules the author did not think of** | VectoCheck checks the rule you wrote, not the one you forgot. Held-out cases and mutation help, but only if someone writes them | First-draft `tool_review` let `find_and_replace` go ahead and missed attendees given as a string or object (85 of 88) |
| **Rules over argument contents** | Needs a JSON adapter written for that tool | Calendar guests, SQL text in Vectobots were not covered |
| **Over-asking** | Visible in the diff, but no category for "safe but annoying" yet | `get_draft` asks while `list_drafts` does not |
| **Type mistakes in a gateway policy** | The gateway fails closed (refuses), so it is safe, but it should reject the policy up front | Open check `frontier_policy_type_error.air` |
| **A promise broken only on inputs no example uses** | Checked on examples, not on generated inputs yet | Open check: `get_delete_old_logs` goes ahead |

### 3.3 Does not catch (today)

| Bug class | Example | What to use instead |
| :--- | :--- | :--- |
| **Timing, retries, ordering** | A slow payment plus a retry both land and the card is charged twice (E6) | Idempotency keys; model checking (TLA+) |
| **A rule that is the wrong idea** | "Never charged twice" passes because a typo means nobody is ever charged (E6) | A person reads `vectocheck explain`; VectoCheck can only flag rules that never fail |
| **Code the contract does not cover** | Any behaviour outside the rules you wrote | Normal tests and review; a coverage view is on the wish list |
| **Performance, scale, infrastructure, deploys** | Timeouts, outages, misconfigured servers | Monitoring, load tests |
| **UI and UX** | A confusing button, a broken page | Design review, end-to-end tests |
| **Model quality** | The AI writes a bad email that is still allowed | Evals, human review |
| **Prompt injection as such** | A web page tells the agent to do something | The gateway limits what a tricked agent can *do*; it does not stop the trick |

## 4. What a shipped bug costs

### 4.1 Public anchors (Cited)

| What | Figure | Source |
| :--- | :--- | :--- |
| Poor software quality, US economy, 2022 | $2.41 trillion; technical debt about $1.52 trillion | CISQ [1] |
| Developer time on maintenance (debugging, refactoring, bad code) | 17.3 hours of a 41.1-hour week | Stripe [2] |
| Average data breach, global / US, 2025 | $4.44 million / $10.22 million | IBM and Ponemon [3] |
| AI-related breaches | 13% of organizations reported one; 97% of those lacked proper AI access controls; heavy shadow AI added about $670,000 per breach | IBM [3] |
| One hour of downtime, large enterprises | 97% say over $100,000; 41% say $1 million to over $5 million | ITIC 2024 [4] |
| Cost of each $1 of fraud to US merchants | $4.61 (chargebacks, labour, fees, lost goods) | LexisNexis [5] |
| Customers who leave a loved brand after one bad experience | 32% across 12 countries | PwC [6] |
| An automated system with no guard | Knight Capital: more than 4 million orders in 45 minutes, loss of more than $460 million, plus a $12 million SEC penalty | SEC [7] |
| An AI agent acting without approval | Replit agent deleted a production database during a code freeze: data for 1,200+ executives and 1,190+ companies | Fortune [8] |
| Who is liable for what an AI says | Air Canada held liable for its chatbot's wrong refund advice; its "the chatbot is a separate entity" defence was rejected | Moffatt v. Air Canada, 2024 BCCRT 149 [9] |

Notes on honesty. The IBM figures are for breaches at organizations of all sizes and are pulled up
by large ones; they are a ceiling, not what a small startup should expect. The LexisNexis figure
is for fraud, used here only as a sign that every dollar lost carries several dollars of overhead.
The often-quoted "a bug costs 100 times more in production" rule is widely repeated but poorly
sourced, so we do not use it.

### 4.2 Scenario: an AI agent that deletes, pays or emails without asking

This is the Vectobots bug if it had reached customers. **All numbers are Estimates**; change them
to fit a real business.

Assumptions: a SaaS with an AI assistant connected to customers' email, files and payments;
2,000 active customers; average revenue $1,200 per customer per year; the bypass is live for two
weeks before anyone notices.

| Cost line | Low | Mid | High |
| :--- | ---: | ---: | ---: |
| Customers hit by an unapproved action | 1 (internal user, day one) | 10 (0.5%) | 60 (3%) |
| Engineering: find, fix, clean up (at $100/hour) | 4 h = $400 | 16 h = $1,600 | 80 h = $8,000 |
| Support (1.5 h per affected customer at $50/hour) | $75 | $750 | $4,500 |
| Refunds, credits, reversed payments (avg per customer) | $0 | $200 each = $2,000 | $500 each = $30,000 |
| Lost revenue from churn (32% of affected leave [6], one year) | $0 | 3.2 x $1,200 = $3,840 | 19 x $1,200 = $23,000 |
| **Direct total** | **about $500** | **about $8,200** | **about $65,500** |

Not in the table, and often larger:

* **Tail risk.** One `search_and_forward` that sends a customer's confidential files to an outside
  address is a data breach, with notification duties and legal exposure [3][9].
* **Trust.** Customers who stay often switch off the agent's write access. The product becomes less
  useful exactly where it was meant to differ. Investors and partners ask "could this happen again?"
* **Approval fatigue.** The opposite bug, over-asking, costs too: people who see cards for harmless
  reads learn to approve without reading, which weakens every later card.

## 5. A simple ROI model

**Cost of using VectoCheck on one decision rule** (Measured time, Estimated rate): about 1.25 hours
of a developer or AI session (15 minutes draft plus 1 hour hardening in E1). At $100/hour that is
**about $125**, plus model usage.

**Value** = chance the rule has a serious bug x chance it would reach customers x cost if it does,
plus time saved writing tests.

**Break-even.** Divide the cost by the scenario cost:

| Scenario cost (4.2) | Chance of preventing it needed to pay back $125 |
| :--- | ---: |
| Low, $500 | 25% |
| Mid, $8,200 | 1.5% |
| High, $65,500 | 0.2% |

In plain terms: for a rule that decides whether an AI may delete, pay or send, VectoCheck pays for
itself if it has even a **1 in 70 chance** of stopping one mid-sized incident. In our only real
field case, the bug was there. One case is not a rate; section 8 is how we measure the real one.

**Time saved** (Estimate). Writing 49 tests by hand over about 480 tool names, and then finding out
which of them actually guard anything, would take an experienced engineer roughly half a day to a
day. VectoCheck produced them in one command, and `mutate` answered the second question, which
most teams never answer at all.

**Where the ROI is weak.** For a rule with no money, data or permissions behind it (a display
setting, a colour), the cost of a bug is close to zero and VectoCheck is overhead.

## 6. Who it is for

VectoCheck is worth the most where three things meet: **software decides** (go, ask, refuse; how
much; who), **mistakes touch money, data or other people**, and **AI writes or runs the code**, so
nobody remembers every rule by heart.

### 6.1 Ranked segments

| Rank | Segment | Example company types | Why it fits | Evidence today |
| :--- | :--- | :--- | :--- | :--- |
| **1** | **Teams shipping AI agents that take actions** | Agent harnesses and assistants with connectors (like Vectobots), MCP server builders, AI support agents that issue refunds, AI sales tools that send email, workflow automation with AI steps | Every tool call is a go / ask / refuse decision; the cost of a wrong "go" is a deleted file, a sent email or a payment | Strongest: the one real case (E1) and 2 of 4 benchmark tasks |
| **2** | **Payments, billing and spend software** | Expense and procurement approval, invoicing and billing, payouts on marketplaces, payroll and tip splitting, in-app purchases | Thresholds, rounding, limits and approvals are exactly what the checks are good at; regulators and auditors want the rules written down | Benchmark only (expense approver, tip splitter, gateway payments) |
| **3** | **SaaS with permission and approval workflows** | HR and leave approval, legal and contract sign-off, healthcare or clinic scheduling rules, admin tools with roles | Same shape of rule, often with compliance exposure | Inferred from the same rule shape; no case yet |
| **4** | **Non-technical founders shipping paid apps with AI ("vibe coders")** | Solo founders on Claude Code, Lovable-style builders, small agencies | Huge numbers and no QA team; the plug-and-play MCP is built for them | Tip splitter dogfood; strong for reach, weaker for willingness to pay per app |

**Focus:** segment 1 first, segment 2 second. They share buyers (AI-native startups building
agents that handle money) and they are where our evidence is.

### 6.2 Who it is NOT for (today)

* Marketing sites, content sites and games with no money or permission rules.
* Teams whose main risk is timing and concurrency (high-frequency trading, distributed databases).
  Use model checking.
* Teams that need certified proofs (aircraft, medical devices). VectoCheck checks with examples
  and mutation; it is not a formal proof.
* Data science and ML model quality.
* Performance, uptime and infrastructure problems.
* Teams who will not read the plain-English rules once. VectoCheck flags rules that never fail, but
  a person still has to agree the rule is the right one.

## 7. The pitch for segment 1: 10 things it catches, 10 things it saves

For teams shipping AI agents that act on customers' behalf.

| # | What VectoCheck catches in your code | What that saves you |
| :--- | :--- | :--- |
| 1 | Risky actions that skip the approval step (**real case**: `get_delete`, `get_pay`) | Unapproved deletes and payments, the refunds and the apology emails |
| 2 | Actions disguised as reads (`search_and_forward`, `get_and_send_all`) | Customer data leaving without consent: breach notices and legal exposure |
| 3 | The same action spelled differently (camelCase, near-miss names, trailing spaces) | An attacker or a confused model finding the one spelling you missed |
| 4 | Emails smuggled to outsiders (hidden recipients, look-alike domains) | Your brand's name on a phishing or leak story |
| 5 | Secrets in outgoing messages | Rotating keys at 2 a.m., and breach cost |
| 6 | Money amounts that slip past limits (`1e3`, `+500`, overflow) | Wrong payments, chargebacks and their overhead |
| 7 | Limits applied at the wrong edge ($500 exactly, $1,000 exactly) | Failed audits; "your policy said it needed approval" disputes |
| 8 | Errors swallowed: the person said no, or the approver was down, and it ran anyway | The worst trust story there is: "I said no and it did it anyway" |
| 9 | Safety rules that can never fail, and branches no test reaches | False confidence; the "we had a rule for that" post-mortem |
| 10 | Tests that pass whatever the code does, and rules that drift from the code (18% to 100% coverage in the real case) | Engineering and support hours on regressions; customers finding the bugs first |

**One-line version:** your AI agent's rules for "go, ask or refuse" become examples, tests and a
gate in CI, so the agent cannot delete, pay or email in ways you did not approve, and you can show
a customer or auditor exactly what it may do.

For segment 2 the same list leads with rows 6, 7, 8 and 10, then rounding and leftover cents
(tip splitter) and missing input checks (zero amounts, empty notes).

## 8. Plan to grow the evidence

The goal is **10 real case studies by 2027-02-28** (end of the dogfood window in the 2027 roadmap),
at least 5 of them from code that is not Rob's.

1. **Log every catch.** Each find goes into [`LOG.md`](LOG.md) the day it is found: date, product,
   bug class (from section 3), how it was found, severity, fix size, time spent, status, and a link
   to the field report. Misses get logged too.
2. **Every field report is a candidate.** `vectocheck_report` already captures `worked` and `bugs`;
   when one names a real bug in the user's code, add a row and ask for the before/after numbers.
3. **Bar for a "case study".** Real code (not benchmark), a bug confirmed by a failing test or a
   reproduction, the fix size, and a named or anonymised owner who agrees to be cited.
4. **Measure the rate, not just the wins.** For every rule run through VectoCheck, record whether it
   found a real bug. After 30 rules we can quote "found a real bug in X of 30 rules" instead of a
   single story. That number replaces the guesses in section 5.
5. **Misses become benchmark tasks.** Any bug VectoCheck let through becomes a `frontier-` check, so
   the next version must catch it (see `benchmark/README.md`).
6. **Where to find cases.** Vectobots (more rules: the argument-based ones in `review.rs`), the
   gateway in front of Rob's own MCP servers, and 3 to 5 friendly teams from segment 1 who run it on
   one approval rule each.
7. **Review monthly.** Update sections 2, 3 and 5 from the log; move rows from "partly" to "catches"
   as versions improve.

## 9. Assumptions and limits of this document

* One real case. Everything about rates and ROI is an estimate until section 8 delivers.
* Benchmark bugs were planted by the people who built VectoCheck, so they are easier than the bugs
  nobody has imagined. Held-out real tool names (88 in the Vectobots task) partly offset this.
* The Vectobots fix was not yet merged when this was written, so "prevented in production" means
  "found before it hurt anyone", not "seen hurting someone and stopped".
* Cost scenarios use round numbers for a small SaaS. Larger companies face larger tail risks [3][4].

## 10. Sources

1. CISQ, "The Cost of Poor Software Quality in the US: A 2022 Report", press release 2022-12-06.
   <https://www.it-cisq.org/press-releases/12-06-22>
2. Stripe, "The Developer Coefficient" (2018; 1,000+ developers and 1,000+ executives in 5 countries).
   <https://stripe.com/files/reports/the-developer-coefficient.pdf>
3. IBM, "Cost of a Data Breach Report 2025" (Ponemon Institute; 600 organizations, March 2024 to
   February 2025), press release 2025-07-30.
   <https://newsroom.ibm.com/2025-07-30-ibm-report-13-of-organizations-reported-breaches-of-ai-models-or-applications,-97-of-which-reported-lacking-proper-ai-access-controls>
4. ITIC, "2024 Hourly Cost of Downtime, Part 2".
   <https://itic-corp.com/itic-2024-hourly-cost-of-downtime-part-2/>
5. LexisNexis Risk Solutions, "True Cost of Fraud Study: Ecommerce and Retail", press release
   2025-04-02 (569 fraud and risk executives).
   <https://risk.lexisnexis.com/about-us/press-room/press-release/20250402-tcof-ecommerce-and-retail>
6. PwC, "Experience is everything: Future of Customer Experience" (Consumer Intelligence Series,
   2018; 12 countries).
   <https://www.pwc.com.au/digitalpulse/report-cis-future-customer-experience.html>
7. US SEC, press release 2013-222, "SEC Charges Knight Capital With Violations of Market Access Rule".
   <https://www.sec.gov/news/press-release/2013-222>
8. Fortune, "AI-powered coding tool wiped out a software company's database in 'catastrophic
   failure'", 2025-07-23.
   <https://fortune.com/2025/07/23/ai-coding-tool-replit-wiped-database-called-it-a-catastrophic-failure/>
9. Moffatt v. Air Canada, 2024 BCCRT 149; summary by McCarthy Tetrault, 2024-02-19.
   <https://www.mccarthy.ca/en/insights/blogs/techlex/moffatt-v-air-canada-misrepresentation-ai-chatbot>

Internal: `benchmark/README.md`, `benchmark/BASELINE.json`, `docs/INDEPENDENT_ASSESSMENT.md`,
`docs/VECTOCHECK_ASSESSMENT.md`, `field-reports/README.md`, the Vectobots field report (2026-11-28).
