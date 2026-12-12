# VectoCheck v0.7.0 — 90-Second Live Demo Script

This demo runs 100% locally against the locked `v0.7` acceptance fixtures using the real `vectocheck` CLI and gateway runtime. No AI keys, Stripe account, customer data, or external network services are used.

## Launch Command (from repo root)

Windows PowerShell / terminal:

```powershell
python tools/vectocheck/examples/interview_demo/run_demo.py
```

Reset cleanly after the interview (removes only `tools/vectocheck/examples/interview_demo/.demo_state/`):

```powershell
python tools/vectocheck/examples/interview_demo/run_demo.py --reset
```

Optional visual capture view:

```powershell
python tools/vectocheck/examples/interview_demo/run_demo.py --html tools/vectocheck/examples/interview_demo/.demo_state/demo.html
```

Screenshot reference: [demo_screenshot.png](demo_screenshot.png)

---

## 90-Second Presenter Talk Track

### 1. Before — Catch the Rule Bug Before Anything Ships (~30 seconds)
* Show the Express shipping rule and implementation side by side:
  * **Rule:** `ensures tier != Express or result == Ok(1500)` ($15.00).
  * **Draft:** `Express => { return Ok(1400) }` ($14.00).
* Point to the real CLI check:
  * `vectocheck prove` reports `Refuted [REFUTED_POSTCONDITION]` on clause 2 and replays `Express` through the real AIR interpreter (`EnsuresViolated: quote clause 2`).
* Switch the branch return to `Ok(1500)` ($15.00):
  * `vectocheck prove` prints `Verified [VERIFIED_WITNESSED]`, confirms all 4 obligations, and `--verify-proof` accepts the exact-byte `vectocheck-proof/1` bundle.

### 2. After — Live Gateway Enforces Only Proof-Matched Policy Revisions (~45 seconds)
* Start the local gateway on Policy A (`$500` approval threshold) and send a simulated `$400` (`40,000` cents) refund request:
  * **Result:** Allowed immediately (mock payment server called once).
* Lower the refund approval threshold to `$300` (Policy B) and deliberately push an admin reload carrying Policy A's old proof:
  * **Result:** Gateway rejects activation with HTTP `409 [SOURCE_MISMATCH]`, records `PolicyReloadRejected` in `audit.jsonl`, and leaves Policy A live (`$400` stays allowed).
* Generate a fresh proof for Policy B and activate it through `POST /admin/reload`:
  * **Result:** Gateway returns HTTP `200 [POLICY_ACTIVATED]`, persists `.state/active_policy.json`, and repeats the exact same `$400` refund request — which now holds in `pending` for a human operator (`mock pay calls` does not increment). A simulated restart boots directly into Policy B.

### 3. Close (~15 seconds)
> *"We can check the rule before it goes live, and show that the gateway is enforcing the exact rule we checked."*

**Honest scope note:** The proof applies to the documented AIR contract (`effects []` and bounded arithmetic/control flow), not the entire downstream application and not whether management selected the right business dollar threshold.
