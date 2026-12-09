# `vectocheck_dashboard`: local trace inspector (v0.6.0)

Zero-dependency loopback inspector protected against DNS rebinding (`Host` lock), cross-site requests (`X-VectoCheck-Token` + `Sec-Fetch-Site`), stored XSS (per-response CSP nonces + `textContent`), and clickjacking (`X-Frame-Options: DENY`).

Each run verifies the `.air` contract and executes it through `ContractHarness`. The audit log is a file next to the vault (`<vault>.audit.jsonl`) that persists across runs and restarts; set `VECTOCHECK_AUDIT_KEY` (at least 32 hex characters) to key it with HMAC-SHA256.

Write approval defaults to **per-write review** in the interactive UI: when a contract calls `approve.mutation(title, body)`, the episode logs `ApprovalRequested`, pauses cleanly, and shows you the exact `title`, `body`, and `body_sha256` before any write runs (`POST /api/approve`). You can also leave pre-authorization off for immediate fail-closed denial in headless calls, or explicitly opt in to pre-authorize writes for a run.

## Run

```powershell
# Windows PowerShell
$env:PYTHONPATH = "$PWD\verifiers\python;$PWD\runtimes\python;$PWD\inspector\dashboard"
python -m vectocheck_dashboard --vault path/to/vault --spec specs/contracts/agent_harness.air
```

## Run Security Tests

```bash
PYTHONPATH=../../verifiers/python:../../runtimes/python:. python3 -m unittest discover -s tests -v
```
