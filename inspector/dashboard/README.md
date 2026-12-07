# `vectocheck_dashboard`: local trace inspector (v0.3)

Zero-dependency loopback inspector protected against DNS rebinding (`Host` lock), cross-site requests (`X-VectoCheck-Token` + `Sec-Fetch-Site`), stored XSS (per-response CSP nonces + `textContent`) and clickjacking (`X-Frame-Options: DENY`).

Each run verifies the `.air` contract and then executes it. The audit log is a file next to the vault (`<vault>.audit.jsonl`) that persists across runs and restarts; set `VECTOCHECK_AUDIT_KEY` to key it.

Write approval in this demo UI is one checkbox per run ("pre-authorize every kb.write"), off by default, and the choice is recorded in the audit log. It is not a per-write review.

## Run Security Tests
```bash
PYTHONPATH=../../verifiers/python:../../runtimes/python:. python3 -m unittest discover -s tests -v
```
