# `vectocheck_runtime`: contract interpreter and host (v0.3)

Zero-dependency Python 3.10+. Needs `vectocheck_py` (the verifier package in this repo) on the path.

- `lang/interpreter.py` — total interpreter for verified `.air` modules: checked Int32, runtime type and refinement checks at every boundary, `requires`/`ensures` as `Err` values, fuel metering. Never raises.
- `lang/host.py` — `ContractHarness`: binds only the capabilities the contract declares, runs one interpreted `execute_step` per transition, audits every failed step.
- `agent_harness.py` — the host capabilities: Markdown vault with SQLite FTS5 search (traversal, symlink and FIFO hardened), tamper-evident audit log (hash chain, optional HMAC key, head anchor), and an OpenAI-compatible model client that resolves once, vets every address and connects only to a vetted address (no proxies, no redirects).

```python
from vectocheck_runtime import Capabilities, HarnessState, run_verified_episode
result = run_verified_episode(HarnessState(goal="...", step=0, max_steps=5, allowed_tools=("kb.search",)),
                              caps, open("specs/contracts/agent_harness.air").read())
```

## Run Adversarial Unit Tests
```bash
PYTHONPATH=../../verifiers/python:. python3 -m unittest discover -s tests -v
```
