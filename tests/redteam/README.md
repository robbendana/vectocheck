# Package 5: End-to-End Adversarial Red-Team & Property Fuzzing Suite (`vectocheck-pkg5-adversarial-redteam-suite`)

Cross-package integration gauntlet and a 250-iteration (1,250-probe) deterministic fuzzer: `.air` mutations, vault and search abuse, SSRF URLs, the dashboard API, and the canonical contract run against a hostile host. `fuzz/differential_fuzzer.py` checks that the Python and Rust verifiers return the same verdict and error code on thousands of mutated programs.

## Run Full Gauntlet
```bash
PYTHONPATH=../../verifiers/python:../../runtimes/python:../../inspector/dashboard:. python3 -m unittest discover -s tests -v
```
