#!/usr/bin/env bash
# Single entry point that runs every VectoCheck check, in the same order as CI.
# Usage: ci/verify_all.sh   (from anywhere; requires python3 >= 3.11 and cargo)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
export PYTHONPATH="$ROOT/verifiers/python:$ROOT/runtimes/python:$ROOT/inspector/dashboard${PYTHONPATH:+:$PYTHONPATH}"

step() { printf '\n==> %s\n' "$*"; }

step "Zero-dependency audit"
python3 ci/check_zero_deps.py

step "Python verifier: canonical contract must pass"
python3 -m vectocheck_py.cli specs/contracts/agent_harness.air

step "Python verifier: valid fixtures accepted, every exploit vector rejected with its expected code"
ci/check_vectors.sh python3 -m vectocheck_py.cli

step "Python unit tests"
for d in verifiers/python runtimes/python inspector/dashboard; do
  (cd "$d" && python3 -m unittest discover -s tests -v)
done

step "VectoCheck (intent-to-contract-to-product) tests and worked example"
(cd tools/vectocheck && PYTHONPATH="$PYTHONPATH:$ROOT/tools/vectocheck" python3 -m unittest discover -s tests -v)
(cd tools/vectocheck && export PYTHONPATH="$PYTHONPATH:$ROOT/tools/vectocheck" && for e in examples/*/; do [ -f "$e/app.air" ] || continue; python3 -m vectocheck check "$e"; done)
(cd tools/vectocheck && export PYTHONPATH="$PYTHONPATH:$ROOT/tools/vectocheck" && python3 -m vectocheck doctor && python3 -m vectocheck mutate examples/tool_review && python3 -m vectocheck mutate examples/connector_args)
(cd tools/vectocheck && export PYTHONPATH="$PYTHONPATH:$ROOT/tools/vectocheck" && python3 -m vectocheck skills --check)
(cd tools/vectocheck && export PYTHONPATH="$PYTHONPATH:$ROOT/tools/vectocheck" && for e in examples/*/; do [ -f "$e/app.air" ] || continue; python3 -m vectocheck export-tests "$e" --check; done)

step "VectoCheck gateway: demo policy verifies and its examples pass"
(cd tools/vectocheck && PYTHONPATH="$PYTHONPATH:$ROOT/tools/vectocheck" python3 -m vectocheck gateway check examples/gateway_demo/vectocheck-gateway.json)

step "Red-team suite and 250-iteration property fuzzer"
(cd tests/redteam && PYTHONPATH="$PYTHONPATH:." python3 -m unittest discover -s tests -v)

step "Rust validator tests"
(cd verifiers/rust && cargo test --locked && cargo build --locked -q)

step "Rust verifier: canonical contract, valid fixtures and exploit vectors (same expected codes)"
verifiers/rust/target/debug/vectocheck-check specs/contracts/agent_harness.air
ci/check_vectors.sh verifiers/rust/target/debug/vectocheck-check

step "Python/Rust differential fuzzer (same verdict AND same error code on 3,000 seeded mutations)"
python3 tests/redteam/fuzz/differential_fuzzer.py verifiers/rust/target/debug/vectocheck-check 3000

step "Rust engine runtime parity: vectocheck-run gives the Python interpreter's exact answers"
python3 tests/redteam/fuzz/runtime_differential_fuzzer.py verifiers/rust/target/debug/vectocheck-run 400

step "WebAssembly and native engine builds, JS/TS and Python binding tests, and their runtime parity"
if ! rustup target list --installed 2>/dev/null | grep -qx wasm32-unknown-unknown; then
  rustup target add wasm32-unknown-unknown
fi
runtimes/engine/build.sh
node --test runtimes/engine/tests/engine.test.mjs
(cd runtimes/engine/python && PYTHONPATH="$PYTHONPATH:$PWD" python3 -m unittest discover -s tests -v)
python3 tests/redteam/fuzz/runtime_differential_fuzzer.py "node runtimes/engine/js/conformance.mjs runtimes/engine/dist/vectocheck_engine.wasm" 400
PYTHONPATH="$PYTHONPATH:$ROOT/runtimes/engine/python" python3 tests/redteam/fuzz/runtime_differential_fuzzer.py "python3 -m vectocheck_engine.conformance" 400

step "Benchmark: every real task must score exactly what benchmark/BASELINE.json records (no regressions)"
PYTHONPATH="$PYTHONPATH:$ROOT/tools/vectocheck" python3 -m vectocheck bench check

step "ALL CHECKS PASSED"
