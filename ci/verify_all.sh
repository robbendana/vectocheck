#!/usr/bin/env bash
# Single entry point that runs every VectoCheck check, in the same order as CI.
# Usage: ci/verify_all.sh   (from anywhere; requires python >= 3.11 and cargo)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

PYTHON="${PYTHON:-}"
if [ -z "$PYTHON" ]; then
  if command -v python3 >/dev/null 2>&1 && python3 -c "import sys" >/dev/null 2>&1; then
    PYTHON="python3"
  else
    PYTHON="python"
  fi
fi

export PYTHONUTF8=1
SEP=":"
EXE=""
case "$(uname -s 2>/dev/null || echo)" in
  MINGW*|MSYS*|CYGWIN*)
    SEP=";"
    EXE=".exe"
    ;;
esac

export PYTHONPATH="$ROOT/verifiers/python${SEP}$ROOT/runtimes/python${SEP}$ROOT/inspector/dashboard${PYTHONPATH:+${SEP}$PYTHONPATH}"

step() { printf '\n==> %s\n' "$*"; }

step "Zero-dependency and Cargo.lock audit"
"$PYTHON" ci/check_zero_deps.py
(cd verifiers/rust && cargo metadata --locked --format-version 1 --no-deps >/dev/null && count=$(grep -c '^\[\[package\]\]' Cargo.lock) && [ "$count" -eq 1 ])

step "Python verifier: canonical contract must pass"
"$PYTHON" -m vectocheck_py.cli specs/contracts/agent_harness.air

step "Python verifier: valid fixtures accepted, every exploit vector rejected with its expected code"
ci/check_vectors.sh "$PYTHON" -m vectocheck_py.cli

step "Python unit tests"
for d in verifiers/python runtimes/python inspector/dashboard; do
  (cd "$d" && "$PYTHON" -m unittest discover -s tests -v)
done

step "VectoCheck (intent-to-contract-to-product) tests and worked example"
(cd tools/vectocheck && PYTHONPATH="$PYTHONPATH${SEP}$ROOT/tools/vectocheck" "$PYTHON" -m unittest discover -s tests -v)
(cd tools/vectocheck && export PYTHONPATH="$PYTHONPATH${SEP}$ROOT/tools/vectocheck" && for e in examples/*/; do [ -f "$e/app.air" ] || continue; "$PYTHON" -m vectocheck check "$e"; done)
(cd tools/vectocheck && export PYTHONPATH="$PYTHONPATH${SEP}$ROOT/tools/vectocheck" && "$PYTHON" -m vectocheck doctor && "$PYTHON" -m vectocheck mutate examples/tool_review && "$PYTHON" -m vectocheck mutate examples/connector_args)
(cd tools/vectocheck && export PYTHONPATH="$PYTHONPATH${SEP}$ROOT/tools/vectocheck" && "$PYTHON" -m vectocheck skills --check)
(cd tools/vectocheck && export PYTHONPATH="$PYTHONPATH${SEP}$ROOT/tools/vectocheck" && for e in examples/*/; do [ -f "$e/app.air" ] || continue; "$PYTHON" -m vectocheck export-tests "$e" --check; done)

step "VectoCheck gateway: demo and deploy policies verify and examples pass"
(cd tools/vectocheck && PYTHONPATH="$PYTHONPATH${SEP}$ROOT/tools/vectocheck" "$PYTHON" -m vectocheck gateway check examples/gateway_demo/vectocheck-gateway.json)
PYTHONPATH="$PYTHONPATH${SEP}$ROOT/tools/vectocheck" "$PYTHON" -m vectocheck gateway check deploy/vercel/vectocheck-gateway.json

step "Red-team suite and 250-iteration property fuzzer"
(cd tests/redteam && PYTHONPATH="$PYTHONPATH${SEP}." "$PYTHON" -m unittest discover -s tests -v)

step "Rust validator tests"
(cd verifiers/rust && cargo test --locked && cargo build --locked -q)

step "Rust verifier: canonical contract, valid fixtures and exploit vectors (same expected codes)"
"verifiers/rust/target/debug/vectocheck-check${EXE}" specs/contracts/agent_harness.air
ci/check_vectors.sh "verifiers/rust/target/debug/vectocheck-check${EXE}"

step "Python/Rust differential fuzzer (same verdict AND same error code on 3,000 seeded mutations)"
"$PYTHON" tests/redteam/fuzz/differential_fuzzer.py "verifiers/rust/target/debug/vectocheck-check${EXE}" 3000

step "Rust engine runtime parity: vectocheck-run gives the Python interpreter's exact answers"
"$PYTHON" tests/redteam/fuzz/runtime_differential_fuzzer.py "verifiers/rust/target/debug/vectocheck-run${EXE}" 400

step "WebAssembly and native engine builds, JS/TS and Python binding tests, and their runtime parity"
if ! rustup target list --installed 2>/dev/null | grep -qx wasm32-unknown-unknown; then
  rustup target add wasm32-unknown-unknown
fi
runtimes/engine/build.sh
node --test runtimes/engine/tests/engine.test.mjs
(cd runtimes/engine/python && PYTHONPATH="$PYTHONPATH${SEP}$PWD" "$PYTHON" -m unittest discover -s tests -v)
"$PYTHON" tests/redteam/fuzz/runtime_differential_fuzzer.py "node runtimes/engine/js/conformance.mjs runtimes/engine/dist/vectocheck_engine.wasm" 400
PYTHONPATH="$PYTHONPATH${SEP}$ROOT/runtimes/engine/python" "$PYTHON" tests/redteam/fuzz/runtime_differential_fuzzer.py "$PYTHON -m vectocheck_engine.conformance" 400

step "Benchmark: every real task must score exactly what benchmark/BASELINE.json records (no regressions)"
PYTHONPATH="$PYTHONPATH${SEP}$ROOT/tools/vectocheck" "$PYTHON" -m vectocheck bench check

step "ALL CHECKS PASSED"
