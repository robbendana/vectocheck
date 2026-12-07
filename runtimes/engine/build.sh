#!/usr/bin/env bash
# Builds the VectoCheck engine (the Rust interpreter in verifiers/rust) as
#   dist/vectocheck_engine.wasm           WebAssembly, for JavaScript/TypeScript and any Wasm host
#   dist/libvectocheck_engine.{so,dylib}  native shared library, for Python (ctypes) and C
#   (vectocheck_engine.dll on Windows)
# Standard library only, no crates. Needs `rustup target add wasm32-unknown-unknown` for Wasm.
# Usage: runtimes/engine/build.sh [--native-only | --wasm-only]
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CRATE="$HERE/../../verifiers/rust"
DIST="$HERE/dist"
mkdir -p "$DIST"
cd "$CRATE"

if [ "${1:-}" != "--wasm-only" ]; then
  cargo rustc --locked --lib --release --crate-type cdylib -q
  for f in libvectocheck_validator.so libvectocheck_validator.dylib vectocheck_validator.dll; do
    if [ -f "target/release/$f" ]; then
      ext="${f##*.}"
      if [ "$ext" = "dll" ]; then cp "target/release/$f" "$DIST/vectocheck_engine.dll"; else cp "target/release/$f" "$DIST/libvectocheck_engine.$ext"; fi
    fi
  done
  echo "native library -> $DIST"
fi

if [ "${1:-}" != "--native-only" ]; then
  # 8 MiB of Wasm stack: the interpreter recurses (bounded) and the default 1 MiB is tight.
  cargo rustc --locked --lib --release --target wasm32-unknown-unknown --crate-type cdylib -q -- \
    -C link-arg=-zstack-size=8388608 -C strip=symbols
  cp target/wasm32-unknown-unknown/release/vectocheck_validator.wasm "$DIST/vectocheck_engine.wasm"
  echo "wasm module -> $DIST/vectocheck_engine.wasm ($(wc -c < "$DIST/vectocheck_engine.wasm") bytes)"
fi
