#!/usr/bin/env bash
# Runs one verifier CLI over the shared fixtures.
#   * every file in tests/fixtures/valid_vectors must be accepted (exit 0)
#   * every file in tests/fixtures/invalid_vectors must be rejected (exit 1) with exactly the
#     error code listed for it in EXPECTED.tsv, and EXPECTED.tsv must list every file
# Usage: ci/check_vectors.sh <verifier command...>     e.g. ci/check_vectors.sh python3 -m vectocheck_py.cli
# The fixtures are hostile input: they are only ever passed to a verifier, never executed.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INVALID="$ROOT/tests/fixtures/invalid_vectors"
VALID="$ROOT/tests/fixtures/valid_vectors"
fail=0

[ "$#" -ge 1 ] || { echo "usage: $0 <verifier command...>" >&2; exit 2; }

shopt -s nullglob
valid_files=("$VALID"/*.air)
if [ "${#valid_files[@]}" -eq 0 ]; then
  echo "FATAL: no valid vectors found in $VALID" >&2
  exit 1
fi

for f in "${valid_files[@]}"; do
  if "$@" "$f" >/dev/null 2>&1; then
    echo "accepted: ${f#"$ROOT"/}"
  else
    echo "FATAL: valid fixture ${f#"$ROOT"/} was rejected" >&2
    fail=1
  fi
done

listed=0
while IFS=$'\t' read -r name code || [ -n "${name:-}" ]; do
  name="${name%$'\r'}"
  code="${code%$'\r'}"
  [ -n "$name" ] || continue
  listed=$((listed + 1))
  out="$("$@" "$INVALID/$name" 2>&1)"
  status=$?
  if [ "$status" -ne 1 ]; then
    echo "FATAL: exploit vector $name: expected exit 1 (rejected), got exit $status" >&2
    fail=1
  elif ! grep -qF "[$code]" <<<"$out"; then
    echo "FATAL: exploit vector $name: expected $code, verifier said: $out" >&2
    fail=1
  else
    echo "rejected: $name [$code]"
  fi
done < "$INVALID/EXPECTED.tsv"

invalid_files=("$INVALID"/*.air)
on_disk="${#invalid_files[@]}"
if [ "$listed" -ne "$on_disk" ]; then
  echo "FATAL: EXPECTED.tsv lists $listed vectors but $on_disk .air files exist" >&2
  fail=1
fi
exit "$fail"
