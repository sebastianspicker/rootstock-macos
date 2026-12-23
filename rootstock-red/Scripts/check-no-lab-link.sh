#!/usr/bin/env bash
# Ensure default rootstock-red binary does not contain RootstockLab symbols.
set -euo pipefail
cd "$(dirname "$0")/.."
# Always build: an earlier binary says nothing about the current sources.
swift build -c debug --product rootstock-red -Xswiftc -warnings-as-errors
BIN="$(swift build -c debug -Xswiftc -warnings-as-errors --show-bin-path)/rootstock-red"
# Captured first so that a failing nm stops the script instead of reading as "no match".
symbols="$(nm -gU "$BIN")"
# A stripped binary has no names to find, so a library that must be linked proves the list is usable.
if [[ "$symbols" != *RootstockCore* ]]; then
  echo "FAIL: no RootstockCore symbols in $BIN; cannot check for lab symbols" >&2
  exit 1
fi
if [[ "$symbols" == *RootstockLab* ]]; then
  echo "FAIL: lab symbols found in assess binary" >&2
  exit 1
fi
echo "OK: no lab global symbols detected in $BIN"
