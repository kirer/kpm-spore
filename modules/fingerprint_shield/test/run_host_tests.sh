#!/bin/sh
set -eu

ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
OUT_DIR="$ROOT/build/fingerprint_shield-host-tests"
mkdir -p "$OUT_DIR"

/usr/bin/cc -std=c99 -Wall -Wextra -Werror \
  -DFPS_HOST_TEST \
  "$ROOT/modules/fingerprint_shield/config.c" \
  "$ROOT/modules/fingerprint_shield/targets.c" \
  "$ROOT/modules/fingerprint_shield/test/host_tests.c" \
  -o "$OUT_DIR/host_tests"

"$OUT_DIR/host_tests"
