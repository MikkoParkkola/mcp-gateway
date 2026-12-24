#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# Proof branch only, never merged. Builds the gateway binary and the two rows'
# test binaries, then runs each row as its own binary from a shell holding no
# descriptor above 2, so the rows see only what they plant. $1 is `red` (each
# row must fail, panicking in its own file, not in the skip or home checks)
# or `green` (each row must pass).
set -euo pipefail
side="$1"
ROW=preview_sandbox::linux::status_rows::r26i_an_inherited_descriptor_is_closed_before_the_first_check
INT=inherited_descriptors_are_closed_and_the_preview_runs
export MCP_GATEWAY_TEST_HOME_DIR="$(mktemp -d)"
# The private-home check wants these unset (the runner sets XDG_CONFIG_HOME).
unset XDG_CONFIG_HOME MCP_GATEWAY_CONFIG_DIR
cargo build --all-features --bin mcp-gateway
export PREVIEW_SANDBOX_GATEWAY_BIN="$PWD/target/debug/mcp-gateway"

# The test binary cargo builds for these arguments.
test_exe() {
  cargo test --all-features "$@" --no-run --message-format=json \
    | jq -r 'select(.reason == "compiler-artifact" and .profile.test == true and .executable != null) | .executable'
}
lib="$(test_exe --lib)"
int="$(test_exe --test preview_sandbox_inherited_fd)"
echo "lib tests: $lib"
echo "integration tests: $int"

# Run test $1 of binary $2 into log $3, every descriptor above 2 closed first
# (bash's own script descriptor, 255, is close-on-exec already).
run() {
  (
    for entry in /proc/"$BASHPID"/fd/*; do
      n="${entry##*/}"
      if [ "$n" -gt 2 ] && [ "$n" != 255 ]; then eval "exec $n>&-"; fi
    done
    exec "$2" --exact "$1"
  ) > "$3" 2>&1 || true
  cat "$3"
}
run "$ROW" "$lib" "$RUNNER_TEMP/$side-lib.log"
run "$INT" "$int" "$RUNNER_TEMP/$side-int.log"

if [ "$side" = red ]; then
  test "$(grep -cxF "test $ROW ... FAILED" "$RUNNER_TEMP/red-lib.log")" = 1
  test "$(grep -cxF "test $INT ... FAILED" "$RUNNER_TEMP/red-int.log")" = 1
  grep -q "panicked at src/preview_sandbox/linux/status_rows.rs" "$RUNNER_TEMP/red-lib.log"
  grep -q "panicked at tests/preview_sandbox_inherited_fd.rs" "$RUNNER_TEMP/red-int.log"
  echo "red: both rows failed in their own assertions"
else
  test "$(grep -cxF "test $ROW ... ok" "$RUNNER_TEMP/green-lib.log")" = 1
  test "$(grep -cxF "test $INT ... ok" "$RUNNER_TEMP/green-int.log")" = 1
  echo "green: both rows passed"
fi
