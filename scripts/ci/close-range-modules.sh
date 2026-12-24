#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# Proof branch only, never merged. Runs every test module the Linux
# inherited-descriptor change touches, whole, on this exact head: each lib
# test part that holds one is built alone and its binary run with the
# module's prefix, and the two integration binaries run whole. Binaries run
# from a shell holding no descriptor above 2 (cargo's jobserver pipe would
# otherwise reach them), with the sandbox required, so a skip fails.
set -euo pipefail
export MCP_GATEWAY_TEST_HOME_DIR="$(mktemp -d)"
unset XDG_CONFIG_HOME MCP_GATEWAY_CONFIG_DIR
export PREVIEW_SANDBOX_REQUIRED=1
cargo build --all-features --bin mcp-gateway
export PREVIEW_SANDBOX_GATEWAY_BIN="$PWD/target/debug/mcp-gateway"

# The test binary cargo builds for these arguments.
test_exe() {
  cargo test --all-features "$@" --no-run --message-format=json \
    | jq -r 'select(.reason == "compiler-artifact" and .profile.test == true and .executable != null) | .executable'
}

# Run binary $1 with filter arguments $3.. into log $2, every descriptor
# above 2 closed first; fail unless it passed and ran at least one test.
run() {
  local exe="$1" log="$2"
  shift 2
  (
    for entry in /proc/"$BASHPID"/fd/*; do
      n="${entry##*/}"
      if [ "$n" -gt 2 ] && [ "$n" != 255 ]; then eval "exec $n>&-"; fi
    done
    exec "$exe" "$@"
  ) > "$log" 2>&1 && status=0 || status=$?
  cat "$log"
  result="$(grep -E '^test result: ' "$log" | tail -1)"
  echo "RESULT $log: $result"
  [ "$status" = 0 ] && grep -qE '^test result: ok\. [1-9][0-9]* passed; 0 failed' "$log"
}

for row in "1 preview_sandbox::helper_args" "3 unsafe_allowlist_tests" "4 preview_sandbox::linux::"; do
  part="${row%% *}"
  filter="${row#* }"
  exe="$(MCP_GATEWAY_TEST_PART="$part" test_exe --lib)"
  MCP_GATEWAY_TEST_PART="$part" run "$exe" "$RUNNER_TEMP/part$part.log" "$filter"
done
for target in preview_sandbox_inherited_fd private_home_rule; do
  run "$(test_exe --test "$target")" "$RUNNER_TEMP/$target.log"
done
echo "every touched module passed"
