#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# Throwaway: allocations and instructions of one tools/call, for each commit
# named as an argument. The harness file of this checkout goes over each one,
# so all of them are counted by the same code.
set -euo pipefail
harness=src/gateway/server/tests/per_call_timing.rs
row=gateway::server::signing_allocation_tests::per_call_timing::per_call_counts
out="${RUNNER_TEMP:?}/counts"
mkdir -p "$out"
head="$(git rev-parse HEAD)"
export CARGO_PROFILE_RELEASE_STRIP=none CARGO_PROFILE_RELEASE_DEBUG=line-tables-only

total() { sed -n 's/^summary: *\([0-9]*\).*/\1/p' "$1"; }

for commit in "$@"; do
  echo "== $(git log -1 --format='%h %s' "$commit")"
  git checkout -q "$commit" -- src
  git checkout -q "$head" -- "$harness"
  MCP_GATEWAY_TEST_PART=5 cargo test --release --lib --no-run --message-format=json > "$out/build.json"
  binary="$(grep -o '"executable":"[^"]*mcp_gateway-[^"]*"' "$out/build.json" | tail -n 1 | cut -d '"' -f 4)"
  test -x "$binary"
  for round in 1 2 3; do
    PER_CALL_COUNTS=1000 "$binary" --ignored --exact "$row" --nocapture --test-threads=1 | grep '^PER_CALL_COUNTS'
    for calls in 100 1100; do
      PER_CALL_COUNTS=$calls valgrind --tool=callgrind --callgrind-out-file="$out/$calls" \
        "$binary" --ignored --exact "$row" --nocapture --test-threads=1 > "$out/log" 2>&1 || { tail -n 40 "$out/log"; exit 1; }
      grep -q '^PER_CALL_COUNTS' "$out/log"
    done
    echo "INSTRUCTIONS round=$round per_call=$((($(total "$out/1100") - $(total "$out/100")) / 1000))"
  done
  echo "-- SHA-256 share, 1100 calls and 100 calls"
  for calls in 1100 100; do
    callgrind_annotate --threshold=100 "$out/$calls" 2> /dev/null | grep -iE 'sha2|sha256' | head -n 4 || true
  done
done
