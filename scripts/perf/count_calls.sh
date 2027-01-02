#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# Throwaway: the raw allocations and instructions of tiny tools/calls at one
# commit, into the folder OUT. It reads no result: compare_counts.py does, in
# a job of its own. The harness file of this checkout goes over the commit, so
# every commit is counted by the same code.
# Usage: count_calls.sh COMMIT OUT
set -euo pipefail
commit="$1" out="$2"
harness=src/gateway/server/tests/per_call_timing.rs
row=gateway::server::signing_allocation_tests::per_call_timing::per_call_counts
mkdir -p "$out"
export CARGO_PROFILE_RELEASE_STRIP=none CARGO_PROFILE_RELEASE_DEBUG=line-tables-only

git log -1 --format='%h %s' "$commit" | tee "$out/commit.txt"
git checkout -q "$commit" -- src
git checkout -q HEAD -- "$harness"
if [ -n "${PATCH:-}" ]; then
  git apply -v "scripts/perf/$PATCH"
  echo "with $PATCH" >> "$out/commit.txt"
fi
if [ "${ALLOCATOR:-system}" = mimalloc ]; then
  # The allocator of the shipped program, behind the same meter.
  meter=src/gateway/server/tests/alloc_meter.rs
  sed -i -E 's/\bSystem\.(alloc|alloc_zeroed|realloc|dealloc)\(/mimalloc::MiMalloc.\1(/' "$meter"
  test "$(grep -c 'mimalloc::MiMalloc\.' "$meter")" = 4
  echo "with mimalloc" >> "$out/commit.txt"
fi
MCP_GATEWAY_TEST_PART=5 cargo test --release --lib --no-run --message-format=json > "$out/build.json"
# `--lib` makes one executable, the library's test binary.
binary="$(jq -r 'select(.executable != null and .profile.test) | .executable' "$out/build.json" | tail -n 1)"
{
  rustc -vV
  cargo -V
  valgrind --version
  jq -c 'select(.executable != null and .profile.test) | {features, profile}' "$out/build.json"
} | tee "$out/toolchain.txt"
rm "$out/build.json"
echo "binary: $binary"
test -x "$binary"

run() {
  local log="$1" calls="$2"
  shift 2
  PER_CALL_COUNTS="$calls" "$@" "$binary" --ignored --exact "$row" --nocapture --test-threads=1 2>&1 | tee "$out/$log.log"
}
for round in 1 2 3; do
  run "plain-$round" 1000 env
done
for round in 1 2 3; do
  for calls in 100 1100; do
    run "callgrind-$round-$calls" "$calls" valgrind --tool=callgrind --callgrind-out-file="$out/callgrind-$round-$calls.out"
    grep -E '^(summary|totals):' "$out/callgrind-$round-$calls.out" || true
  done
done
