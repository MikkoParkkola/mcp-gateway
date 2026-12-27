#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# lib-parts.sh export PARTS DEST: build the lib test binary for each part in PARTS (one, or a comma list for the
# grouped rollback legs) and write DEST/pK/lib-tests-pK and DEST/pK/list.txt (its unfiltered --list) for each.
#
# lib-parts.sh cov PLAN PART: run one coverage part (scripts/ci/coverage_shards.py run PLAN PART). A lib part, lib-K,
# runs with its test part set and under the memory gate (scripts/ci/compile-cgroup.sh), then its lib test executable
# is moved to deps/pK/mcp_gateway-HASH so the merge keeps each part's executable apart. Any other part runs with
# the part variable removed, without the gate or the move. A failed run keeps its status and moves nothing.
#
# lib-parts.sh run [CARGO_FLAGS...] -- [TEST_ARGS...]: run the test suite of the crate in the current directory the
# way `cargo test CARGO_FLAGS -- TEST_ARGS` would, with the lib test binary one part at a time: parts 1..N (N from
# that crate's build script), then every other test target, then the doctests, each with --no-fail-fast. Every phase
# runs even after one fails; the exit status is 1 when any failed. The packaged suite runs it from the unpacked crate,
# release verify from the checkout.
#
# lib-parts.sh clippy [CARGO_FLAGS...] -- [CLIPPY_ARGS...]: lint what `cargo clippy CARGO_FLAGS --all-targets` would, in
# the crate in the current directory, without the lib test target's whole compile: the lib test target one part at a
# time (parts 1..N), then every other target at part 0 (no test module), then the lib and binaries with the part
# unset, so production code keeps the lints tp_partial allows. The command is ${CARGO:-cargo}. Target and profile
# selectors in CARGO_FLAGS are refused. Every phase runs even after one fails; the exit status is 1 when any failed.
#
# lib-parts.sh clippy-floor [CARGO_FLAGS...] -- [CLIPPY_ARGS...]: clippy's last two phases only (part 0, then unset).
# Only part 0 (every target) compiles the #[cfg(test)] modules that no #[cfg(tpK)] gates; the unset phase is the
# production lib and binaries only. The mode serves a lint self-test whose plants sit outside every part; the full
# lint is still `clippy`.
#
# The one place MCP_GATEWAY_TEST_PART is set: only as a prefix on the command that compiles part K, never exported
# to the caller (workflow lines may not name it; scripts/release/test_grep_no_test_hook.py), and removed from the
# other targets' and the doctests' calls even when the caller set it. Every part is checked against 1..N, N read from
# the build script, before anything builds. A part whose binary lists no test fails.
set -euo pipefail

usage() {
  echo "usage: $0 export PARTS DEST | cov PLAN PART | run [CARGO_FLAGS...] -- [TEST_ARGS...] | clippy|clippy-floor [CARGO_FLAGS...] -- [CLIPPY_ARGS...] | count" >&2
  exit 2
}
root="$(cd "$(dirname "$0")/../.." && pwd)"

# N from a build script (the checkout's by default), the one place it is declared. Refuses a script with no N and N=0.
part_count() {
  local file="${1:-$root/scripts/dev/test-parts-build.rs}" n
  n="$(sed -nE 's/.*const[[:space:]]+N[[:space:]]*:[[:space:]]*u32[[:space:]]*=[[:space:]]*([0-9]+)[[:space:]]*;.*/\1/p' \
    "$file" 2>/dev/null || true)"
  if [ -z "$n" ]; then
    echo "::error::lib-parts: the build script declares no const N: u32" >&2
    return 1
  fi
  if [ "$n" -lt 1 ]; then
    echo "::error::lib-parts: the build script declares N=$n; a lib test split needs at least one part" >&2
    return 1
  fi
  echo "$n"
}

mode="${1:-}"
# lib-parts.sh count: print N for the crate in the current directory, read and checked as every mode reads it.
if [ "$mode" = count ] && [ $# -eq 1 ]; then
  part_count ./scripts/dev/test-parts-build.rs
  exit
fi
if [ "$mode" = run ] && [ -z "${MCP_GATEWAY_TEST_HOME_DIR:-}" ]; then
  # Tests that resolve the gateway home in-process refuse to run without a private one: run the whole suite once
  # more inside a home of its own (the shards' implementation, removed afterwards). A home the caller set is kept.
  exec python3 "$root/scripts/ci/shard_tests.py" with-home -- bash "$0" "$@"
fi
if [ "$mode" = run ]; then
  shift
  flags=()
  while [ $# -gt 0 ] && [ "$1" != -- ]; do
    flags+=("$1")
    shift
  done
  [ $# -gt 0 ] || usage
  shift
  # The `${a[@]+...}` form keeps an empty array legal under `set -u` on every bash this runs on.
  n="$(part_count ./scripts/dev/test-parts-build.rs)"
  status=0
  for k in $(seq 1 "$n"); do
    MCP_GATEWAY_TEST_PART="$k" cargo test ${flags[@]+"${flags[@]}"} --no-fail-fast --lib -- ${@+"$@"} || status=1
  done
  env -u MCP_GATEWAY_TEST_PART cargo test ${flags[@]+"${flags[@]}"} --no-fail-fast --bins --test '*' --examples \
    -- ${@+"$@"} || status=1
  env -u MCP_GATEWAY_TEST_PART cargo test ${flags[@]+"${flags[@]}"} --no-fail-fast --doc -- ${@+"$@"} || status=1
  exit "$status"
fi

# Throwaway branch only, never merged. lib-parts.sh clippy-lib [CARGO_FLAGS...] -- [CLIPPY_ARGS...]: the library alone,
# every test part, then the shared floor, then production with the part unset. No binary, test program or bench.
if [ "$mode" = clippy-lib ]; then
  shift
  flags=()
  while [ $# -gt 0 ] && [ "$1" != -- ]; do
    flags+=("$1")
    shift
  done
  [ $# -gt 0 ] || usage
  shift
  n="$(part_count ./scripts/dev/test-parts-build.rs)"
  status=0
  for k in $(seq 1 "$n") 0; do
    echo "lib-parts: clippy-lib part $k" >&2
    MCP_GATEWAY_TEST_PART="$k" cargo clippy ${flags[@]+"${flags[@]}"} --lib --profile test -- ${@+"$@"} || status=1
  done
  echo "lib-parts: clippy-lib production" >&2
  env -u MCP_GATEWAY_TEST_PART cargo clippy ${flags[@]+"${flags[@]}"} --lib -- ${@+"$@"} || status=1
  exit "$status"
fi

if [ "$mode" = clippy ] || [ "$mode" = clippy-floor ]; then
  shift
  flags=()
  while [ $# -gt 0 ] && [ "$1" != -- ]; do
    # The helper picks the targets and the profile: a caller's --all-targets would bring the whole lib test target
    # back into the unset phase, so every selector is refused before cargo runs.
    case "$1" in
      --all-targets | --lib | --bins | --bin | --bin=* | --tests | --test | --test=* | --benches | --bench | --bench=* | \
        --examples | --example | --example=* | --profile | --profile=* | --release | -r)
        echo "::error::lib-parts: clippy picks the targets and the profile itself; '$1' is refused" >&2
        exit 2
        ;;
    esac
    flags+=("$1")
    shift
  done
  [ $# -gt 0 ] || usage
  shift
  cargo="${CARGO:-cargo}"
  n="$(part_count ./scripts/dev/test-parts-build.rs)"
  # Each phase's peak, for the log only: GNU time's maximum resident set of the largest process in the phase (it names
  # none), the quantity the clippy memory baseline recorded. It goes to stderr (a caller may parse stdout
  # as JSON) and never changes a phase's status. Without GNU time (macOS, Windows) nothing is added.
  # GNU time is the `time` program first on PATH that answers `-V` (BSD time does not).
  gnu_time="$(type -P time 2>/dev/null || true)"
  if [ -z "$gnu_time" ] || ! "$gnu_time" -V >/dev/null 2>&1; then
    gnu_time=""
  fi
  phase() {
    local label="$1" rc=0 report rss
    shift
    if [ -z "$gnu_time" ]; then
      "$@"
      return
    fi
    # No report file, no measurement: the phase still runs, untimed, with its own status.
    if ! report="$(mktemp 2>/dev/null)"; then
      "$@"
      return
    fi
    "$gnu_time" -v -o "$report" "$@" || rc=$?
    rss="$(sed -nE 's/.*Maximum resident set size \(kbytes\): *([0-9]+).*/\1/p' "$report" 2>/dev/null || true)"
    rm -f "$report"
    echo "lib-parts: clippy phase $label max_rss_kb=${rss:-unknown} rc=$rc" >&2
    return "$rc"
  }
  status=0
  # BSD seq counts down from 1 to 0, so the floor skips the loop instead of setting n=0.
  [ "$mode" = clippy-floor ] || for k in $(seq 1 "$n"); do
    phase "$k" env MCP_GATEWAY_TEST_PART="$k" "$cargo" clippy ${flags[@]+"${flags[@]}"} --lib --profile test -- \
      ${@+"$@"} || status=1
  done
  # Part 0 compiles no test module: the lib test target at its shared floor, and every other target. --all-targets
  # keeps cargo's skip of a target whose required-features are off, which named globs would make an error.
  phase 0 env MCP_GATEWAY_TEST_PART=0 "$cargo" clippy ${flags[@]+"${flags[@]}"} --all-targets -- ${@+"$@"} || status=1
  # The production code with the part unset, so tp_partial's allowances never reach it.
  phase unset env -u MCP_GATEWAY_TEST_PART "$cargo" clippy ${flags[@]+"${flags[@]}"} --lib --bins -- ${@+"$@"} \
    || status=1
  exit "$status"
fi

if { [ "$mode" != export ] && [ "$mode" != cov ]; } || [ $# -ne 3 ]; then
  usage
fi

# Both modes check a part number the same way, before anything builds: digits with no leading zero, and 1..N. The
# length check keeps a huge number out of the arithmetic comparison.
check_part() {
  local k="$1" n="$2"
  if ! [[ "$k" =~ ^[1-9][0-9]*$ ]] || [ "${#k}" -gt "${#n}" ] || [ "$k" -gt "$n" ]; then
    echo "::error::lib-parts: part '$k' is outside 1..$n" >&2
    return 1
  fi
}

if [ "$mode" = cov ]; then
  plan="$2"
  part="$3"
  deps=target/llvm-cov-target/debug/deps
  if [[ "$part" = lib-* ]]; then
    k="${part#lib-}"
    n="$(part_count)"
    check_part "$k" "$n"
  fi
  # cargo llvm-cov clean leaves these folders; a restored cache would put an earlier run's part executable
  # into this run's bundle. Match the whole directory name so p256 crate artifacts survive.
  for directory in "$deps"/p[0-9]*/; do
    name="${directory%/}"
    name="${name##*/}"
    if [[ -d "$directory" && "$name" =~ ^p[0-9]+$ ]]; then
      rm -rf -- "$directory"
    fi
  done
  if [[ "$part" = lib-* ]]; then
    mkdir -p "$deps"
    # mktemp creates the marker now, so its mtime is this run's start.
    marker="$(mktemp "$deps/.coverage-start.XXXXXX")"
    trap 'rm -f "$marker"' EXIT
    MCP_GATEWAY_TEST_PART="$k" "$root/scripts/ci/compile-cgroup.sh" \
      python3 "$root/scripts/ci/coverage_shards.py" run "$plan" "$part"
    # The one lib test executable this run built: an executable mcp_gateway-HASH with no extension. A binary already
    # in a per-part subdirectory, or older than this run's marker, is never a candidate even in a reused target dir.
    executables=()
    while IFS= read -r -d '' executable; do
      executables+=("$executable")
    done < <(find "$deps" -maxdepth 1 -type f -perm -u+x -newer "$marker" \
      -name 'mcp_gateway-*' ! -name '*.*' -print0)
    if [ "${#executables[@]}" -ne 1 ]; then
      hint=""
      # In a reused target dir cargo may not relink an unchanged binary, so it stays older than the marker.
      if [ "${#executables[@]}" -eq 0 ]; then
        hint=" (only executables newer than this run's start count; delete stale $deps/mcp_gateway-* and rerun)"
      fi
      echo "::error::lib-parts: expected one lib test executable, found ${#executables[@]}$hint" >&2
      exit 1
    fi
    # cargo llvm-cov report only reads executables named like cargo names them (mcp_gateway-HASH).
    # It searches deps recursively, so a per-part folder keeps the five executables apart.
    mkdir -p "$deps/p$k"
    mv "${executables[0]}" "$deps/p$k/"
  else
    env -u MCP_GATEWAY_TEST_PART python3 "$root/scripts/ci/coverage_shards.py" run "$plan" "$part"
  fi
  exit 0
fi

parts="$2"
dest="$3"
n="$(part_count)"
IFS=, read -r -a list <<< "$parts"
for k in "${list[@]}"; do
  check_part "$k" "$n"
done
for k in "${list[@]}"; do
  out="$dest/p$k"
  MCP_GATEWAY_TEST_PART="$k" python3 "$root/scripts/ci/shard_tests.py" export-lib "$out"
  mv "$out/lib-tests" "$out/lib-tests-p$k"
  "$out/lib-tests-p$k" --list > "$out/list.txt"
  if ! grep -q ': test$' "$out/list.txt"; then
    echo "::error::lib-parts: part $k's binary lists no test" >&2
    exit 1
  fi
  echo "lib-parts: part $k: $(grep -c ': test$' "$out/list.txt") tests"
done
