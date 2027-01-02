#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# Throwaway: one task of the deny list proof.
# Usage: deny_proof.sh planted|tests|lint|count-NAME
set -euo pipefail
base=1f8f7c3f067f2c15f9e9934d93e625b00826afc6
change=49db9f6f3c823662f2e5891d56b656f985a56b76
file=src/security/tool_spelling.rs
part4="$RUNNER_TEMP/bin/p4/lib-tests-p4"

# One planted error: the edit must land, and all three comparisons must fail.
plant() {
  git checkout -q "$change" -- "$file"
  sed -i "s/$1/$2/" "$file"
  git diff "$change" -- "$file" | grep '^[+-] '
  rm -rf "$RUNNER_TEMP/bin"
  scripts/ci/lib-parts.sh export 4 "$RUNNER_TEMP/bin"
  local log="$RUNNER_TEMP/planted.log"
  if "$part4" tool_spelling::reference_tests > "$log" 2>&1; then
    echo "the planted error passed" && exit 1
  fi
  grep -A4 -E '^test |panicked' "$log"
  grep -F '0 passed; 3 failed' "$log"
}

# Only the change itself is proved, whatever else this throwaway branch holds.
case "$1" in
  planted | tests | lint) git checkout -q "$change" -- src ;;
esac

case "$1" in
  planted)
    plant '!b.eq_ignore_ascii_case(&wanted)' 'b != wanted'
    plant 'let first = name.bytes().find(.*;' 'let first = name.bytes().next();'
    ;;
  tests)
    sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0
    scripts/ci/lib-parts.sh export 4 "$RUNNER_TEMP/bin"
    python3 scripts/ci/shard_tests.py with-home -- "$part4" 2>&1 | tee "$RUNNER_TEMP/tests.log"
    test "$(grep -cE '^test security::tool_spelling::reference_tests::.* ok$' "$RUNNER_TEMP/tests.log")" = 3
    ;;
  lint)
    rustup component add clippy rustfmt
    cargo fmt --all --check
    scripts/ci/lib-parts.sh clippy --all-features -- -D warnings
    ;;
  count-*)
    name="${1#count-}"
    sudo apt-get update -q
    sudo apt-get install -y -q valgrind
    commit="$base"
    case "$name" in
      base) ;;
      first-letter) commit="$change" ;;
      mi-base) export ALLOCATOR=mimalloc ;;
      mi-outer | mi-both) export ALLOCATOR=mimalloc PATCH="layers-${name#mi-}.patch" ;;
      *) echo "unknown count $name" && exit 1 ;;
    esac
    bash scripts/perf/count_calls.sh "$commit" "$RUNNER_TEMP/raw/$name"
    ;;
  *) echo "unknown task $1" && exit 1 ;;
esac
