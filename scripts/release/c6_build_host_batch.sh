#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
#
# Release gate day, check C6, on the Linux build host. Usage:
#   FREEZE_SHA=<frozen commit> STAMP=<stamp> SLOT=<job numbers> c6_build_host_batch.sh
# Every listed job of the one gate commit (branch throwaway/c6-gate-<stamp>) is judged in turn in
# a checkout of its own; the gate-day procedure gives each build-host slot its own list. Results
# land in HOME/c6-gate-<stamp>/results/, named as the gate's judge reads them, for every slot.
# A job's run-<job>.log starts with the host, CPU architecture and toolchain versions, then the harness.
# Exit 1 on a STOP; otherwise the worst harness exit across the list. The verdict is the judge's.
# C6_REPO replaces the clone URL; only the offline test sets it.
set -uo pipefail
: "${FREEZE_SHA:?set FREEZE_SHA}" "${STAMP:?set STAMP}" "${SLOT:?set SLOT}"
repo=${C6_REPO:-https://github.com/MikkoParkkola/mcp-gateway.git}
base=$HOME/c6-gate-$STAMP
worst=0
export RUSTFLAGS=--cap-lints=warn CARGO_TERM_COLOR=never
for b in $SLOT; do
  src=$base/src-$b; out=$base/results/gate-s$b-a1; log=$base/run-$b.log
  if [ -e "$src" ] || [ -e "$out" ]; then echo "STOP: $src or $out exists; every attempt gets a fresh directory" >&2; exit 1; fi
  # The harness runs git clean in its checkout after every row, so the results and the log
  # stay beside it, outside the clean.
  { mkdir -p "$base/results" && git clone -q "$repo" "$src" && cd "$src" &&
    git fetch -q origin "throwaway/c6-gate-$STAMP" && git switch -q -c "throwaway/mutants-gate-$STAMP" FETCH_HEAD; } ||
    { echo "STOP: job $b could not be checked out" >&2; exit 1; }
  [ "$(git rev-parse HEAD^)" = "$FREEZE_SHA" ] || { echo "STOP: the gate commit does not sit on FREEZE_SHA" >&2; exit 1; }
  # The toolchain is the one the commit's own mutants.yml gives CI: exactly one distinct pin, no default.
  pin=$(sed -n 's/^[[:space:]]*toolchain:[[:space:]]*\([^[:space:]#]*\).*/\1/p' .github/workflows/mutants.yml 2>/dev/null | sort -u)
  [ -n "$pin" ] && [ "$(printf '%s\n' "$pin" | wc -l)" -eq 1 ] ||
    { echo "STOP: mutants.yml must pin exactly one toolchain; found: ${pin:-none}" | tr '\n' ' ' >&2; echo >&2; exit 1; }
  export RUSTUP_TOOLCHAIN=$pin
  rustup toolchain install "$pin" --profile minimal --no-self-update > /dev/null || { echo "STOP: cannot install Rust $pin" >&2; exit 1; }
  case "$(rustc -V)" in "rustc $pin "*) ;; *) echo "STOP: rustc is $(rustc -V), not $pin" >&2; exit 1 ;; esac
  echo "job $b start $(date -u +%FT%TZ) batch_sha $(git rev-parse HEAD)" | tee "$log"
  { echo "host $(hostname) arch $(uname -m) cores $(nproc)"; rustc -V; cargo -V; } 2>&1 | tee -a "$log"
  # The harness comes from the release line, as the workflow takes it, never from the tree under test.
  harness=$base/harness-$b
  { git fetch -q origin docs/ranking-1-release-line && mkdir -p "$harness" &&
    git show FETCH_HEAD:scripts/ci/mutants/run_mutants.py > "$harness/run_mutants.py" &&
    git show FETCH_HEAD:scripts/ci/mutants/gate_batch.py > "$harness/gate_batch.py"; } ||
    { echo "STOP: the release line's harness could not be read" >&2; exit 1; }
  # plan reads the gate's name from GITHUB_REF; one run id for every slot, since they are one run to the judge.
  GITHUB_REF="refs/heads/throwaway/mutants-gate-$STAMP" GITHUB_RUN_ID="$STAMP" RUNNER_NAME="build-host-$b" \
    python3 "$harness/gate_batch.py" run --shard "$b" --out "$out" 2>&1 | tee -a "$log"
  rc=${PIPESTATUS[0]}
  echo "job $b end $(date -u +%FT%TZ) exit $rc" | tee -a "$log"
  echo "job $b exit $rc" >> "$base/exits.txt"
  [ "$rc" -le "$worst" ] || worst=$rc
done
exit "$worst"
