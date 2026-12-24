#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# pre-push checks — public hygiene and the cheap release-line gates CI enforces, with no cargo step and no change
# to the commit. scripts/dev/pre-push.sh runs this first, then its cargo steps; run it on its own before a push
# without a local build. PREPUSH_KEEP_GOING=1 names every failing step instead of stopping at the first.
set -euo pipefail

# Every step names itself; any non-zero exit says which step stopped the push,
# whatever printed last (a red gate must never read as green).
current_step="setup"
step() {
  current_step="$1"
  echo "[pre-push] $1"
}
trap 'rc=$?; if [[ $rc -ne 0 ]]; then echo "FAIL: pre-push stopped at step: ${current_step} (exit ${rc})" >&2; fi' EXIT

REPO_ROOT="$(git rev-parse --show-toplevel)"
cd "$REPO_ROOT"

if [[ -f Cargo.toml ]]; then
  # The cheap gates CI enforces, against the point this branch left the
  # release line. Each prints its own message and stops the push.
  # They run first: each takes seconds, and the hygiene scan below takes minutes.
  step "merge-base"
  base="$(git merge-base HEAD origin/docs/ranking-1-release-line)" || {
    echo "FAIL: no merge-base with origin/docs/ranking-1-release-line; run: git fetch origin docs/ranking-1-release-line"
    exit 1
  }
  # PREPUSH_KEEP_GOING=1: run every cheap step below and name each one that fails,
  # instead of stopping at the first; the default is unchanged (stop at the first failure).
  # merge-base above and gate environment stay stop-first: every later step needs them.
  cheap_failed=()
  cheap() {
    local name="$1"; shift
    step "$name"
    if [[ "${PREPUSH_KEEP_GOING:-0}" == "1" ]]; then
      # Not `"$@" || ...`: bash ignores set -e inside a function called from a `||` list, so a
      # failing command mid-step would be lost. A subshell outside any condition keeps set -e.
      # So in this mode a step cannot set variables for later steps; keep them stateless.
      local rc=0
      set +e
      ( set -e; "$@" )
      rc=$?
      set -e
      (( rc == 0 )) || { echo "FAIL: $name (keep-going: continuing)"; cheap_failed+=("$name"); }
    else
      "$@"
    fi
  }
  changelog_step() {
    python3 scripts/release/changelog_fragments.py check --base "$base" --head HEAD
  }
  file_size_step() {
    python3 scripts/dev/check-file-size.py --base "$base"
  }
  inventory_step() {
    "$GATE_PY" scripts/release/check_inventory_rows.py "$base" HEAD
  }
  timing_step() {
    "$GATE_PY" scripts/dev/check-timing-asserts.py --base "$base"
  }
  # One line per obligation: show them all only when one is unresolved.
  c6_step() {
    local c6
    c6="$(python3 scripts/release/c6_resolve.py --tree HEAD)" || { printf '%s\n' "$c6"; return 1; }
    printf '%s\n' "${c6##*$'\n'}"
  }
  scope_step() {
    python3 scripts/release/check_scope_acceptance.py --check
  }
  # This branch's own commits. With no argument the script falls back to the
  # upstream, else origin/main, which is far behind the release line.
  commit_hygiene_step() {
    scripts/dev/check-commit-message-hygiene.sh "$base..HEAD"
  }
  public_hygiene_step() {
    scripts/dev/check-public-repo-hygiene.sh --base "$base"
  }
  # The CI-check scanner's own drift tests first (CI runs them too;
  # the runner's 22.5 s suite runs in CI only), then CI's cargo-free
  # PR-workflow checks, before any cargo step.
  ci_selftest_step() {
    python3 -c 'import yaml' 2>/dev/null || { echo "PyYAML is missing: pip install --user pyyaml (CI pins 6.0.2); pre-push installs nothing"; return 1; }
    python3 scripts/dev/test_prepush_ci_checks.py
  }
  ci_scripts_step() {
    bash scripts/dev/prepush_ci_step.sh "$base"
  }

  # changelog.yml skips this repository's throwaway/ branches (red-first and
  # mutant probes), so the hook does too.
  if [[ "$(git rev-parse --abbrev-ref HEAD)" != throwaway/* ]]; then
    cheap "changelog fragment" changelog_step
  fi
  cheap "file size" file_size_step
  # The gates that read Rust items run on their own pinned environment
  # (tree-sitter, hash-locked). The hook installs nothing: an environment
  # that is missing or out of date stops the push with the command to run.
  step "gate environment"
  GATE_PY="$(scripts/dev/gate-env-python.sh)"
  # The CI-check runner below replays the gates on it too, in scratch clones.
  export GATE_PY
  cheap "inventory rows" inventory_step
  cheap "timing asserts" timing_step
  cheap "C6 obligations" c6_step
  cheap "scope acceptance" scope_step
  cheap "commit message hygiene" commit_hygiene_step
  cheap "public repo hygiene" public_hygiene_step
  cheap "CI-check gate self-tests" ci_selftest_step
  cheap "CI script checks" ci_scripts_step
  if (( ${#cheap_failed[@]} )); then
    echo "FAIL: cheap steps failed (keep-going): ${cheap_failed[*]}"
    # The EXIT trap names the stopping step last; name the first real one that failed.
    current_step="${cheap_failed[0]}"
    exit 1
  fi
fi
