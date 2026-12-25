#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# Three quick source checks CI turns red for, before a push: scripts/dev/prepush-quick-checks.sh <commit> <base>
# Run it in a clean checkout of <commit>. Exit 1: a finding. Exit 2: wrong arguments or checkout, nothing ran. Exit 0:
# no finding; a checker that could not run only prints a warning. It runs
# this tree's own checkers, so the pre-push hook calls it only when the push leaves scripts/dev as it has landed.
set -uo pipefail
export PYTHONDONTWRITEBYTECODE=1 GIT_NO_LAZY_FETCH=1

refuse() { echo "FAIL: quick source checks: $1" >&2; exit 2; }
[[ $# -eq 2 ]] || refuse "usage: scripts/dev/prepush-quick-checks.sh <commit> <base>"
root="$(git rev-parse --show-toplevel)" && cd "$root" || refuse "not in a git work tree"
commit="$(git rev-parse -q --verify "$1^{commit}")" || refuse "$1 is not a commit here"
[[ "$commit" == "$(git rev-parse HEAD)" ]] || refuse "$1 is not the commit checked out in $root"
fork="$(git merge-base "$2" "$commit")" || refuse "no merge-base of $1 with $2; fetch the base"

red=0
check() {  # name, fix (empty when the checker prints its own), command...
  echo "[quick] $1"
  local out rc=0
  out="$("${@:3}" 2>&1)" || rc=$?
  [[ -z "$out" ]] || printf '%s\n' "$out"
  # A crash is no finding, nor is a size list the base lacks (findings print before that line).
  if (( rc == 1 )) && [[ "$out" != "FAIL cannot read the baseline"* ]] && ! grep -qE '^(Traceback |[A-Za-z]+Error: )' <<<"$out"; then
    red=1
    echo "FAIL: $1${2:+: $2}"
  elif (( rc )); then
    echo "WARN: $1 could not run; CI judges it"
  fi
  (( rc == 0 )) || echo "  rerun: ${*:3}"
}
check "file size" "split the file named above; the ceiling is 800 lines and a listed file may not grow" \
  python3 scripts/dev/check-file-size.py --base "$fork"
check "test wall-clock limits" "" python3 scripts/dev/check_test_wallclock.py --base "$fork"
check "doc backticks" "" python3 scripts/dev/check-doc-backticks.py --base "$fork"
exit "$red"
