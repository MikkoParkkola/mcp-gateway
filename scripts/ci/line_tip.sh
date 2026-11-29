#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
#
# line_tip.sh decide SHA RC [LS_REMOTE_OUTPUT]
# line_tip.sh --self-test
#
# The Coverage probe's settle job asks whether the commit it runs for is still the release line's tip.
# `decide` takes the commit, the exit status of the ls-remote that read the line's branch, and what it
# printed, and answers `grade` or `superseded <tip>`. It fails open: when the tip cannot be read (the
# lookup failed or printed nothing) the commit counts as the tip and is graded.

set -uo pipefail

decide() {
  # Red-stage stub: answers nothing yet.
  echo "stub"
}

self_test() {
  local failed=0 got
  check() {
    got="$(decide "$2" "$3" "$4")"
    if [ "$got" = "$5" ]; then
      echo "ok   $1"
    else
      echo "FAIL $1: got '$got', want '$5'"
      failed=1
    fi
  }
  local a=1111111111111111111111111111111111111111 b=2222222222222222222222222222222222222222
  local branch="refs/heads/docs/ranking-1-release-line"
  check "the tip itself grades" "$a" 0 "$a	$branch" "grade"
  check "a commit the line has moved past is superseded by the tip" "$a" 0 "$b	$branch" "superseded $b"
  check "a failed lookup grades (fail-open)" "$a" 2 "" "grade"
  check "a lookup that prints nothing grades (fail-open)" "$a" 0 "" "grade"
  return "$failed"
}

case "${1:-}" in
  --self-test) self_test ;;
  decide) shift; decide "$@" ;;
  *) echo "usage: $0 decide SHA RC [LS_REMOTE_OUTPUT] | --self-test" >&2; exit 2 ;;
esac
