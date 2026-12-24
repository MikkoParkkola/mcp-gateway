#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# Red proof for the accept-sweep rows (a draft that is never merged).
#
# run.sh KO PATHS [ROW...]: put the product files PATHS (a space list) as they
# are in commit KO, build the lib test part holding the rows, put the files
# back, then run every accept-sweep row on its own. Each ROW named must fail
# and every other row must pass; the exit status is 1 when any row did not.
# KO = HEAD with no ROW is the green run on the code as it is.
set -uo pipefail

ko="$1"
paths="$2"
shift 2
module="gateway::ui::decisions::tests::accept_sweep::"
out="$RUNNER_TEMP/red-$ko"

# shellcheck disable=SC2086 # PATHS is a space list on purpose
git checkout "$ko" -- $paths
# shellcheck disable=SC2086
git diff --stat HEAD -- $paths
built=0
scripts/ci/lib-parts.sh export 3 "$out" || built=1
# shellcheck disable=SC2086
git checkout HEAD -- $paths
if [ "$built" -ne 0 ]; then
  echo "::error::the lib test part did not build for $ko"
  exit 1
fi

bin="$out/p3/lib-tests-p3"
rows="$("$bin" --list 2>/dev/null | sed -n "s/^\(${module}[a-z_0-9]*\): test$/\1/p")"
if [ -z "$rows" ]; then
  echo "::error::no accept-sweep row in the part's list"
  exit 1
fi

status=0
red=0
green=0
for row in $rows; do
  want=ok
  for name in "$@"; do
    if [ "$row" = "${module}${name}" ]; then
      want=FAILED
    fi
  done
  if "$bin" --exact "$row" --quiet >"$out/row.log" 2>&1; then
    got=ok
    green=$((green + 1))
  else
    got=FAILED
    red=$((red + 1))
  fi
  echo "$got (wanted $want) ${row#"$module"}"
  if [ "$got" != "$want" ]; then
    status=1
    tail -20 "$out/row.log"
  fi
done
echo "summary $ko: $red failed, $green passed"
exit "$status"
