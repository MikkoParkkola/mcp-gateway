#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# Red proof for the install race rows (a draft that is never merged).
#
# run.sh KO PARTS PATHS [ROW...]: put the product files PATHS (a space list) as
# they are in commit KO, build the lib test parts PARTS (a comma list), put the
# files back, then run every row of those parts on its own. Each ROW named must
# fail and every other row must pass; the exit status is 1 when any row did
# not, or ran for five minutes. KO = HEAD with no ROW is the green run on the
# code as it is, each row twenty times.
set -uo pipefail

ko="$1"
parts="$2"
paths="$3"
shift 3
out="$RUNNER_TEMP/red-$ko"
rows=(
  1:capability::watcher::lock_tests::a_data_swap_after_an_installs_last_look_is_picked_up_by_the_watcher
  1:capability::watcher::lock_tests::a_data_swap_reloads
  3:gateway::ui::decisions::tests::accept_sweep::an_accept_turns_off_what_a_reload_past_its_last_look_swaps_in
  3:gateway::ui::decisions::tests::accept_sweep::no_other_writer_gets_the_lock_file_until_the_accepts_reload_is_done
  3:gateway::ui::decisions::tests::accept_sweep::a_discarded_reload_leaves_the_replaced_version_unserved
  3:gateway::ui::decisions::tests::accept_sweep::an_accepts_answer_is_remembered_before_its_item_leaves_the_list
)
tries=1
[ "$ko" != HEAD ] || tries=20

# shellcheck disable=SC2086 # PATHS is a space list on purpose
git checkout "$ko" -- $paths
# shellcheck disable=SC2086
git diff HEAD -- $paths
built=0
scripts/ci/lib-parts.sh export "$parts" "$out" || built=1
# shellcheck disable=SC2086
git checkout HEAD -- $paths
if [ "$built" -ne 0 ]; then
  echo "::error::the lib test parts did not build for $ko"
  exit 1
fi

status=0
for entry in "${rows[@]}"; do
  part="${entry%%:*}"
  row="${entry#*:}"
  bin="$out/p$part/lib-tests-p$part"
  [ -x "$bin" ] || continue
  if ! grep -qx "$row: test" "$out/p$part/list.txt"; then
    echo "::error::$row is not in part $part"
    status=1
    continue
  fi
  want=ok
  for name in "$@"; do
    if [ "${row##*::}" = "$name" ]; then
      want=FAILED
    fi
  done
  as_wanted=0
  for _ in $(seq "$tries"); do
    timeout 300 "$bin" --exact "$row" --quiet >"$out/row.log" 2>&1
    case $? in
      0) got=ok ;;
      124) got=HUNG ;; # A hang is no red: a row must end by itself.
      *) got=FAILED ;;
    esac
    if [ "$got" = "$want" ]; then
      as_wanted=$((as_wanted + 1))
    else
      status=1
      echo "::error::$got (wanted $want) ${row##*::}"
      tail -20 "$out/row.log"
    fi
    if [ "$got" = FAILED ]; then
      # Why it failed: a row must be red for its own reason.
      grep -A 3 "panicked at" "$out/row.log" | cut -c 1-600
    fi
  done
  echo "result $ko: $want $as_wanted of $tries: ${row##*::}"
done
exit "$status"
