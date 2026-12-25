#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# Red proof for the To-do list rows (a draft that is never merged).
#
# run.sh KO PARTS PATHS [ROW...]: put the product files PATHS (a space list) as
# they are in commit KO, build the lib test parts PARTS (a comma list), put the
# files back, then run every added row of those parts on its own. Each ROW
# named must fail and every other row must pass; the exit status is 1 when any
# row did not, or ran for five minutes. KO = HEAD with no ROW is the green run on
# the code as it is; it also runs the held-list row a hundred times.
set -uo pipefail

ko="$1"
parts="$2"
paths="$3"
shift 3
out="$RUNNER_TEMP/red-$ko"
rows=(
  1:capability::verify_judge_tests::an_unlisted_malformed_file_is_a_finding_with_no_name
  1:capability::backend_rug_pull_locks_tests::a_misplaced_lock_on_disk_keeps_the_record
  1:capability::verify_misc_tests::an_unparseable_files_reason_is_logged_without_its_value
  3:gateway::ui::decisions::tests::changed::a_copy_of_an_accept_dropped_after_its_rename_writes_nothing
  3:gateway::ui::decisions::tests::changed::a_copy_sent_after_a_dropped_accept_finished_gets_its_answer
  3:gateway::ui::decisions::tests::accept_sweep::a_tick_from_before_an_accept_does_not_list_its_item_again
  3:gateway::ui::decisions::tests::accept_sweep::a_change_after_an_accept_is_still_listed
  3:gateway::ui::decisions::tests::accept_sweep::an_accepts_answer_is_remembered_before_its_item_leaves_the_list
  3:gateway::ui::decisions::tests::accept_sweep::a_retry_while_the_accepted_item_is_still_listed_gets_the_answer
  3:gateway::ui::decisions::tests::changed::unlisted_files_that_do_not_parse_are_each_listed_as_not_loadable
  3:gateway::ui::decisions::tests::changed::accepting_an_unlisted_file_that_does_not_parse_says_not_loadable
  4:gateway::server::startup_owner::startup_owner_tests::a_failed_attempt_is_logged_with_its_number_and_its_error
)

# shellcheck disable=SC2086 # PATHS is a space list on purpose
git checkout "$ko" -- $paths
# shellcheck disable=SC2086
git diff --stat HEAD -- $paths
built=0
scripts/ci/lib-parts.sh export "$parts" "$out" || built=1
# shellcheck disable=SC2086
git checkout HEAD -- $paths
if [ "$built" -ne 0 ]; then
  echo "::error::the lib test parts did not build for $ko"
  exit 1
fi

status=0
red=0
green=0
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
  timeout 300 "$bin" --exact "$row" --quiet >"$out/row.log" 2>&1
  ended=$?
  if [ "$ended" -eq 0 ]; then
    got=ok
    green=$((green + 1))
  else
    got=FAILED
    # A hang is no red: a row must end by itself.
    [ "$ended" -ne 124 ] || got=HUNG
    red=$((red + 1))
  fi
  echo "$got (wanted $want) ${row##*::}"
  if [ "$got" = FAILED ]; then
    # Why it failed: a row must be red for its own reason.
    grep -A 3 "panicked at" "$out/row.log" | cut -c 1-600
  fi
  if [ "$got" != "$want" ]; then
    status=1
    tail -20 "$out/row.log"
  fi
done
echo "summary $ko: $red failed, $green passed"

if [ "$ko" = HEAD ] || [ "$ko" = 132177526b ]; then
  # The row that hung under knock-outs 6 and 7, a hundred times on the right code: HEAD has it as
  # fixed, 132177526b as the pull request has it. On the right code it ends in under a second.
  held=gateway::ui::decisions::tests::accept_sweep::an_accepts_answer_is_remembered_before_its_item_leaves_the_list
  bad=0
  for n in $(seq 100); do
    timeout 60 "$out/p3/lib-tests-p3" --exact "$held" --quiet >"$out/row.log" 2>&1
    ended=$?
    if [ "$ended" -ne 0 ]; then
      bad=$((bad + 1))
      status=1
      echo "::error::the held-list row at $ko: try $n ended $ended (124 is a hang)"
      tail -20 "$out/row.log"
      [ "$bad" -lt 5 ] || break
    fi
  done
  echo "the held-list row at $ko: $bad bad of $n tries"
fi
exit "$status"
