#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# Throwaway: run each row on its own and require the result $WANT (ok or FAILED).
# pin-rows.sh lib: the library rows, by test part. pin-rows.sh ca: the tls row.
set -uo pipefail

status=0
# judge LABEL COMMAND...: one row, one test, its output shown.
judge() {
  local label="$1" got log="$RUNNER_TEMP/row.log"
  shift
  timeout 600 "$@" >"$log" 2>&1
  if grep -q '^test result: ok. 1 passed' "$log"; then
    got=ok
  elif grep -q '^test result: FAILED. 0 passed; 1 failed' "$log"; then
    got=FAILED
  else
    got=NOT-RUN
  fi
  echo "::group::$got $label"
  tail -n 60 "$log" | cut -c 1-3000
  echo "::endgroup::"
  echo "result $CODE: $got (wanted $WANT) $label"
  if [ "$got" != "$WANT" ]; then
    echo "::error::$CODE: $got (wanted $WANT) $label"
    status=1
  fi
}

if [ "$1" = ca ]; then
  judge init_ca cargo test --all-features --test generated_tls_strict -- \
    --exact init_ca_defaults_give_the_documented_name_and_validity --show-output
  exit "$status"
fi

rows=(
  1:a_direct_relay_of_an_a2a_agents_answer_is_refused
  1:an_invoked_relay_of_an_a2a_agents_answer_is_refused
  1:a_hidden_tool_with_a_malformed_nonce_counts_no_nonce_rejection
  2:only_the_owner_claims_or_records_an_upstream_cancel
  2:closing_the_transport_closes_the_listens_connection
  2:w1_every_config_writer_is_classified
  3:r4u_a_tagged_entry_refuses_with_a_deletion_that_takes_the_tag
  4:a_reported_relay_increments_the_metric
  4:the_drain_waits_its_window_for_a_request_that_never_ends
)
# Not broken: the changed rows the other way round, and the printed answers.
if [ "$CODE" = unchanged ]; then
  rows+=(
    1:a_direct_relay_to_an_a2a_agent_is_refused
    1:an_invoked_relay_to_an_a2a_agent_is_refused
    1:probe_a_hidden_and_a_missing_name_with_a_malformed_nonce
  )
fi

out="$RUNNER_TEMP/rows"
# Each part on its own: one that does not build leaves the others' rows to run.
for part in 1 2 3 4; do
  if ! scripts/ci/lib-parts.sh export "$part" "$out"; then
    echo "::error::$CODE: part $part does not build"
    status=1
  fi
done
export CARGO_MANIFEST_DIR="$PWD"
for entry in "${rows[@]}"; do
  part="${entry%%:*}"
  name="${entry#*:}"
  full="$(sed -n "s/^\(.*::$name\): test\$/\1/p" "$out/p$part/list.txt")"
  if [ "$(grep -c . <<<"$full")" -ne 1 ]; then
    echo "::error::$name: not exactly one test in part $part: $full"
    status=1
    continue
  fi
  judge "$name" python3 scripts/ci/shard_tests.py with-home -- \
    "$out/p$part/lib-tests-p$part" --exact "$full" --show-output
done
exit "$status"
