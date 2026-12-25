#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# One row of another branch, read here to save a job of its own (never merged):
# green on that branch's commit as it is, red with the message as it was before.
set -uo pipefail

branch=docs/check-before-new-key
new=00596f6ef600bd6ed2d458e80adff34b19150b5c
old=883f92df09
file=src/gateway/meta_mcp/stored_binding.rs
row=gateway::meta_mcp::stored_binding::tests::rb_unit_legacy_refusal_is_distinct
tree="$RUNNER_TEMP/stored-binding"
export CARGO_TARGET_DIR="$GITHUB_WORKSPACE/target"

git fetch --quiet origin "$branch" && git worktree add --quiet --detach "$tree" "$new" && cd "$tree" || exit 1

status=0
for side in green red; do
  want=ok
  if [ "$side" = red ]; then
    want=FAILED
    git checkout --quiet "$old" -- "$file" || exit 1
  fi
  echo "== $side: $new, and what differs from it:"
  git diff HEAD --stat
  out="$RUNNER_TEMP/stored-binding-$side"
  if ! scripts/ci/lib-parts.sh export 2 "$out"; then
    echo "::error::$side: the lib test part did not build"
    status=1
    continue
  fi
  if ! grep -qx "$row: test" "$out/p2/list.txt"; then
    echo "::error::$side: the row is not in part 2"
    status=1
    continue
  fi
  got=ok
  timeout 300 "$out/p2/lib-tests-p2" --exact "$row" >"$out/row.log" 2>&1 || got=FAILED
  echo "result $side: $got (wanted $want) $row"
  cat "$out/row.log"
  [ "$got" = "$want" ] || status=1
done
exit "$status"
