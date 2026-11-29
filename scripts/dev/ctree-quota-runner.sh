#!/bin/sh
# Scratch branch only (the child_tree load measurement, never pushed): cargo's runner for test binaries. Runs the
# binary inside a user CPU-quota scope (CTREE_QUOTA, default 200%; the Mac's environment does not reach Spark, so the
# defaults are the values used), so its threads are throttled without loading the host, and appends the scope's
# cpu.max, the test thread count and cpu.stat, with the binary's exit status, to /tmp/ctree-quota.log.
# RUST_TEST_THREADS is set explicitly (default 20, Spark's nproc): libtest otherwise sizes its pool from
# available_parallelism(), which honours the cgroup quota, so a quota alone serialises the tests instead of starving them.
export RUST_TEST_THREADS="${CTREE_THREADS:-20}"
exec systemd-run --user --scope --quiet -p "CPUQuota=${CTREE_QUOTA:-200%}" -- sh -c '
  "$@"; rc=$?
  cg="/sys/fs/cgroup$(cut -d: -f3 /proc/self/cgroup)"
  { echo "SCOPE $(date -u +%T) rc=$rc bin=$(basename "$1") cpu.max=$(cat "$cg/cpu.max") threads=${RUST_TEST_THREADS:-unset}"; cat "$cg/cpu.stat"; } >> /tmp/ctree-quota.log
  exit $rc' sh "$@"
