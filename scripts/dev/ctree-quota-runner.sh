#!/bin/sh
# Scratch branch only (the child_tree load measurement, never pushed): cargo's runner for test binaries. Runs the
# binary inside a user CPU-quota scope (CTREE_QUOTA, default 200%), so its threads are throttled without loading the
# host, and appends the scope's cpu.stat, with the binary's exit status, to /tmp/ctree-quota.log before the scope ends.
exec systemd-run --user --scope --quiet -p "CPUQuota=${CTREE_QUOTA:-200%}" -- sh -c '
  "$@"; rc=$?
  { echo "SCOPE $(date -u +%T) rc=$rc bin=$(basename "$1")"; cat "/sys/fs/cgroup$(cut -d: -f3 /proc/self/cgroup)/cpu.stat"; } >> /tmp/ctree-quota.log
  exit $rc' sh "$@"
