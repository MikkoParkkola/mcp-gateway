#!/bin/sh
# Scratch branch only (the child_tree load measurement, never pushed): cargo's runner for test binaries. Runs the
# binary inside a user CPU-quota scope (CTREE_QUOTA, default 100%; the Mac's environment does not reach Spark, so the
# default is the value used), so its threads are throttled without loading the host, and appends the scope's cpu.max
# and cpu.stat, with the binary's exit status, to /tmp/ctree-quota.log before the scope ends.
exec systemd-run --user --scope --quiet -p "CPUQuota=${CTREE_QUOTA:-100%}" -- sh -c '
  "$@"; rc=$?
  cg="/sys/fs/cgroup$(cut -d: -f3 /proc/self/cgroup)"
  { echo "SCOPE $(date -u +%T) rc=$rc bin=$(basename "$1") cpu.max=$(cat "$cg/cpu.max")"; cat "$cg/cpu.stat"; } >> /tmp/ctree-quota.log
  exit $rc' sh "$@"
