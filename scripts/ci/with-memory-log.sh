#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# with-memory-log.sh CMD [ARG...]: run CMD and, while it runs, print one line of memory numbers to stderr every
# MEM_LOG_EVERY seconds (default 30), plus a start line and an end line with CMD's exit status. Exits with CMD's
# own status. It never limits time: the step's timeout-minutes does, so a stalled build ends while the runner is
# alive and the step keeps its log (a job cancelled at its own limit keeps none).
#
# Numbers and fixed words only: never a process list, the command or its arguments (they can carry secrets).
# Sources: free -m, /proc/pressure/{memory,io}, /proc/loadavg, the cgroup's memory.current and memory.events;
# "n/a" for any that is missing. MEM_LOG_PROC and MEM_LOG_CGROUP point the reads elsewhere (the tests' stubs).
#
# CMD runs in the background; samples and the naps between them run as one child at a time. When CMD ends a nap is
# stopped and a sample still running is waited for, so no sampler outlives this script and nothing holds the step's
# output pipe after it ends. TERM, INT and HUP are passed on to CMD.
# Until CMD ends, every sample runs in a background child and this shell only waits. bash parses a trap's action
# when the signal is handled; on bash 5.2.37, handled while this shell read a command substitution, that parse failed
# ("unexpected EOF while looking for matching `)'") and bash then aborted ("bad jump", exit 134) or the signal was
# lost and CMD ran on. bash 5.3.9 lost INT there now and then under load. So no `$(...)` may run in this shell
# between the trap line and CMD's end; after it, the trap is set to ignore.
# Rows: scripts/ci/test_with_memory_log.py.
set -u
every=${MEM_LOG_EVERY:-30}
case $every in '' | *[!0-9]*) every=30 ;; esac # digits only, else the default
[ "$((10#$every))" -gt 0 ] || every=30         # all zeros ("0", "00") would sample in a tight loop
proc=${MEM_LOG_PROC:-/proc}
cgroup=${MEM_LOG_CGROUP:-/sys/fs/cgroup}

field() { # field FILE LINE-PREFIX KEY: KEY's value on the line starting with LINE-PREFIX, or n/a
  local v
  v=$(awk -v p="$2" -v k="$3=" '$1 == p { for (i = 2; i <= NF; i++) if (index($i, k) == 1) print substr($i, length(k) + 1) }' "$1" 2>/dev/null)
  echo "${v:-n/a}"
}

sample() { # sample WHAT: one line of numbers on stderr
  local mem swap cg oom load
  mem=$(free -m 2>/dev/null | awk '/^Mem:/ { printf "total %s used %s available %s", $2, $3, $7 }')
  swap=$(free -m 2>/dev/null | awk '/^Swap:/ { printf "total %s used %s", $2, $3 }')
  cg=$(awk '{ printf "%d", $1 / 1048576 }' "$cgroup/memory.current" 2>/dev/null)
  oom=$(awk '$1 == "oom_kill" { print $2 }' "$cgroup/memory.events" 2>/dev/null)
  load=$(awk '{ print $1 }' "$proc/loadavg" 2>/dev/null)
  echo "memory $(date -u +%T) $1: Mem ${mem:-n/a}; Swap ${swap:-n/a};" \
    "pressure mem some $(field "$proc/pressure/memory" some avg10) full $(field "$proc/pressure/memory" full avg10);" \
    "io some $(field "$proc/pressure/io" some avg10); load ${load:-n/a}; cgroup MB ${cg:-n/a} oom_kill ${oom:-n/a}" >&2
}

[ $# -gt 0 ] || { echo "usage: with-memory-log.sh CMD [ARG...]" >&2; exit 2; }
# `wait -n -p` needs bash 5.1. On an older bash, run CMD plainly rather than risk a loop that never ends.
if [ "${BASH_VERSINFO[0]}" -lt 5 ] || { [ "${BASH_VERSINFO[0]}" -eq 5 ] && [ "${BASH_VERSINFO[1]}" -lt 1 ]; }; then
  echo "memory log: off (bash ${BASH_VERSION} is older than 5.1)" >&2
  exec "$@"
fi
# Any of TERM, INT or HUP reaches CMD as TERM: a command started with & in a non-interactive shell ignores INT
# and cannot trap it, so passing INT on as INT would do nothing. The trap is set before the launch;
# one that lands before CMD's pid is known is held in `pending` and sent on the line after (rows W14, W15).
cmd=
pending=
trap 'if [ -z "$cmd" ]; then pending=1; else kill -TERM "$cmd" 2>/dev/null; fi' TERM INT HUP
"$@" &
# Keep the next line a single simple command: row W14's hook matches its exact text.
cmd=$!
[ -z "$pending" ] || kill -TERM "$cmd" 2>/dev/null
# One child at a time, a sample or then a nap, so the lines keep their order. From here until CMD ends this shell
# runs only builtins, background launches and waits: no command substitution, no foreground child.
sample start &
job=$! kind=sample
while :; do
  # bash 5.1 and 5.2 drop a job a signal killed from the job table as soon as they notice the death, so a CMD killed
  # before the wait below (an out-of-memory kill, say) is never named by `wait -n`, and the loop would wake only for
  # naps until the step limit. Its pid is gone then: collect the status bash saved for it.
  if ! kill -0 "$cmd" 2>/dev/null; then
    wait "$cmd" 2>/dev/null
    status=$?
    break
  fi
  # The same for the child: one that ended, named or dropped, is followed by the next, so sampling never stops.
  if ! kill -0 "$job" 2>/dev/null; then
    wait "$job" 2>/dev/null
    if [ "$kind" = sample ]; then
      sleep "$every" &
      job=$! kind=nap
    else
      sample running &
      job=$! kind=sample
    fi
  fi
  ended=
  # Wakes when CMD ends (an exited CMD counts even if it ended first; a killed one may be dropped, see above), when
  # the child ends, or when a trapped signal arrives (then ended is empty and the loop waits again).
  wait -n -p ended "$cmd" "$job" 2>/dev/null
  status=$?
  [ "${ended:-}" != "$cmd" ] || break
done
# CMD has ended, so no signal is left to pass on; one that interrupted the wait below would end the wrapper while a
# sample still holds the output pipe.
trap '' TERM INT HUP
# A nap is stopped; a sample is waited for, never killed: its awk or date would be left holding the output pipe.
[ "$kind" = sample ] || kill "$job" 2>/dev/null
wait "$job" 2>/dev/null
sample "end, exit $status"
exit "$status"
