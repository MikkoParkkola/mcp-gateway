#!/usr/bin/env bash
# Throwaway branch only. Diagnostic, grades nothing. How far a call is from
# v3.5.0 with every speed change in one tree: combined.sh <part> <out>.
#   load   the workload's 50 clients, v3.5.0 against the combined tree
#   one    one client: v3.5.0, the line, the combined tree
#   switch one client: v3.5.0, the combined tree, that tree without the wake-up
#          after a call; and where the time of a call goes in each
#   count  instructions: the same three, then two of the changes alone
#   copies instructions of the third change, then the same for one API key
set -euo pipefail

HERE="$(CDPATH= cd -- "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PART="${1:?part required}"; OUT="${2:?output dir required}"
LINE=815e9aa355; COMBINED=bbc8bb1ad6
PACKETS=26bba123f9; CHECKS=867e2d459a
COPIES_BEFORE=3cd2f23b7f; COPIES_CALL=09ba8f36dd; COPIES=cfd0050bc9

# The runner lacks both tracers, and strace attaches to a running gateway.
if [[ "$PART" != load ]]; then
  sudo apt-get update -q && sudo apt-get install -y -q strace valgrind
  echo 0 | sudo tee /proc/sys/kernel/yama/ptrace_scope
fi

# One failure must not cost the other counts; the job still ends red.
red=0
count() { INSTR_REF="$2" INSTR_OPS="$3" INSTR_IDLE="$4" bash "$HERE/instr.sh" "$OUT/$1/$2" || { echo "void: $1 $2"; red=1; }; }

# Every pass goes into the log: this job keeps no files.
case "$PART" in
  load)
    BASE_REF=v3.5.0 LOAD_REF="$COMBINED" LOAD_REPS=20 bash "$HERE/load.sh" "$OUT"
    python3 -c 'import json, sys; print("RAW", json.dumps(json.load(open(sys.argv[1]))))' "$OUT/load.json" ;;
  one)
    STREAM_TIP="$LINE" STREAM_FIX="$COMBINED" bash "$HERE/stream.sh" "$OUT"
    for case in json quiet note; do
      python3 -c 'import json, sys; print("RAW", sys.argv[1], json.dumps(json.load(open(sys.argv[1]))))' "$OUT/stream-$case.json"
    done ;;
  switch)
    # The combined tree is X here, Y is the same without the wake-up after a call.
    sudo apt-get install -y -q bpftrace
    STREAM_TIP="$COMBINED" STREAM_FIX=ebcb60b41b STREAM_PHASES=9 bash "$HERE/stream.sh" "$OUT" ;;
  split)
    # Frame pointers and line tables, so these are not the times of a release.
    sudo apt-get install -y -q bpftrace
    export RUSTFLAGS="-C force-frame-pointers=yes" CARGO_PROFILE_RELEASE_DEBUG=line-tables-only
    STREAM_FIX="$COMBINED" STREAM_CALLS=20000 STREAM_SPLIT=5 bash "$HERE/stream.sh" "$OUT" ;;
  count)
    for ref in v3.5.0 "$LINE" "$COMBINED" "$CHECKS" "$PACKETS"; do
      count plain "$ref" "call list" idle
      # Five builds may not fit on the disk.
      cargo clean --manifest-path "$HOME/count/$ref/Cargo.toml" || true
    done
    exit "$red" ;;
  seen)
    # Why the phase probe sees a third of the calls. No build.
    sudo apt-get install -y -q bpftrace
    bash "$HERE/seen.sh" "$OUT" ;;
  copies)
    # Its own start commit: the branch holds an older line than $LINE.
    for ref in "$COPIES_BEFORE" "$COPIES_CALL" "$COPIES"; do count plain "$ref" "call list" idle; done
    for ref in "$COPIES_BEFORE" "$COPIES"; do count key "$ref" "callkey listkey" " "; done
    exit "$red" ;;
  *) echo "unknown part $PART" >&2; exit 2 ;;
esac
