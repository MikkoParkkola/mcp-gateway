#!/usr/bin/env bash
# Throwaway branch only. Diagnostic, grades nothing. How far a call is from
# v3.5.0 with every speed change in one tree: combined.sh <part> <out>.
#   load   the workload's 50 clients, v3.5.0 against the combined tree
#   one    one client: v3.5.0, the line, the combined tree
#   count  instructions: the same three, each change alone, then one API key
set -euo pipefail

HERE="$(CDPATH= cd -- "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PART="${1:?part required}"; OUT="${2:?output dir required}"
LINE=815e9aa355; COMBINED=bbc8bb1ad6
PACKETS=26bba123f9; CHECKS=867e2d459a; COPIES=fece0fa0e3

# The runner lacks both tracers, and strace attaches to a running gateway.
if [[ "$PART" != load ]]; then
  sudo apt-get update -q && sudo apt-get install -y -q strace valgrind
  echo 0 | sudo tee /proc/sys/kernel/yama/ptrace_scope
fi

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
  count)
    # One failure must not cost the other counts; the job still ends red.
    red=0
    count() { INSTR_REF="$2" INSTR_OPS="$3" INSTR_IDLE="$4" bash "$HERE/instr.sh" "$OUT/$1/$2" || { echo "void: $1 $2"; red=1; }; }
    for ref in v3.5.0 "$LINE" "$COMBINED" "$COPIES" "$CHECKS" "$PACKETS"; do
      count plain "$ref" "call list" idle
      # Six builds may not fit; only the two with a key case are used again.
      [[ "$ref" == "$LINE" || "$ref" == "$COPIES" ]] || cargo clean --manifest-path "$HOME/count/$ref/Cargo.toml" || true
    done
    for ref in "$LINE" "$COPIES"; do count key "$ref" "callkey listkey" " "; done
    exit "$red" ;;
  *) echo "unknown part $PART" >&2; exit 2 ;;
esac
