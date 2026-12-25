#!/usr/bin/env bash
# Throwaway branch only. Diagnostic, grades nothing. Whether small packets held
# back explain the 40 ms of a streamed call with a notification. A v3.5.0, X the
# line, Y the line with TCP_NODELAY on accepted connections, all on one machine.
# Three cases: "json" (a plain answer), "quiet" (an event stream, no
# notification) and "note" (one). One client, 300 calls a pass, order rotating
# every round.
#
# Tried and dropped with this script, run 51731550106: ending the notification
# receiver before its sender (ec22bace6b plus stream.patch on 0516bc27d4), to
# save the wake-ups after an answer. Wake-ups fell from 1.51 to 0.04 a call,
# but the client waited longer: +0.049 ms (95 % +0.034..+0.064) for a plain
# answer, +0.030 ms (+0.012..+0.048) for a stream. 21 rounds, one client.
set -uo pipefail

HERE="$(CDPATH= cd -- "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(CDPATH= cd -- "$HERE/../.." && pwd)"
HARNESS="$REPO/benchmarks/workload"
OUT="${1:?output dir required}"; mkdir -p "$OUT/config"
TIP="${STREAM_TIP:-3cd2f23b7f}"; FIX="${STREAM_FIX:-97a7a3937c}"; CALLS="${STREAM_CALLS:-300}"; REPS=21; TRACES=2; PORT=29450
FEATURES="a2a,webui,config-export,cost-governance,firewall,discovery,semantic-search,tool-profiles,metrics"

CONFIG="$OUT/config/gateway.yaml"
sed "s#\${WORKLOAD_FIXTURE} --protocol-version echo#$HERE/progress_backend.py#" "$HARNESS/gateway.workload.yaml" > "$CONFIG"
grep -q progress_backend.py "$CONFIG" || { echo "void: the backend was not swapped"; exit 3; }
# 300 calls stay inside the burst of 500; more would be refused.
if [[ "$CALLS" -gt 400 ]]; then
  sed -i -e 's/requests_per_second: 500/requests_per_second: 1000000/' -e 's/burst_size: 500/burst_size: 1000000/' "$CONFIG"
  grep -c 1000000 "$CONFIG" | grep -qx 2 || { echo "void: the call limit was not raised"; exit 3; }
fi
chmod 600 "$CONFIG"
lscpu > "$OUT/lscpu.txt"

build() {
  local name="$1" ref="$2" patch="${3:-}" tree="$HOME/count/$1"
  git -C "$REPO" worktree add --detach "$tree" "${ref}^{commit}" >/dev/null || return 1
  if [[ -n "$patch" ]]; then git -C "$tree" apply --verbose "$patch" || return 1; fi
  git -C "$tree" diff | tee "$OUT/$name.diff.txt"
  ( cd "$tree" && CARGO_PROFILE_RELEASE_STRIP=none \
      cargo build --release --locked --features "$FEATURES" ) || return 1
  git -C "$tree" rev-parse HEAD > "$OUT/$name.sha"
}

port_open() { (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; }
GW_PID=""
stop_gw() {
  if [[ -n "$GW_PID" ]] && kill -0 "$GW_PID" 2>/dev/null; then kill "$GW_PID"; wait "$GW_PID" 2>/dev/null; fi
  GW_PID=""; local n=0; while port_open "$PORT" && [[ $n -lt 300 ]]; do sleep 0.2; n=$((n+1)); done
}
trap stop_gw EXIT

start_gw() {
  local label="$1" bin="$HOME/count/$2/target/release/mcp-gateway" n=0
  mkdir -p "$OUT/home-$label"
  HOME="$OUT/home-$label" RUST_LOG=error "$bin" --config "$CONFIG" --port "$PORT" \
    > "$OUT/$label.gw.out" 2> "$OUT/$label.gw.err" &
  GW_PID=$!
  until curl -fsS "http://127.0.0.1:$PORT/health" >/dev/null 2>&1; do
    sleep 0.2; n=$((n+1))
    if [[ $n -ge 600 ]] || ! kill -0 "$GW_PID" 2>/dev/null; then echo "void: $label not healthy"; exit 3; fi
  done
}

client() {
  local l="$1" case="$2"; shift 2
  local flags=(); if [[ "$case" != json ]]; then flags+=(--stream); fi
  if [[ "$case" == note ]]; then flags+=(--progress); fi
  python3 "$HERE/count_client.py" "$PORT" --calls "$CALLS" "${flags[@]}" "$@" \
    > "$OUT/$l.client.json" 2> "$OUT/$l.client.err" || { echo "void: client $l"; cat "$OUT/$l.client.err"; exit 3; }
}

plain() {
  local l="$1.$3.plain$2"; start_gw "$l" "$1"
  client "$l" "$3" --before "python3 $HERE/count_snap.py $GW_PID $OUT/$l.snap0.json" \
    --after "python3 $HERE/count_snap.py $GW_PID $OUT/$l.snap1.json"
  stop_gw
}

trace() {
  local l="$1.$3.trace$2"; start_gw "$l" "$1"
  client "$l" "$3" \
    --before "tids=\$(ls /proc/$GW_PID/task | sed 's/^/-p /'); strace -f -ttt -s 40 -o $OUT/$l.strace.log \$tids 2> $OUT/$l.strace.err & echo \$! > $OUT/$l.pid; sleep 2; date +%s.%N > $OUT/$l.t0" \
    --after "date +%s.%N > $OUT/$l.t1; kill -INT \$(cat $OUT/$l.pid); sleep 2"
  stop_gw
}

# "ready" comes before the probes are attached, hence the wait after it: without
# it the first 180 of 300 calls went unseen in run 51780461864. With 5 seconds
# 13,700 of 20,000 still did in run 51785932044.
phase() {
  local l="$1.$3.phase$2"; start_gw "$l" "$1"
  client "$l" "$3" \
    --before "sudo bpftrace -B line $HERE/phases.bt $GW_PID > $OUT/$l.bt.txt 2> $OUT/$l.bt.err & timeout 60 sh -c 'until grep -q ready $OUT/$l.bt.txt; do sleep 0.2; done' || cat $OUT/$l.bt.err >&2; sleep 15" \
    --after "sudo pkill -INT -x bpftrace; sleep 2"
  stop_gw
}

# The answering phase by function. The tracer must end before the gateway does:
# it can name a function only while the process lives.
split() {
  local l="$1.$3.split$2"; start_gw "$l" "$1"
  client "$l" "$3" \
    --before "sudo BPFTRACE_MAX_MAP_KEYS=200000 BPFTRACE_MAP_KEYS_MAX=200000 bpftrace -B line $HERE/split.bt $GW_PID > $OUT/$l.txt 2> $OUT/$l.err & timeout 60 sh -c 'until grep -q ready $OUT/$l.txt; do sleep 0.2; done' || cat $OUT/$l.err >&2; sleep 15" \
    --after "sudo pkill -INT -x bpftrace; timeout 300 sh -c 'while pgrep -x bpftrace > /dev/null; do sleep 0.5; done'"
  stop_gw
  cat "$OUT/$l.err"
}

rounds() {
  local kind="$1" n="$2" case="$3" i arm order=("A X Y" "X Y A" "Y A X")
  for ((i = 1; i <= n; i++)); do for arm in ${order[i % 3]}; do "$kind" "$arm" "$i" "$case"; done; done
}

build A v3.5.0 || { echo "void: v3.5.0 did not build"; exit 3; }
build Y "$FIX" || { echo "void: the patched tip did not build"; exit 3; }
if [[ -n "${STREAM_SPLIT:-}" ]]; then
  for ((i = 1; i <= STREAM_SPLIT; i++)); do
    for arm in $( ((i % 2)) && echo A Y || echo Y A ); do phase "$arm" "$i" json; done
  done
  python3 "$HERE/phases.py" "$OUT" "$STREAM_SPLIT" AY || red=1
  for ((i = 1; i <= STREAM_SPLIT; i++)); do
    for arm in $( ((i % 2)) && echo A Y || echo Y A ); do split "$arm" "$i" json; done
    echo "== split pass $i"
    python3 "$HERE/split.py" "$OUT/A.json.split$i.txt" "$OUT/Y.json.split$i.txt" || { red=1; head -c 3000 "$OUT/Y.json.split$i.txt"; }
  done
  exit "${red:-0}"
fi
build X "$TIP" || { echo "void: the tip did not build"; exit 3; }
for case in json quiet note; do
  rounds plain "$REPS" "$case"
  rounds trace "$TRACES" "$case"
  python3 "$HERE/stream.py" "$OUT" "$REPS" "$TRACES" "$case"
  if [[ "$case" == json && "${STREAM_PHASES:-0}" -gt 0 ]]; then
    rounds phase "$STREAM_PHASES" "$case"
    python3 "$HERE/phases.py" "$OUT" "$STREAM_PHASES" || cat "$OUT"/*.bt.err
  fi
done
