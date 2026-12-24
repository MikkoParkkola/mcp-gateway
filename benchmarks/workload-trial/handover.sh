#!/usr/bin/env bash
# Throwaway branch only. Diagnostic, grades nothing. Thread hand-overs per
# tools/call: v3.5.0 (arm A, the control) and one other commit (arm X) on the
# same machine, both built before anything is counted, passes interleaved.
#   plain  REPS times per arm, a fresh gateway each: wall time and context
#          switches per thread, then the same counters over 2 idle seconds
#   strace TRACES times per arm: every call with its thread and time, cut to
#          the measured calls by the clock marks
# CALLS stays at 300: the shared config limits a client to a burst of 500.
set -uo pipefail

HERE="$(CDPATH= cd -- "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(CDPATH= cd -- "$HERE/../.." && pwd)"
HARNESS="$REPO/benchmarks/workload"
OUT="${1:?output dir required}"; mkdir -p "$OUT/config"
OTHER="${HANDOVER_REF:?HANDOVER_REF required}"
CALLS=300; REPS=5; TRACES=2; PORT=29450
FEATURES="a2a,webui,config-export,cost-governance,firewall,discovery,semantic-search,tool-profiles,metrics"

CONFIG="$OUT/config/gateway.yaml"
sed "s#\${WORKLOAD_FIXTURE}#$HARNESS/mcp_backend.py#" "$HARNESS/gateway.workload.yaml" > "$CONFIG"
chmod 600 "$CONFIG"

build() {
  local name="$1" ref="$2" tree="$HOME/count/$1"
  git -C "$REPO" worktree add --detach "$tree" "${ref}^{commit}" >/dev/null || return 1
  # Arm X only: the same source with older tokio crates, nothing else moved.
  if [[ "$name" == X && -n "${HANDOVER_PIN:-}" ]]; then
    ( cd "$tree" && for p in $HANDOVER_PIN; do cargo update -p "${p%@*}" --precise "${p#*@}" || exit 1; done ) || return 1
    git -C "$tree" diff -- Cargo.lock | tee "$OUT/$name.lock.diff.log"
  fi
  ( cd "$tree" && CARGO_PROFILE_RELEASE_STRIP=none \
      cargo build --release --locked --features "$FEATURES" ) || return 1
  git -C "$tree" rev-parse HEAD > "$OUT/$name.sha"
  ( cd "$tree" && cargo tree --locked -i tokio --depth 0; cargo tree --locked -i tokio-util --depth 0 ) | tee "$OUT/$name.tokio.log" || true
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

plain() {
  local arm="$1" l="$1.plain$2"
  start_gw "$l" "$arm"
  python3 "$HERE/count_client.py" "$PORT" --calls "$CALLS" \
    --before "python3 $HERE/count_snap.py $GW_PID $OUT/$l.snap0.json" \
    --after "python3 $HERE/count_snap.py $GW_PID $OUT/$l.snap1.json; sleep 2; python3 $HERE/count_snap.py $GW_PID $OUT/$l.snap2.json" \
    > "$OUT/$l.client.json" || { echo "void: client $l"; exit 3; }
  stop_gw
}

trace() {
  local arm="$1" l="$1.trace$2"
  start_gw "$l" "$arm"
  python3 "$HERE/count_client.py" "$PORT" --calls "$CALLS" \
    --before "tids=\$(ls /proc/$GW_PID/task | sed 's/^/-p /'); strace -f -ttt -s 40 -o $OUT/$l.strace.log \$tids 2> $OUT/$l.strace.err & echo \$! > $OUT/$l.pid; sleep 2; date +%s.%N > $OUT/$l.t0" \
    --after "date +%s.%N > $OUT/$l.t1; kill -INT \$(cat $OUT/$l.pid); sleep 2" \
    > "$OUT/$l.client.json" || { echo "void: client $l"; exit 3; }
  stop_gw
}

nproc
build A v3.5.0 || { echo "void: control did not build"; exit 3; }
build X "$OTHER" || { echo "void: $OTHER did not build, take its neighbour"; exit 4; }

for ((i = 1; i <= REPS; i++)); do
  # Order swaps each round, so a drifting machine does not favour one arm.
  if ((i % 2)); then plain A "$i"; plain X "$i"; else plain X "$i"; plain A "$i"; fi
done
for ((i = 1; i <= TRACES; i++)); do trace A "$i"; trace X "$i"; done
python3 "$HERE/handover.py" "$OUT" "$CALLS" "$REPS" "$TRACES"
