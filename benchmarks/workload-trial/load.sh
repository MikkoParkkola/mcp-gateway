#!/usr/bin/env bash
# Throwaway branch only. Diagnostic, grades nothing. The workload's own k6 load
# (50 clients, its pauses, 60 s) on two commits on one machine: arm A is
# BASE_REF, arm X is LOAD_REF. Both are built first; REPS passes per arm, a
# fresh gateway each, order swapped every round. Counters are read 12 s and
# 48 s into a pass, inside the 40 s when all 50 clients run.
#
# Closed, do not measure again: ff5f8369de against facce393c1, run 51722390461,
# 20 passes each; median of the passes, lowest and highest, change with its
# 95 % interval.
# - The "second jump" is about 1 % of a call, so not the cause of slower calls:
#   call p50 0.321 [0.311..0.334] to 0.324 [0.314..0.341] ms, +1.3 % +-1.3;
#   list p50 0.455 [0.430..0.480] to 0.464 [0.438..0.491] ms, +2.5 % +-1.9;
#   initialize p50 no change shown; call p95 void, spread over the limit.
# - The health check took 0.101 [0.095..0.105], then 0.109 [0.105..0.114] ms,
#   +8.9 % +-1.7. Cause not looked for, left alone: 0.008 ms on a request that
#   the limit does not cover.
set -uo pipefail

HERE="$(CDPATH= cd -- "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(CDPATH= cd -- "$HERE/../.." && pwd)"
HARNESS="$REPO/benchmarks/workload"
OUT="${1:?output dir required}"; mkdir -p "$OUT/config"
BASE="${BASE_REF:?BASE_REF required}"; OTHER="${LOAD_REF:?LOAD_REF required}"
REPS="${LOAD_REPS:-5}"; PORT=29450
FEATURES="a2a,webui,config-export,cost-governance,firewall,discovery,semantic-search,tool-profiles,metrics"
K6_IMAGE="grafana/k6@sha256:1f40432b1cbe7234e977f96c362c9bc550a2d2b583d014dd8669fe40d3e9e755"

# Before the builds: a load tool that cannot run here should cost a minute.
docker run --rm "$K6_IMAGE" version || { echo "void: k6 does not run here"; exit 3; }

CONFIG="$OUT/config/gateway.yaml"
sed "s#\${WORKLOAD_FIXTURE}#$HARNESS/mcp_backend.py#" "$HARNESS/gateway.workload.yaml" > "$CONFIG"
chmod 600 "$CONFIG"

build() {
  local name="$1" ref="$2" tree="$HOME/count/$1"
  git -C "$REPO" worktree add --detach "$tree" "${ref}^{commit}" >/dev/null || return 1
  ( cd "$tree" && cargo build --release --locked --features "$FEATURES" ) || return 1
  git -C "$tree" rev-parse HEAD > "$OUT/$name.sha"
}

port_open() { (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; }
GW_PID=""
stop_gw() {
  if [[ -n "$GW_PID" ]] && kill -0 "$GW_PID" 2>/dev/null; then kill "$GW_PID"; wait "$GW_PID" 2>/dev/null; fi
  GW_PID=""; local n=0; while port_open "$PORT" && [[ $n -lt 300 ]]; do sleep 0.2; n=$((n+1)); done
}
trap stop_gw EXIT

pass() {
  local arm="$1" l="$1.load$2" n=0 snaps
  mkdir -p "$OUT/home-$l"
  HOME="$OUT/home-$l" RUST_LOG=error "$HOME/count/$arm/target/release/mcp-gateway" \
    --config "$CONFIG" --port "$PORT" > "$OUT/$l.gw.out" 2> "$OUT/$l.gw.err" &
  GW_PID=$!
  until curl -fsS "http://127.0.0.1:$PORT/health" >/dev/null 2>&1; do
    sleep 0.2; n=$((n+1))
    if [[ $n -ge 600 ]] || ! kill -0 "$GW_PID" 2>/dev/null; then echo "void: $l not healthy"; exit 3; fi
  done
  ( sleep 12; python3 "$HERE/count_snap.py" "$GW_PID" "$OUT/$l.snap0.json"
    sleep 36; python3 "$HERE/count_snap.py" "$GW_PID" "$OUT/$l.snap1.json" ) &
  snaps=$!
  docker run --rm --network host --user "$(id -u):$(id -g)" \
    -v "$HARNESS:/scripts:ro" -v "$OUT:/out" \
    -e BASE_URL="http://127.0.0.1:$PORT" -e BACKEND_NAME=workload -e TOOL_NAME=workload_probe \
    -e EXPECT_TEXT="WORKLOAD_OK case=042 bundle=deterministic" \
    -e PROTOCOL_VERSION=2025-06-18 -e SCENARIO=load \
    "$K6_IMAGE" run --summary-export="/out/$l.summary.json" /scripts/k6_workload.js \
    > "$OUT/$l.k6.txt" 2> "$OUT/$l.k6.err" || { echo "void: k6 failed in $l"; exit 3; }
  wait "$snaps" || { echo "void: counters missing in $l"; exit 3; }
  stop_gw
}

nproc
build A "$BASE" || { echo "void: $BASE did not build"; exit 3; }
build X "$OTHER" || { echo "void: $OTHER did not build, take its neighbour"; exit 4; }
for ((i = 1; i <= REPS; i++)); do
  if ((i % 2)); then pass A "$i"; pass X "$i"; else pass X "$i"; pass A "$i"; fi
done
python3 "$HERE/load.py" "$OUT" "$REPS"
