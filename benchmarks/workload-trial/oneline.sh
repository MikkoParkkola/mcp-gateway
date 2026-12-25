#!/usr/bin/env bash
# Throwaway branch only. Diagnostic, grades nothing. Three builds on one
# machine: A v3.5.0, X the line's tip, Y the tip with oneline.patch (the
# notification receiver dropped before its sender).
#   plain  REPS one-client passes per arm, 300 calls, a fresh gateway each
#   strace TRACES passes per arm
#   load   LOADS passes per arm of the workload's own k6 load (50 clients), a hint only
# The order rotates every round, so a drifting machine favours no arm.
set -uo pipefail

HERE="$(CDPATH= cd -- "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(CDPATH= cd -- "$HERE/../.." && pwd)"
HARNESS="$REPO/benchmarks/workload"
OUT="${1:?output dir required}"; mkdir -p "$OUT/config"
TIP=facce393c1; CALLS=300; REPS=21; TRACES=2; LOADS=6; PORT=29450
FEATURES="a2a,webui,config-export,cost-governance,firewall,discovery,semantic-search,tool-profiles,metrics"
K6_IMAGE="grafana/k6@sha256:1f40432b1cbe7234e977f96c362c9bc550a2d2b583d014dd8669fe40d3e9e755"

CONFIG="$OUT/config/gateway.yaml"
sed "s#\${WORKLOAD_FIXTURE}#$HARNESS/mcp_backend.py#" "$HARNESS/gateway.workload.yaml" > "$CONFIG"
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

plain() {
  local l="$1.plain$2"; start_gw "$l" "$1"
  python3 "$HERE/count_client.py" "$PORT" --calls "$CALLS" \
    --before "python3 $HERE/count_snap.py $GW_PID $OUT/$l.snap0.json" \
    --after "python3 $HERE/count_snap.py $GW_PID $OUT/$l.snap1.json" \
    > "$OUT/$l.client.json" || { echo "void: client $l"; exit 3; }
  stop_gw
}

trace() {
  local l="$1.trace$2"; start_gw "$l" "$1"
  python3 "$HERE/count_client.py" "$PORT" --calls "$CALLS" \
    --before "tids=\$(ls /proc/$GW_PID/task | sed 's/^/-p /'); strace -f -ttt -s 40 -o $OUT/$l.strace.log \$tids 2> $OUT/$l.strace.err & echo \$! > $OUT/$l.pid; sleep 2; date +%s.%N > $OUT/$l.t0" \
    --after "date +%s.%N > $OUT/$l.t1; kill -INT \$(cat $OUT/$l.pid); sleep 2" \
    > "$OUT/$l.client.json" || { echo "void: client $l"; exit 3; }
  stop_gw
}

load() {
  local l="$1.load$2"; start_gw "$l" "$1"
  docker run --rm --network host --user "$(id -u):$(id -g)" \
    -v "$HARNESS:/scripts:ro" -v "$OUT:/out" \
    -e BASE_URL="http://127.0.0.1:$PORT" -e BACKEND_NAME=workload -e TOOL_NAME=workload_probe \
    -e EXPECT_TEXT="WORKLOAD_OK case=042 bundle=deterministic" \
    -e PROTOCOL_VERSION=2025-06-18 -e SCENARIO=load \
    "$K6_IMAGE" run --summary-export="/out/$l.summary.json" /scripts/k6_workload.js \
    > "$OUT/$l.k6.txt" 2> "$OUT/$l.k6.err" || { echo "void: k6 failed in $l"; exit 3; }
  stop_gw
}

rounds() {
  local kind="$1" n="$2" i order=("A X Y" "X Y A" "Y A X")
  for ((i = 1; i <= n; i++)); do for arm in ${order[i % 3]}; do "$kind" "$arm" "$i"; done; done
}

build A v3.5.0 || { echo "void: v3.5.0 did not build"; exit 3; }
build X "$TIP" || { echo "void: the tip did not build"; exit 3; }
build Y "$TIP" "$HERE/oneline.patch" || { echo "void: the patched tip did not build"; exit 3; }
rounds plain "$REPS"
rounds trace "$TRACES"
# Printed before the load, so a failing k6 cannot cost the main result.
python3 "$HERE/oneline.py" "$OUT" "$REPS" "$TRACES" 0
rounds load "$LOADS"
python3 "$HERE/oneline.py" "$OUT" "$REPS" "$TRACES" "$LOADS"
