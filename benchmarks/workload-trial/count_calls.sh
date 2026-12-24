#!/usr/bin/env bash
# Throwaway branch only. Diagnostic, grades nothing. Counts instead of timing:
# per arm, the workload's gateway, config and backend with one client, a
# warm-up, then CALLS identical tools/call, three separate passes:
#   plain     no tool attached: wall time, context switches, CPU ticks, threads
#   strace    strace -c -f on every gateway thread, attached after the warm-up
#   callgrind instructions, collection switched on only for the measured calls
# Release build as the harness builds it, plus line tables and no strip.
set -uo pipefail

HERE="$(CDPATH= cd -- "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(CDPATH= cd -- "$HERE/../.." && pwd)"
HARNESS="$REPO/benchmarks/workload"
OUT="${1:?output dir required}"; mkdir -p "$OUT"
ARMS="${COUNT_ARMS:?COUNT_ARMS required, e.g. A=v3.5.0 C=<sha>}"
CALLS="${COUNT_CALLS:-300}"
FEATURES="a2a,webui,config-export,cost-governance,firewall,discovery,semantic-search,tool-profiles,metrics"
PORT=29450

mkdir -p "$OUT/config"
sed "s#\${WORKLOAD_FIXTURE}#$HARNESS/mcp_backend.py#" "$HARNESS/gateway.workload.yaml" > "$OUT/config/gateway.yaml"
chmod 600 "$OUT/config/gateway.yaml"
CONFIG="$OUT/config/gateway.yaml"

build() {
  local name="$1" ref="$2" tree="$HOME/count/$1"
  rm -rf "$tree"; git -C "$REPO" worktree prune
  git -C "$REPO" worktree add --detach "$tree" "${ref}^{commit}" >/dev/null || return 1
  ( cd "$tree" && CARGO_PROFILE_RELEASE_DEBUG=line-tables-only CARGO_PROFILE_RELEASE_STRIP=none \
      cargo build --release --locked --features "$FEATURES" ) || return 1
  git -C "$tree" rev-parse HEAD > "$OUT/$name.sha"
}

port_open() { (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null && { exec 3>&- 2>/dev/null || true; return 0; }; return 1; }
GW_PID=""
stop_gw() {
  if [[ -n "$GW_PID" ]] && kill -0 "$GW_PID" 2>/dev/null; then kill "$GW_PID"; wait "$GW_PID" 2>/dev/null; fi
  GW_PID=""; local n=0; while port_open "$PORT" && [[ $n -lt 300 ]]; do sleep 0.2; n=$((n+1)); done
}
trap stop_gw EXIT

# start_gw <label> <cmd...>: the gateway (or the tool wrapping it) in its own home.
start_gw() {
  local label="$1"; shift
  local home="$OUT/home-$label"; rm -rf "$home"; mkdir -p "$home"
  HOME="$home" RUST_LOG=error "$@" > "$OUT/$label.gw.out" 2> "$OUT/$label.gw.err" &
  GW_PID=$!
  local n=0
  until curl -fsS "http://127.0.0.1:$PORT/health" >/dev/null 2>&1; do
    sleep 0.2; n=$((n+1))
    if [[ $n -ge 3000 ]] || ! kill -0 "$GW_PID" 2>/dev/null; then echo "void: $label not healthy"; stop_gw; return 1; fi
  done
}

for pair in $ARMS; do
  name="${pair%%=*}"; ref="${pair#*=}"
  echo "[count] arm $name ref $ref"
  # An arm that does not build is dropped, not allowed to cost the others.
  build "$name" "$ref" || { echo "dropped: build of $name failed"; continue; }
  BIN="$HOME/count/$name/target/release/mcp-gateway"

  # plain
  start_gw "$name-plain" "$BIN" --config "$CONFIG" --port "$PORT" || exit 3
  python3 "$HERE/count_client.py" "$PORT" --calls "$CALLS" \
    --before "python3 $HERE/count_snap.py $GW_PID $OUT/$name.snap0.json" \
    --after "python3 $HERE/count_snap.py $GW_PID $OUT/$name.snap1.json" \
    > "$OUT/$name.plain.json" || { echo "void: plain client $name"; exit 3; }
  stop_gw

  # strace, attached to every existing thread after the warm-up
  start_gw "$name-strace" "$BIN" --config "$CONFIG" --port "$PORT" || exit 3
  python3 "$HERE/count_client.py" "$PORT" --calls "$CALLS" \
    --before "tids=\$(ls /proc/$GW_PID/task | sed 's/^/-p /'); strace -c -f -o $OUT/$name.strace.txt \$tids 2> $OUT/$name.strace.err & echo \$! > $OUT/$name.strace.pid; sleep 2" \
    --after "kill -INT \$(cat $OUT/$name.strace.pid); sleep 2" \
    > "$OUT/$name.strace.client.json" || { echo "void: strace client $name"; exit 3; }
  stop_gw

  # callgrind, collection on for the measured calls only
  start_gw "$name-cg" valgrind --tool=callgrind --instr-atstart=no \
    --callgrind-out-file="$OUT/$name.callgrind.out" "$BIN" --config "$CONFIG" --port "$PORT" || exit 3
  python3 "$HERE/count_client.py" "$PORT" --calls "$CALLS" \
    --before "callgrind_control -i on $GW_PID" --after "callgrind_control -i off $GW_PID" \
    > "$OUT/$name.cg.client.json" || { echo "void: callgrind client $name"; exit 3; }
  stop_gw
  callgrind_annotate --auto=no --inclusive=yes --threshold=100 "$OUT/$name.callgrind.out" > "$OUT/$name.incl.txt"
  callgrind_annotate --auto=no --inclusive=no --threshold=100 "$OUT/$name.callgrind.out" > "$OUT/$name.excl.txt"
  COUNTED="${COUNTED:-} $pair"
done

[[ -n "${COUNTED:-}" ]] || { echo "void: no arm counted"; exit 3; }
python3 "$HERE/count_diff.py" "$OUT" "$CALLS" $COUNTED
