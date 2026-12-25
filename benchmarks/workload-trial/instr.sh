#!/usr/bin/env bash
# Throwaway branch only. Diagnostic, grades nothing. Instructions per
# operation (callgrind) for one commit: tools/call, tools/list and initialize,
# each on its own gateway, twice, CALLS measured after 20 warm-up calls. An idle pass
# gives the background work per second, which the counts above include.
# Same build settings as the first count, so the totals compare.
set -uo pipefail

HERE="$(CDPATH= cd -- "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(CDPATH= cd -- "$HERE/../.." && pwd)"
HARNESS="$REPO/benchmarks/workload"
OUT="${1:?output dir required}"; mkdir -p "$OUT/config"
REF="${INSTR_REF:?INSTR_REF required}"
CALLS=300; PASSES="${INSTR_PASSES:-2}"; OPS="${INSTR_OPS:-call list init}"; IDLE="${INSTR_IDLE_SECS:-20}"; PORT=29450
FEATURES="a2a,webui,config-export,cost-governance,firewall,discovery,semantic-search,tool-profiles,metrics"

CONFIG="$OUT/config/gateway.yaml"
sed "s#\${WORKLOAD_FIXTURE}#$HARNESS/mcp_backend.py#" "$HARNESS/gateway.workload.yaml" > "$CONFIG"
chmod 600 "$CONFIG"
# "callkey" and "listkey": the same operations for one API key that is not
# admin and reaches the tool through the last of three patterns. The key is a
# fixed test value for a gateway that lives for one count.
KEY="workload-count-test-value"
KEYCONFIG="$OUT/config/gateway-key.yaml"
{
  cat "$CONFIG"
  printf '\nauth:\n  enabled: true\n  api_keys:\n'
  printf '    - key_sha256: "sha256:%s"\n' "$(printf %s "$KEY" | sha256sum | cut -d' ' -f1)"
  printf '      name: "Count"\n      rate_limit: 0\n      backends: ["workload"]\n'
  printf '      allowed_tools: ["search_*", "workload:other_tool", "workload_probe"]\n'
  printf '\nsecurity:\n  transparency_log:\n    enabled: true\n'
} > "$KEYCONFIG"
chmod 600 "$KEYCONFIG"
# Libraries pick code by processor features, so the model belongs to the count.
lscpu > "$OUT/lscpu.txt"

# A second output directory of the same name reuses the build.
TREE="$HOME/count/$(basename "$OUT")"
[[ -d "$TREE" ]] || git -C "$REPO" worktree add --detach "$TREE" "${REF}^{commit}" >/dev/null || exit 4
if [[ -n "${INSTR_MERGE:-}" ]]; then
  git -C "$TREE" -c user.name=diagnostic -c user.email=diagnostic@localhost \
    merge --no-edit "$INSTR_MERGE" || { echo "void: $INSTR_MERGE does not merge"; exit 4; }
fi
git -C "$TREE" log -3 --format='%H %s' | tee "$OUT/X.sha"
( cd "$TREE" && CARGO_PROFILE_RELEASE_DEBUG=line-tables-only CARGO_PROFILE_RELEASE_STRIP=none \
    cargo build --release --locked --features "$FEATURES" ) || { echo "void: $REF did not build"; exit 4; }
rustc --version | tee "$OUT/rustc.txt"

port_open() { (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; }
GW_PID=""
stop_gw() {
  if [[ -n "$GW_PID" ]] && kill -0 "$GW_PID" 2>/dev/null; then kill "$GW_PID"; wait "$GW_PID" 2>/dev/null; fi
  GW_PID=""; local n=0; while port_open "$PORT" && [[ $n -lt 300 ]]; do sleep 0.2; n=$((n+1)); done
}
trap stop_gw EXIT

start_gw() {
  local l="$1" config="${2:-$CONFIG}" n=0
  mkdir -p "$OUT/home-$l"
  HOME="$OUT/home-$l" RUST_LOG=error valgrind --tool=callgrind --instr-atstart=no \
    --callgrind-out-file="$OUT/$l.callgrind.out" "$TREE/target/release/mcp-gateway" \
    --config "$config" --port "$PORT" > "$OUT/$l.gw.out" 2> "$OUT/$l.gw.err" &
  GW_PID=$!
  until curl -fsS "http://127.0.0.1:$PORT/health" >/dev/null 2>&1; do
    sleep 0.2; n=$((n+1))
    if [[ $n -ge 3000 ]] || ! kill -0 "$GW_PID" 2>/dev/null; then echo "void: $l not healthy"; exit 3; fi
  done
}

annotate() {
  callgrind_annotate --auto=no --inclusive=no --threshold=100 "$OUT/$1.callgrind.out" > "$OUT/$1.excl.txt"
  callgrind_annotate --auto=no --inclusive=yes --threshold=100 "$OUT/$1.callgrind.out" > "$OUT/$1.incl.txt"
  echo "$1: $(grep -m1 'PROGRAM TOTALS' "$OUT/$1.excl.txt")  $(cat "$OUT/$1.client.json")"
  # An idle pass has no operations: its line is the total for the window.
  local ops="$CALLS"; if [[ "$1" == idle* ]]; then ops=1; fi
  echo "$1: $(python3 "$HERE/allocs.py" "$OUT/$1.callgrind.out" "$ops")"
}

for ((i = 1; i <= PASSES; i++)); do
  for op in $OPS; do
    l="$op$i"
    config="$CONFIG"; key=()
    if [[ "$op" == *key ]]; then config="$KEYCONFIG"; key=(--key "$KEY"); fi
    start_gw "$l" "$config"
    python3 "$HERE/count_client.py" "$PORT" --op "${op%key}" --calls "$CALLS" "${key[@]}" \
      --before "callgrind_control -i on $GW_PID" --after "callgrind_control -i off $GW_PID" \
      > "$OUT/$l.client.json" || { echo "void: client $l"; exit 3; }
    stop_gw
    annotate "$l"
  done
done

# "idle": no other MCP client on the machine. "idlefind": one, whose file
# names a server the gateway does not have, so there is something to adopt.
for l in ${INSTR_IDLE:-idle}; do
  if [[ "$l" == idlefind ]]; then
    mkdir -p "$OUT/home-$l/.cursor"
    echo '{"mcpServers":{"other-tool":{"command":"npx","args":["other-tool"]}}}' > "$OUT/home-$l/.cursor/mcp.json"
    chmod 600 "$OUT/home-$l/.cursor/mcp.json"
  fi
  start_gw "$l"
  python3 "$HERE/count_client.py" "$PORT" --op call --calls 1 \
    --before "callgrind_control -i on $GW_PID; sleep $IDLE; callgrind_control -i off $GW_PID" \
    > "$OUT/$l.client.json" || { echo "void: client $l"; exit 3; }
  stop_gw
  annotate "$l"
done
