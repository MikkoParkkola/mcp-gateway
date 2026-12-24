#!/usr/bin/env bash
# Throwaway branch only. Diagnostic, grades nothing. One binary (C at REF_C),
# five configs that differ only in security switches, interleaved per round in a
# fresh shuffled order. Each arm is scored against `default` by the per-round
# paired ratio, with the harness's own distribution-free median interval.
set -uo pipefail

HERE="$(CDPATH= cd -- "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(CDPATH= cd -- "$HERE/../.." && pwd)"
HARNESS="$REPO/benchmarks/workload"
OUT="${1:?output dir required}"; mkdir -p "$OUT"
REF_C="${REF_C:?REF_C required}"
ROUNDS="${TRIAL_ROUNDS:-18}"
SEED="${TRIAL_SEED:-20261224}"
FEATURES="a2a,webui,config-export,cost-governance,firewall,discovery,semantic-search,tool-profiles,metrics"
K6_IMAGE="grafana/k6@${K6_IMAGE_DIGEST:?K6_IMAGE_DIGEST required}"
PORT=29430
ARMS=(default fw_scan_off inspection_off sanitize_off all_off)

# --- build C once -----------------------------------------------------------
TREE="$HOME/trial/C"
rm -rf "$TREE"; git -C "$REPO" worktree prune
git -C "$REPO" worktree add --detach "$TREE" "$REF_C" >/dev/null
( cd "$TREE" && cargo build --release --locked --features "$FEATURES" ) || { echo "build failed"; exit 3; }
BIN="$TREE/target/release/mcp-gateway"

# --- one config per arm: the harness config plus a security block -----------
security_block() {
  case "$1" in
    default) ;;
    fw_scan_off) printf 'security:\n  firewall:\n    scan_responses: false\n' ;;
    inspection_off) printf 'security:\n  response_inspection:\n    enabled: false\n' ;;
    sanitize_off) printf 'security:\n  sanitize_input: false\n' ;;
    all_off) printf 'security:\n  sanitize_input: false\n  firewall:\n    scan_responses: false\n  response_inspection:\n    enabled: false\n' ;;
  esac
}
for arm in "${ARMS[@]}"; do
  mkdir -p "$OUT/config"
  { sed "s#\${WORKLOAD_FIXTURE}#$HARNESS/mcp_backend.py#" "$HARNESS/gateway.workload.yaml"; security_block "$arm"; } \
    > "$OUT/config/$arm.yaml"
  chmod 600 "$OUT/config/$arm.yaml"
done

port_open() { (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null && { exec 3>&- 2>/dev/null || true; return 0; }; return 1; }
GW_PID=""
stop_gw() {
  if [[ -n "$GW_PID" ]] && kill -0 "$GW_PID" 2>/dev/null; then kill "$GW_PID"; wait "$GW_PID" 2>/dev/null; fi
  GW_PID=""; local n=0; while port_open "$PORT" && [[ $n -lt 100 ]]; do sleep 0.2; n=$((n+1)); done
}
trap stop_gw EXIT

# run_rep <arm> <label>: appends one JSON line to results.jsonl, or a void line.
run_rep() {
  local arm="$1" label="$2" home="$OUT/home-$2"
  rm -rf "$home"; mkdir -p "$home"
  local l0; l0="$(cut -d' ' -f1 /proc/loadavg)"
  HOME="$home" RUST_LOG=error "$BIN" --config "$OUT/config/$arm.yaml" --port "$PORT" \
    > "$OUT/$label.gw.out" 2> "$OUT/$label.gw.err" &
  GW_PID=$!
  local n=0
  until curl -fsS "http://127.0.0.1:$PORT/health" >/dev/null 2>&1; do
    sleep 0.2; n=$((n+1))
    if [[ $n -ge 150 ]] || ! kill -0 "$GW_PID" 2>/dev/null; then
      echo "{\"arm\":\"$arm\",\"label\":\"$label\",\"void\":\"gateway not healthy\"}" >> "$OUT/results.jsonl"; stop_gw; return
    fi
  done
  docker run --rm --network host --user "$(id -u):$(id -g)" -v "$HARNESS:/scripts:ro" -v "$OUT:/out" \
    -e BASE_URL="http://127.0.0.1:$PORT" -e BACKEND_NAME=workload -e TOOL_NAME=workload_probe \
    -e EXPECT_TEXT="WORKLOAD_OK case=042 bundle=deterministic" -e PROTOCOL_VERSION=2025-06-18 -e SCENARIO=load \
    "$K6_IMAGE" run --summary-trend-stats="avg,min,med,p(50),p(90),p(95),p(99),max" \
    --summary-export="/out/$label.summary.json" /scripts/k6_workload.js > "$OUT/$label.k6.txt" 2>&1
  local rc=$?; stop_gw
  local l1; l1="$(cut -d' ' -f1 /proc/loadavg)"
  python3 - "$OUT/$label.summary.json" "$arm" "$label" "$rc" "$l0" "$l1" >> "$OUT/results.jsonl" <<'PY'
import json, sys
path, arm, label, rc, l0, l1 = sys.argv[1:7]
row = {"arm": arm, "label": label, "load1_start": float(l0), "load1_end": float(l1)}
try:
    m = json.load(open(path))["metrics"]
    lat = m["mcp_tools_call_latency"]
    ok = m["semantic_assertion_rate"].get("rate", m["semantic_assertion_rate"].get("value"))
    herr = m["http_error_rate"].get("rate", m["http_error_rate"].get("value"))
    if rc != "0" or herr > 0 or ok < 1.0:
        row["void"] = f"k6 rc {rc}, http errors {herr}, semantic {ok}"
    else:
        row["p50"], row["p99"] = lat["p(50)"], lat["p(99)"]
except Exception as exc:
    row["void"] = f"no usable summary: {exc}"
print(json.dumps(row))
PY
}

order_for() { python3 -c "import random,sys; r=random.Random(int(sys.argv[1])*1000+int(sys.argv[2])); a=sys.argv[3:]; r.shuffle(a); print(' '.join(a))" "$SEED" "$1" "${ARMS[@]}"; }

grep '^cpu ' /proc/stat > "$OUT/cpu-before.txt"
for arm in $(order_for 0); do run_rep "$arm" "${arm}-w"; done    # warm-up round, not scored
for n in $(seq 1 "$ROUNDS"); do
  for arm in $(order_for "$n"); do run_rep "$arm" "${arm}-$n"; done
done
grep '^cpu ' /proc/stat > "$OUT/cpu-after.txt"
python3 "$HERE/trial_score.py" "$OUT/results.jsonl" "$ROUNDS"
