#!/usr/bin/env bash
# Throwaway branch only. Diagnostic, grades nothing. Compares commits with a
# fixed good end GOOD (built once), never with 3.5.x.
#   curve <out>   build GOOD and TIP, measure TIP/GOOD; stop if under MIN_RATIO;
#                 then CURVE_POINTS commits spread evenly on the first-parent path.
#   step  <out>   `git bisect run` predicate: bad when HEAD/GOOD > THRESHOLD.
# Every measurement: one warm-up pair, then REPS interleaved pairs; the verdict is
# the median of the per-pair p50 ratios.
set -uo pipefail
HERE="$(CDPATH= cd -- "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(CDPATH= cd -- "$HERE/../.." && pwd)"
HARNESS="$REPO/benchmarks/workload"
MODE="${1:?mode}"; OUT="${2:?out dir}"; mkdir -p "$OUT"
GOOD="${GOOD:?GOOD sha}"; TIP="${TIP:?TIP sha}"
REPS="${BISECT_REPS:-6}"; MIN_RATIO="${MIN_RATIO:-1.06}"; POINTS="${CURVE_POINTS:-4}"
FEATURES="a2a,webui,config-export,cost-governance,firewall,discovery,semantic-search,tool-profiles,metrics"
K6_IMAGE="grafana/k6@${K6_IMAGE_DIGEST:?K6_IMAGE_DIGEST}"
PORT=29440
CONFIG="$OUT/gateway.workload.yaml"
sed "s#\${WORKLOAD_FIXTURE}#$HARNESS/mcp_backend.py#" "$HARNESS/gateway.workload.yaml" > "$CONFIG"; chmod 600 "$CONFIG"

# build_at <sha> <tree>: one worktree per name, rebuilt in place (incremental).
build_at() {
  local sha="$1" tree="$2"
  if [[ -d "$tree" ]]; then git -C "$tree" checkout --quiet --detach "$sha"
  else git -C "$REPO" worktree add --detach "$tree" "$sha" >/dev/null; fi
  ( cd "$tree" && cargo build --release --locked --features "$FEATURES" ) > "$OUT/build-${sha:0:10}.log" 2>&1
}

port_open() { (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null && { exec 3>&- 2>/dev/null || true; return 0; }; return 1; }
GW_PID=""
stop_gw() {
  if [[ -n "$GW_PID" ]] && kill -0 "$GW_PID" 2>/dev/null; then kill "$GW_PID"; wait "$GW_PID" 2>/dev/null; fi
  GW_PID=""; local n=0; while port_open "$PORT" && [[ $n -lt 100 ]]; do sleep 0.2; n=$((n+1)); done
}
trap stop_gw EXIT

# rep <bin> <label>: prints the tools/call p50, or VOID.
rep() {
  local home="$OUT/home-$2"; rm -rf "$home"; mkdir -p "$home"
  HOME="$home" RUST_LOG=error "$1" --config "$CONFIG" --port "$PORT" > /dev/null 2>&1 &
  GW_PID=$!; local n=0
  until curl -fsS "http://127.0.0.1:$PORT/health" >/dev/null 2>&1; do
    sleep 0.2; n=$((n+1)); { [[ $n -lt 150 ]] && kill -0 "$GW_PID" 2>/dev/null; } || { stop_gw; echo VOID; return; }
  done
  docker run --rm --network host --user "$(id -u):$(id -g)" -v "$HARNESS:/scripts:ro" -v "$OUT:/out" \
    -e BASE_URL="http://127.0.0.1:$PORT" -e BACKEND_NAME=workload -e TOOL_NAME=workload_probe \
    -e EXPECT_TEXT="WORKLOAD_OK case=042 bundle=deterministic" -e PROTOCOL_VERSION=2025-06-18 -e SCENARIO=load \
    "$K6_IMAGE" run --summary-trend-stats="med,p(50),p(99)" --summary-export="/out/$2.summary.json" \
    /scripts/k6_workload.js > /dev/null 2>&1
  local rc=$?; stop_gw
  python3 - "$OUT/$2.summary.json" "$rc" <<'PY'
import json, sys
try:
    m = json.load(open(sys.argv[1]))["metrics"]
    sem = m["semantic_assertion_rate"]; err = m["http_error_rate"]
    ok = sem.get("rate", sem.get("value")) == 1.0 and err.get("rate", err.get("value")) == 0 and sys.argv[2] == "0"
    print(m["mcp_tools_call_latency"]["p(50)"] if ok else "VOID")
except Exception:
    print("VOID")
PY
}

# ratio <cand-bin> <tag>: median of REPS paired cand/good p50 ratios; logs a JSON line.
ratio() {
  local cand="$1" tag="$2" r=() c g
  rep "$cand" "$tag-w" >/dev/null; rep "$GOOD_BIN" "$tag-gw" >/dev/null
  for n in $(seq 1 "$REPS"); do
    c="$(rep "$cand" "$tag-c$n")"; g="$(rep "$GOOD_BIN" "$tag-g$n")"
    [[ "$c" == VOID || "$g" == VOID ]] && { echo "{\"tag\":\"$tag\",\"void\":$n}" >> "$OUT/log.jsonl"; continue; }
    r+=("$(python3 -c "print($c/$g)")")
  done
  python3 - "$tag" "$OUT/log.jsonl" "${r[@]}" <<'PY'
import json, statistics, sys
tag, log, ratios = sys.argv[1], sys.argv[2], [float(x) for x in sys.argv[3:]]
med = statistics.median(ratios) if len(ratios) >= 6 else None
open(log, "a").write(json.dumps({"tag": tag, "n": len(ratios), "median": med, "ratios": ratios}) + "\n")
print(med if med is not None else "NONE")
PY
}

GOOD_BIN="$HOME/bisect/good/target/release/mcp-gateway"
[[ -x "$GOOD_BIN" ]] || build_at "$GOOD" "$HOME/bisect/good" || { echo "good build failed"; exit 3; }

case "$MODE" in
  curve)
    build_at "$TIP" "$HOME/bisect/cand" || { echo "tip build failed"; exit 3; }
    R="$(ratio "$HOME/bisect/cand/target/release/mcp-gateway" tip)"
    echo "tip/good p50 ratio: $R (min to bisect: $MIN_RATIO)"
    [[ "$R" != NONE ]] && python3 -c "import sys; sys.exit(0 if $R >= $MIN_RATIO else 1)" \
      || { echo "STOP: the tip's ratio is too small (or unmeasured) for a bisect to see on this machine"; exit 0; }
    mapfile -t PATHC < <(git -C "$REPO" rev-list --first-parent --reverse "$GOOD..$TIP")
    for i in $(seq 1 "$POINTS"); do
      sha="${PATHC[$(( ${#PATHC[@]} * i / (POINTS + 1) ))]}"
      build_at "$sha" "$HOME/bisect/cand" || { echo "{\"tag\":\"$sha\",\"build\":\"failed\"}" >> "$OUT/log.jsonl"; continue; }
      echo "curve point $i/${POINTS} $sha: $(ratio "$HOME/bisect/cand/target/release/mcp-gateway" "pt$i-${sha:0:10}")"
    done ;;
  step)
    sha="$(git rev-parse HEAD)"
    ( cargo build --release --locked --features "$FEATURES" ) > "$OUT/build-${sha:0:10}.log" 2>&1 || exit 125
    R="$(ratio "$PWD/target/release/mcp-gateway" "step-${sha:0:10}")"
    [[ "$R" == NONE ]] && exit 125
    echo "step $sha: ratio $R threshold ${THRESHOLD:?THRESHOLD}"
    python3 -c "import sys; sys.exit(1 if $R > $THRESHOLD else 0)" ;;
  *) echo "mode: curve | step"; exit 2 ;;
esac
