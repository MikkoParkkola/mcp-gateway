#!/usr/bin/env bash
# Throwaway branch only. Why the phase probe sees a third of the calls. Uses the
# published v3.5.0, which shows the same loss, so nothing is built.
set -euo pipefail

HERE="$(CDPATH= cd -- "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="${1:?output dir required}"; mkdir -p "$OUT/home"
BIN="$OUT/mcp-gateway-linux-aarch64"; PORT=29450; CALLS=300
RELEASE=https://github.com/MikkoParkkola/mcp-gateway/releases/download/v3.5.0

curl -fsSL -o "$BIN" "$RELEASE/mcp-gateway-linux-aarch64"
curl -fsSL -o "$OUT/SHA256SUMS.txt" "$RELEASE/SHA256SUMS.txt"
( cd "$OUT" && grep -E ' \*?mcp-gateway-linux-aarch64$' SHA256SUMS.txt | sha256sum --check --strict )
chmod +x "$BIN"
sed "s#\${WORKLOAD_FIXTURE} --protocol-version echo#$HERE/progress_backend.py#" \
  "$HERE/../workload/gateway.workload.yaml" > "$OUT/gateway.yaml"
grep -q progress_backend.py "$OUT/gateway.yaml"
chmod 600 "$OUT/gateway.yaml"
uname -r; bpftrace --version

nproc
# "off" is the same pass with no tracer: what the probes themselves cost.
for probe in off cores phases events off events cores phases off phases events cores; do
  HOME="$OUT/home" RUST_LOG=error "$BIN" --config "$OUT/gateway.yaml" --port "$PORT" > "$OUT/gw.out" 2>&1 &
  gw=$!
  timeout 60 sh -c "until curl -fsS http://127.0.0.1:$PORT/health > /dev/null 2>&1; do sleep 0.2; done"
  echo "== $probe"
  if [[ "$probe" == off ]]; then
    python3 "$HERE/count_client.py" "$PORT" --calls "$CALLS"
    kill "$gw"; wait "$gw" || true
    continue
  fi
  python3 "$HERE/count_client.py" "$PORT" --calls "$CALLS" \
    --before "sudo bpftrace -B line $HERE/$probe.bt $gw > $OUT/$probe.txt 2> $OUT/$probe.err & timeout 60 sh -c 'until grep -q ready $OUT/$probe.txt; do sleep 0.2; done'; sleep 5" \
    --after "sudo pkill -INT -x bpftrace; timeout 60 sh -c 'while pgrep -x bpftrace > /dev/null; do sleep 0.2; done'"
  cat "$OUT/$probe.err"
  if [[ "$probe" == cores ]]; then
    grep '^@' "$OUT/cores.txt" || echo "void: no count from cores.bt"
  elif [[ "$probe" == phases ]]; then
    echo "phases.bt saw $(grep -c '^call ' "$OUT/phases.txt" || true) of $CALLS"
  else
    python3 "$HERE/seen.py" "$OUT/events.txt" "$CALLS"
  fi
  kill "$gw"; wait "$gw" || true
done
