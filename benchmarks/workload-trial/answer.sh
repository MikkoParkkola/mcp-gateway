#!/usr/bin/env bash
# Throwaway branch only. Diagnostic, grades nothing. How much of a call's extra
# time over v3.5.0 lies between the backend's answer and the response, by
# answer.bt. First a gate, three passes a version: a pass that sees under 297 of
# its 300 calls ends the run. Then 21 rounds, each also without the probe, so
# its own cost is known. One client, one runner: answer.sh <out>.
set -euo pipefail

HERE="$(CDPATH= cd -- "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="${1:?output dir required}"; mkdir -p "$OUT"
declare -A REF=([old]=v3.5.0 [new]=376cc01197)
CALLS=300; PORT=29460; GATE=3; ROUNDS=21
# "cpu": no tracer; the gateway's own processor time and switches, see cpu.py.
PART="${2:-window}"
machine() { echo "MACHINE $1: $(nproc) cores, load $(cat /proc/loadavg)"; }
lscpu; machine "job start"

if [[ "$PART" == window ]]; then
  sudo apt-get update -q
  sudo apt-get install -y -q bpftrace
fi
sed "s#\${WORKLOAD_FIXTURE} --protocol-version echo#$HERE/progress_backend.py#" \
  "$HERE/../workload/gateway.workload.yaml" > "$OUT/gateway.yaml"
grep -q progress_backend.py "$OUT/gateway.yaml"
chmod 600 "$OUT/gateway.yaml"

for arm in old new; do
  git worktree add --detach "$HOME/answer/$arm" "${REF[$arm]}^{commit}"
  env -C "$HOME/answer/$arm" cargo build --release --locked \
    --features a2a,webui,config-export,cost-governance,firewall,discovery,semantic-search,tool-profiles,metrics
  echo "BUILT $arm $(git -C "$HOME/answer/$arm" rev-parse HEAD)"
done
uname -rm

# pass <old|new> <plain|waited|probe> <name>: a fresh gateway, warm-up, 300 calls.
pass() {
  local out="$OUT/$3.$1.$2" gw hooks=()
  mkdir "$out.home"
  HOME="$out.home" RUST_LOG=error "$HOME/answer/$1/target/release/mcp-gateway" \
    --config "$OUT/gateway.yaml" --port "$PORT" > "$out.gw" 2>&1 &
  gw=$!
  timeout 60 sh -c "until curl -fsS http://127.0.0.1:$PORT/health > /dev/null 2>&1; do sleep 0.2; done"
  # "ready" is printed before the probes are attached, hence the wait. "waited"
  # waits as long without a probe: the two differ by the probe alone. "plain"
  # calls at once, like run 51764090834, whose 0.110 and 0.139 ms it repeats.
  if [[ "$2" == probe ]]; then
    hooks=(--before "sudo bpftrace -B line $HERE/answer.bt $gw > $out.bt 2> $out.err & timeout 60 sh -c 'until grep -q ready $out.bt; do sleep 0.2; done'; sleep 5"
           --after "sudo pkill -INT -x bpftrace; timeout 60 sh -c 'while pgrep -x bpftrace > /dev/null; do sleep 0.2; done'")
  elif [[ "$2" == waited ]]; then
    hooks=(--before "sleep 6")
  elif [[ "$2" == cpu ]]; then
    # Two seconds without a call first: what the gateway burns by itself.
    local snap="python3 $HERE/count_snap.py $gw $out"
    hooks=(--before "$snap.idle; sleep 2; $snap.start" --after "$snap.end")
  elif [[ "$2" == perf ]]; then
    # Counting only, no samples; its own passes, so the timed ones stay bare.
    hooks=(--before "sudo perf stat -p $gw --per-thread -x ';' -e $EVENTS -o $out.csv & sleep 3"
           --after "sudo pkill -INT -x perf; sleep 1; sudo chmod a+r $out.csv")
  fi
  python3 "$HERE/count_client.py" "$PORT" --calls "$CALLS" "${hooks[@]}" > "$out.json"
  kill "$gw"; wait "$gw" || true
  if [[ "$2" == probe ]]; then python3 "$HERE/answer.py" gate "$out" || { cat "$out.err"; exit 1; }; fi
}

if [[ "$PART" == cpu ]]; then
  machine "first round"
  for ((i = 1; i <= ROUNDS; i++)); do
    if ((i % 2)); then pass old cpu "round$i"; pass new cpu "round$i"
    else pass new cpu "round$i"; pass old cpu "round$i"; fi
  done
  machine "last round"
  # The processor's own counters, if this virtual machine offers them.
  EVENTS=instructions:u,cycles:u,cache-misses:u,instructions:k,cycles:k
  sudo apt-get update -q
  sudo apt-get install -y -q "linux-tools-$(uname -r)" || echo "void: no perf for this kernel"
  if sudo perf stat -x ';' -e "$EVENTS" -o "$OUT/perf-check.txt" true && ! grep -q "not supported" "$OUT/perf-check.txt"; then
    for ((i = 1; i <= 7; i++)); do pass old perf "round$i"; pass new perf "round$i"; done
  else
    echo "void: no hardware counters here"; cat "$OUT/perf-check.txt" || true
  fi
  python3 "$HERE/cpu.py" "$OUT" "$ROUNDS"
  exit
fi

for ((i = 1; i <= GATE; i++)); do pass old probe "gate$i"; pass new probe "gate$i"; done
echo "GATE passed"
for ((i = 1; i <= ROUNDS; i++)); do
  # Each of the six goes first in turn.
  order=("old plain" "new probe" "old waited" "new plain" "old probe" "new waited")
  for ((k = 0; k < 6; k++)); do
    read -r arm how <<< "${order[(i + k) % 6]}"
    pass "$arm" "$how" "round$i"
  done
done
python3 "$HERE/answer.py" sum "$OUT" "$ROUNDS"
