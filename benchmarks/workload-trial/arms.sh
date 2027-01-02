#!/usr/bin/env bash
# Throwaway branch only. Diagnostic, grades nothing for the release.
# Four arms: 3.5.0 / before, the line after the speed changes / batch, the line
# now / batchprof, the line now built from a profile recorded with its own code.
# The first three are ordinary builds, as release.yml makes them.
# Every mode is a job of its own, so a lost one is run again alone.
#   arms.sh build <out> <arm>             one arm's binary, into <out>/bin
#   arms.sh block <out> <1..8>            144 rounds, with the binaries in <out>/bin
#   arms.sh verdict <out>                 the verdicts, from all blocks' times
# A block first times the stored 3.5.1 program, <out>/bin/v351.bin. Exit code 75
# means the machine is of the fast kind: nothing was measured, run the job again.
# No arm's time is printed before the verdict. The rule is in arms_read.py.
set -euo pipefail
export DO_NOT_TRACK=1 # no gateway started here or below sends a usage report

BEFORE="fa55a5be7e56acf2bcad0a2e1b1c28b89778eea1"
BATCH="" # the one value to fill in: the full id of the batch commit
V351_SHA="fd1bd41ee4dc9f6b2b97e26a8ff0b13f09bdfbb551e7483de727572d491c0977"

missing=""
[[ "$BEFORE" =~ ^[0-9a-f]{40}$ ]] || missing+=" BEFORE"
[[ "$BATCH" =~ ^[0-9a-f]{40}$ ]] || missing+=" BATCH"
[[ "$V351_SHA" =~ ^[0-9a-f]{64}$ ]] || missing+=" V351_SHA"
[[ -z "$missing" ]] || { echo "refused: fill in at the top of arms.sh:$missing"; exit 2; }

HERE="$(CDPATH='' cd -- "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MODE="${1:?build, block or verdict}"; OUT="${2:?output dir required}"; WHICH="${3:-}"
WORK="$OUT/bin"; mkdir -p "$WORK"
SCRATCH="$HOME/arms"; mkdir -p "$SCRATCH"
PORT=29470

# build <name> <commit> [rustflags]
build() {
  local tree="$SCRATCH/tree-$2"
  [[ -d "$tree" ]] || git worktree add --detach "$tree" "$2^{commit}"
  ( cd "$tree"; RUSTFLAGS="${3:-}" CARGO_TARGET_DIR="$SCRATCH/$1" CARGO_PROFILE_RELEASE_STRIP=none \
      cargo build --release --locked --target "$TRIPLE" --features "$FEATURES" )
  cp "$SCRATCH/$1/$TRIPLE/release/mcp-gateway" "$SCRATCH/$1.sym"
  rm -rf "${SCRATCH:?}/$1"
  echo "BUILD $1: commit $(git -C "$tree" rev-parse HEAD)"
}

# profiled <arm> <commit>: train.py prints times, so its output goes to a file.
profiled() {
  mkdir -p "$OUT/raw"
  build "gen-$1" "$2" "-Cprofile-generate=$OUT/raw"
  python3 "$HERE/train.py" "$SCRATCH/gen-$1.sym" "$OUT/train" > "$SCRATCH/train-$1.json"
  compgen -G "$OUT/raw/*.profraw" > /dev/null || { echo "void: no profile for $1"; exit 1; }
  "$PROFDATA" merge -o "$WORK/$1.profdata" "$OUT/raw"
  build "$1" "$2" "-Cprofile-use=$WORK/$1.profdata"
}

# timed <arm> <file>: a fresh gateway with a home of its own, one client's times.
timed() {
  local gw
  mkdir "$2.home"
  env HOME="$2.home" RUST_LOG=error "$WORK/$1.bin" --config "$OUT/gateway.yaml" --port "$PORT" > "$2.gw" 2>&1 & gw=$!
  timeout 60 sh -c "until curl -fsS http://127.0.0.1:$PORT/health > /dev/null 2>&1; do sleep 0.2; done"
  python3 "$HERE/count_client.py" "$PORT" --parts 3 --before "sleep 3" > "$2.json"
  kill "$gw"; wait "$gw" || true
}

# Its files go to a folder below <out>, so they are never taken for rounds.
# Only the fast kind may end with 75; every other fault has another code.
check_machine() {
  mkdir "$OUT/check"
  echo "MACHINE $(lscpu | sed -n 's/^ *Model name: *//p'), $(uname -rm), $(nproc) cores, load $(cat /proc/loadavg)"
  echo "$V351_SHA  $WORK/v351.bin" | sha256sum -c -
  for n in 1 2 3; do timed v351 "$OUT/check/v351.$n"; done
  python3 - "$OUT"/check/v351.{1,2,3}.json <<'EOF'
import json, statistics, sys
times = [json.load(open(f))["wall_ms_median"] for f in sys.argv[1:]]
middle = statistics.median(times)
print("3.5.1 here:", *(f"{t:.4f}" for t in times), f"ms a call, median {middle:.4f}, fast is below 0.25")
if middle < 0.25:
    print("WRONG MACHINE: the fast kind, nothing measured, run this job again")
    sys.exit(75)
print("RIGHT MACHINE: the slow kind, the rounds start")
EOF
}

case "$MODE" in
  build)
    TRIPLE="$(rustc -vV | sed -n 's/^host: //p')"
    PROFDATA="$(rustc --print sysroot)/lib/rustlib/$TRIPLE/bin/llvm-profdata"
    FEATURES="$(sed -n 's/^FEATURES=//p' "$HERE/pgo.sh")"
    case "$WHICH" in
      v350) build v350 v3.5.0 ;;
      before) build before "$BEFORE" ;;
      batch) build batch "$BATCH" ;;
      batchprof) profiled batchprof "$BATCH" ;;
      *) echo "unknown arm $WHICH"; exit 2 ;;
    esac
    # Stripped, as a release is.
    strip -s -o "$WORK/$WHICH.bin" "$SCRATCH/$WHICH.sym" ;;
  block)
    [[ "$WHICH" == [1-8] ]] || { echo "unknown block $WHICH"; exit 2; }
    sed "s#\${WORKLOAD_FIXTURE}#$HERE/../workload/mcp_backend.py#" \
      "$HERE/../workload/gateway.workload.yaml" > "$OUT/gateway.yaml"
    grep -q '^    command: "python3 /' "$OUT/gateway.yaml"; chmod 600 "$OUT/gateway.yaml"
    chmod +x "$WORK"/*.bin
    sha256sum "$WORK"/{v351,v350,before,batch,batchprof}.bin
    [[ "$(sha256sum "$WORK"/{v350,before,batch,batchprof}.bin | cut -d' ' -f1 | sort -u | wc -l)" -eq 4 ]] \
      || { echo "void: two of the four binaries are the same"; exit 1; }
    check_machine
    # Four orders, each 36 times in a block: every arm stands in every place
    # equally often, and comes right after every other arm equally often.
    ORDERS=("v350 before batchprof batch" "before batch v350 batchprof" "batch batchprof before v350" "batchprof v350 batch before")
    for ((i = (WHICH - 1) * 144 + 1; i <= WHICH * 144; i++)); do
      for arm in ${ORDERS[i % 4]}; do timed "$arm" "$OUT/$arm.$i"; done
    done
    echo "ROUNDS done: up to $((i - 1)), load $(cat /proc/loadavg)" ;;
  verdict)
    python3 "$HERE/arms_read.py" times "$OUT" "$HERE/../workload/eval_workload.py" ;;
  *) echo "unknown mode $MODE"; exit 2 ;;
esac
