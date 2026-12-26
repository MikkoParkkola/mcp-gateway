#!/usr/bin/env bash
# Throwaway branch only. Diagnostic, grades nothing for the release.
# Four arms: 3.5.1 / base, the line the changes start from / kept, base plus the
# changes / inline, kept without the compiler's out-of-line atomics helpers.
# Each arm but 3.5.1 is built from a profile recorded with its own code and flags.
# Every mode is a job of its own, so a lost one is run again alone.
#   arms.sh build <out> <arm>   one arm's binaries, into <out>/bin
#   arms.sh block <out> <1|2>   72 rounds, with the binaries in <out>/bin
#   arms.sh verdict <out>       the verdicts, from both blocks' times
#   arms.sh names <out>         cycles by function: 3.5.1, base and kept
# Rounds are compared each with itself, so the blocks may run on two machines.
# Training, client, configuration and features are those of pgo.sh, which stays
# frozen. The rule is in arms_read.py.
set -euo pipefail

HERE="$(CDPATH='' cd -- "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BASE=f320c6263b5e58b0059a8cb881fd593a615a7905
KEPT=554bc101543e22d6c56b089efdcb8e3f78f2cb85
MODE="${1:?build, block, verdict or names}"; OUT="${2:?output dir required}"; WHICH="${3:-}"
WORK="$OUT/bin"; mkdir -p "$WORK"
SCRATCH="$HOME/arms"; mkdir -p "$SCRATCH"
PORT=29470
FEATURES="$(sed -n 's/^FEATURES=//p' "$HERE/pgo.sh")"

# build <name> <commit> <rustflags>: with its symbol table for names; the timed
# binary is that one stripped, as a release is.
build() {
  local t0=$SECONDS tree="$SCRATCH/tree-$2"
  [[ -d "$tree" ]] || git worktree add --detach "$tree" "$2^{commit}"
  ( cd "$tree"; RUSTFLAGS="$3" CARGO_TARGET_DIR="$SCRATCH/$1" CARGO_PROFILE_RELEASE_STRIP=none \
      cargo build --release --locked --target "$TRIPLE" --features "$FEATURES" )
  cp "$SCRATCH/$1/$TRIPLE/release/mcp-gateway" "$SCRATCH/$1.sym"
  rm -rf "${SCRATCH:?}/$1"
  echo "BUILD $1: $((SECONDS - t0)) s, commit $(git -C "$tree" rev-parse HEAD)"
}

# profiled <arm> <commit> <rustflags>
profiled() {
  mkdir -p "$OUT/raw"
  build "gen-$1" "$2" "$3 -Cprofile-generate=$OUT/raw"
  python3 "$HERE/train.py" "$SCRATCH/gen-$1.sym" "$OUT/train"
  compgen -G "$OUT/raw/*.profraw" > /dev/null || { echo "void: no profile for $1"; exit 1; }
  "$PROFDATA" merge -o "$WORK/$1.profdata" "$OUT/raw"
  build "$1" "$2" "$3 -Cprofile-use=$WORK/$1.profdata"
}

# start <binary> <file>: a gateway with a home of its own, as pgo.sh; sets gw.
start() {
  mkdir "$2.home"
  env HOME="$2.home" RUST_LOG=error "$1" --config "$OUT/gateway.yaml" --port "$PORT" > "$2.gw" 2>&1 & gw=$!
  timeout 60 sh -c "until curl -fsS http://127.0.0.1:$PORT/health > /dev/null 2>&1; do sleep 0.2; done"
}

if [[ "$MODE" == build ]]; then
  TRIPLE="$(rustc -vV | sed -n 's/^host: //p')"
  PROFDATA="$(rustc --print sysroot)/lib/rustlib/$TRIPLE/bin/llvm-profdata"
  case "$WHICH" in
    v351) build v351 v3.5.1 "" ;;
    base) profiled base "$BASE" "" ;;
    kept) profiled kept "$KEPT" "" ;;
    inline) profiled inline "$KEPT" "-Ctarget-feature=-outline-atomics" ;;
    *) echo "unknown arm $WHICH"; exit 2 ;;
  esac
  cp "$SCRATCH/$WHICH.sym" "$WORK/$WHICH.sym"
  strip -s -o "$WORK/$WHICH.bin" "$WORK/$WHICH.sym"
  echo "ATOMICS $WHICH: $(objdump -d --no-show-raw-insn "$WORK/$WHICH.sym" | grep -cE '\sbl?\s.*<__aarch64_(cas|swp|ld)') calls to helpers"
  exit 0
fi

if [[ "$MODE" == verdict ]]; then
  git worktree add --detach "$SCRATCH/tree-$BASE" "$BASE"
  python3 "$HERE/arms_read.py" times "$OUT" "$SCRATCH/tree-$BASE/benchmarks/workload/eval_workload.py"
  exit 0
fi

sed "s#\${WORKLOAD_FIXTURE}#$HERE/../workload/mcp_backend.py#" \
  "$HERE/../workload/gateway.workload.yaml" > "$OUT/gateway.yaml"
grep -q '^    command: "python3 /' "$OUT/gateway.yaml"; chmod 600 "$OUT/gateway.yaml"
chmod +x "$WORK"/*.bin "$WORK"/*.sym
sha256sum "$WORK"/{v351,base,kept,inline}.bin
[[ "$(sha256sum "$WORK"/{v351,base,kept,inline}.bin | cut -d' ' -f1 | sort -u | wc -l)" == 4 ]] \
  || { echo "void: two of the four binaries are the same"; exit 1; }

case "$MODE" in
  names)
    export NAME_ARMS="v351 base kept" NAME_READ="$HERE/arms_read.py"
    # shellcheck source=/dev/null
    . "$HERE/lto_names.sh"; exit 0 ;;
  block) i=$(((WHICH - 1) * 72)) ;;
  *) echo "unknown mode $MODE"; exit 2 ;;
esac

echo "MACHINE $(uname -rm), $(nproc) cores, load $(cat /proc/loadavg)"
while read -r order; do
  i=$((i + 1))
  for arm in $order; do
    file="$OUT/$arm.$i"
    start "$WORK/$arm.bin" "$file"
    python3 "$HERE/count_client.py" "$PORT" --parts 3 --before "sleep 3" > "$file.json"
    kill "$gw"; wait "$gw" || true
  done
done < <(python3 -c 'import itertools as t
for _ in range(3):
    for o in t.permutations(("v351", "base", "kept", "inline")): print(*o)')
echo "ROUNDS done: $i, load $(cat /proc/loadavg)"
