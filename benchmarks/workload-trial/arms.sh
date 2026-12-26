#!/usr/bin/env bash
# Throwaway branch only. Diagnostic, grades nothing for the release.
# Four arms: 3.5.1 / base, the line the changes start from / kept, base plus the
# changes / inline, kept without the compiler's out-of-line atomics helpers.
# Each arm but 3.5.1 is built from a profile recorded with its own code and flags.
#   arms.sh builds <out>   the seven builds
#   arms.sh first <out>    rounds 1 to 72
#   arms.sh rest <out>     rounds 73 to 144 and the verdicts
#   arms.sh names <out>    cycles by function: 3.5.1, base and kept
# Training, client, configuration and features are those of pgo.sh, which stays
# frozen. The rule is in arms_read.py.
set -euo pipefail

HERE="$(CDPATH= cd -- "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BASE=f320c6263b5e58b0059a8cb881fd593a615a7905
KEPT=4f4a03d8d1411fd290701068cdd5db52d27620b6
MODE="${1:?builds, first, rest or names}"; OUT="${2:?output dir required}"; mkdir -p "$OUT"
WORK="$HOME/arms"; mkdir -p "$WORK"
PORT=29470
FEATURES="$(sed -n 's/^FEATURES=//p' "$HERE/pgo.sh")"
TRIPLE="$(rustc -vV | sed -n 's/^host: //p')"
PROFDATA="$(rustc --print sysroot)/lib/rustlib/$TRIPLE/bin/llvm-profdata"

# build <name> <commit> <rustflags>: with its symbol table for names; the timed
# binary is that one stripped, as a release is.
build() {
  local t0=$SECONDS tree="$WORK/tree-$2"
  [[ -d "$tree" ]] || git worktree add --detach "$tree" "$2^{commit}"
  ( cd "$tree"; RUSTFLAGS="$3" CARGO_TARGET_DIR="$WORK/$1" CARGO_PROFILE_RELEASE_STRIP=none \
      cargo build --release --locked --target "$TRIPLE" --features "$FEATURES" )
  cp "$WORK/$1/$TRIPLE/release/mcp-gateway" "$WORK/$1.sym"
  strip -s -o "$WORK/$1.bin" "$WORK/$1.sym"
  rm -rf "${WORK:?}/$1"
  echo "BUILD $1: $((SECONDS - t0)) s, $(stat -c %s "$WORK/$1.bin") bytes stripped, commit $(git -C "$tree" rev-parse HEAD), sha256 $(sha256sum "$WORK/$1.bin" | cut -d' ' -f1)"
  echo "ATOMICS $1: $(objdump -d --no-show-raw-insn "$WORK/$1.sym" | grep -cE '\sbl?\s.*<__aarch64_(cas|swp|ld)') calls to helpers"
}

# profiled <arm> <commit> <rustflags>
profiled() {
  mkdir -p "$OUT/raw.$1"
  build "gen-$1" "$2" "$3 -Cprofile-generate=$OUT/raw.$1"
  python3 "$HERE/train.py" "$WORK/gen-$1.sym" "$OUT/train.$1"
  compgen -G "$OUT/raw.$1/*.profraw" > /dev/null || { echo "void: no profile for $1"; exit 1; }
  "$PROFDATA" merge -o "$OUT/$1.profdata" "$OUT/raw.$1"
  rm -rf "$OUT/raw.$1"
  build "$1" "$2" "$3 -Cprofile-use=$OUT/$1.profdata"
}

sed "s#\${WORKLOAD_FIXTURE}#$HERE/../workload/mcp_backend.py#" \
  "$HERE/../workload/gateway.workload.yaml" > "$OUT/gateway.yaml"
grep -q '^    command: "python3 /' "$OUT/gateway.yaml"; chmod 600 "$OUT/gateway.yaml"

# start <binary> <file>: a gateway with a home of its own, as pgo.sh; sets gw.
start() {
  mkdir "$2.home"
  env HOME="$2.home" RUST_LOG=error "$1" --config "$OUT/gateway.yaml" --port "$PORT" > "$2.gw" 2>&1 & gw=$!
  timeout 60 sh -c "until curl -fsS http://127.0.0.1:$PORT/health > /dev/null 2>&1; do sleep 0.2; done"
}

case "$MODE" in
  builds)
    build v351 v3.5.1 ""
    profiled base "$BASE" ""
    profiled kept "$KEPT" ""
    profiled inline "$KEPT" "-Ctarget-feature=-outline-atomics"
    [[ "$(sha256sum "$WORK"/{v351,base,kept,inline}.bin | cut -d' ' -f1 | sort -u | wc -l)" == 4 ]] \
      || { echo "void: two of the four binaries are the same"; exit 1; }
    exit 0 ;;
  names)
    export NAME_ARMS="v351 base kept" NAME_READ="$HERE/arms_read.py"
    . "$HERE/lto_names.sh"; exit 0 ;;
  first) from=0 ;;
  rest) from=72 ;;
  *) echo "unknown mode $MODE"; exit 2 ;;
esac

echo "MACHINE $(uname -rm), $(nproc) cores, load $(cat /proc/loadavg)"
i=$from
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
if [[ "$MODE" == rest ]]; then
  python3 "$HERE/arms_read.py" times "$OUT" "$WORK/tree-$BASE/benchmarks/workload/eval_workload.py"
fi
