#!/usr/bin/env bash
# Throwaway branch only. Diagnostic, grades nothing for the release.
#   pgo.sh proof <out>   four arms: 3.5.0, 3.5.1, the line tip, the tip profiled;
#                        the builds and rounds 1 to 72
#   pgo.sh rest <out>    rounds 73 to 144 with the same binaries, and the verdict.
#                        Two steps, so that the first half is uploaded in between:
#                        a lost runner takes its log and files with it.
#   pgo.sh musl <out>    can the musl target write and use a profile at all?
# The profile comes from train.py, which holds nothing of the graded call. The
# limits are in pgo_grade.py. Training, limits and arms were committed before the
# first measurement; after that commit only TIP below may change.
set -euo pipefail

TIP="3219420bf713bd115214faf3a274705a42ed4601" # the line after batch 7

HERE="$(CDPATH= cd -- "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MODE="${1:?proof, rest or musl}"; OUT="${2:?output dir required}"; mkdir -p "$OUT/raw"
WORK="$HOME/pgo"; mkdir -p "$WORK"
PORT=29470
FEATURES=a2a,webui,config-export,cost-governance,firewall,discovery,semantic-search,tool-profiles,metrics
HOST="$(rustc -vV | sed -n 's/^host: //p')"
PROFDATA="$(rustc --print sysroot)/lib/rustlib/$HOST/bin/llvm-profdata"
TRIPLE="$HOST"
if [[ "$MODE" == musl ]]; then TRIPLE="${HOST/-gnu/-musl}"; rustup target add "$TRIPLE"; fi
[[ "$TIP" =~ ^[0-9a-f]{40}$ ]] || { echo "void: TIP is not set"; exit 1; }

# Before an hour of builds: does this target write, merge and use a profile?
echo 'fn main() { println!("{}", std::env::args().count()); }' > "$WORK/try.rs"
rustc -O --target "$TRIPLE" "-Cprofile-generate=$WORK/try" -o "$WORK/try.gen" "$WORK/try.rs"
"$WORK/try.gen"
"$PROFDATA" merge -o "$WORK/try.profdata" "$WORK/try"
rustc -O --target "$TRIPLE" "-Cprofile-use=$WORK/try.profdata" -o "$WORK/try.use" "$WORK/try.rs"
"$WORK/try.use"; echo "PROFILES work here for $TRIPLE"

# build <arm> <commit> <rustflags>. With --target the flags reach the gateway and
# its crates, not the build scripts.
build() {
  local t0=$SECONDS tree="$WORK/tree-$2"
  [[ -d "$tree" ]] || git worktree add --detach "$tree" "$2^{commit}"
  ( cd "$tree"; RUSTFLAGS="$3" CARGO_TARGET_DIR="$WORK/$1" \
      cargo build --release --locked --target "$TRIPLE" --features "$FEATURES" )
  cp "$WORK/$1/$TRIPLE/release/mcp-gateway" "$WORK/$1.bin"
  echo "BUILD $1: $((SECONDS - t0)) s, $(stat -c %s "$WORK/$1.bin") bytes, commit $(git -C "$tree" rev-parse HEAD), sha256 $(sha256sum "$WORK/$1.bin" | cut -d' ' -f1)"
}

train() {
  local t0=$SECONDS
  build gen "$TIP" "-Cprofile-generate=$OUT/raw"
  python3 "$HERE/train.py" "$WORK/gen.bin" "$OUT/train"
  compgen -G "$OUT/raw/*.profraw" > /dev/null || { echo "void: no profile was written"; exit 1; }
  "$PROFDATA" merge -o "$OUT/tip.profdata" "$OUT/raw"
  "$PROFDATA" show --topn=15 "$OUT/tip.profdata"
  echo "PROFILE: $((SECONDS - t0)) s with its build"
}

if [[ "$MODE" == musl ]]; then
  train
  build pgo "$TIP" "-Cprofile-use=$OUT/tip.profdata"
  python3 "$HERE/train.py" "$WORK/pgo.bin" "$OUT/check"
  echo "MUSL: the profiled binary answers every training request"
  exit 0
fi

i=72
if [[ "$MODE" == proof ]]; then
  i=0
  build v350 v3.5.0 ""
  build v351 v3.5.1 ""
  build tip "$TIP" ""
  train
  build pgo "$TIP" "-Cprofile-use=$OUT/tip.profdata"
fi
[[ "$(sha256sum "$WORK"/{v350,v351,tip,pgo}.bin | cut -d' ' -f1 | sort -u | wc -l)" == 4 ]] \
  || { echo "void: two of the four binaries are the same"; exit 1; }

sed "s#\${WORKLOAD_FIXTURE}#$HERE/../workload/mcp_backend.py#" \
  "$HERE/../workload/gateway.workload.yaml" > "$OUT/gateway.yaml"
grep -q '^    command: "python3 /' "$OUT/gateway.yaml"; chmod 600 "$OUT/gateway.yaml"

echo "MACHINE $(uname -rm), $(nproc) cores, load $(cat /proc/loadavg)"
while read -r order; do
  i=$((i + 1))
  for arm in $order; do
    file="$OUT/$arm.$i"; mkdir "$file.home"
    env HOME="$file.home" RUST_LOG=error "$WORK/$arm.bin" --config "$OUT/gateway.yaml" --port "$PORT" > "$file.gw" 2>&1 & gw=$!
    timeout 60 sh -c "until curl -fsS http://127.0.0.1:$PORT/health > /dev/null 2>&1; do sleep 0.2; done"
    # Three quiet seconds after the warm-up, as in the earlier runs.
    python3 "$HERE/count_client.py" "$PORT" --parts 3 --before "sleep 3" > "$file.json"
    kill "$gw"; wait "$gw" || true
  done
done < <(python3 -c 'import itertools as t
for _ in range(3):
    for o in t.permutations(("v350", "v351", "tip", "pgo")): print(*o)')
echo "ROUNDS done: $i"
if [[ "$MODE" == proof ]]; then exit 0; fi
for ((i = 1; i <= 12; i++)); do
  if ((i % 2)); then order="tip pgo"; else order="pgo tip"; fi
  for arm in $order; do python3 "$HERE/train.py" "$WORK/$arm.bin" "$OUT/side/$arm.$i" > "$OUT/side.$arm.$i.json"; done
done
echo "MACHINE load $(cat /proc/loadavg)"
python3 "$HERE/pgo_grade.py" "$WORK/tree-$TIP/benchmarks/workload/eval_workload.py" "$OUT"
