#!/usr/bin/env bash
# Throwaway branch only. Diagnostic, grades nothing. What a profile-guided build
# of the line tip saves a call: pgo.sh <out>. Arms: old = v3.5.0, tip = the line
# tip, pgo = the same tree built from a profile, tip2 = the binary of tip again,
# so tip2 minus tip shows what this method reports when nothing differs.
# The profile never sees the measured request (a JSON-only tools/call): it comes
# from initialize, tools/list and calls answered as an event stream.
# Only Rust code is profiled; the C and assembly dependencies are built as before.
set -euo pipefail

HERE="$(CDPATH= cd -- "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="${1:?output dir required}"; mkdir -p "$OUT/raw"
WORK="$HOME/pgo"; mkdir -p "$WORK"
PORT=29470; ROUNDS=48 # twice each of the 24 orders of four arms
OLD=v3.5.0; TIP=08995ab321da6f2979d40651a55ceaf2779267b2
FEATURES=a2a,webui,config-export,cost-governance,firewall,discovery,semantic-search,tool-profiles,metrics
TRIPLE="$(rustc -vV | sed -n 's/^host: //p')"
PROFDATA="$(rustc --print sysroot)/lib/rustlib/$TRIPLE/bin/llvm-profdata"

# Before an hour of builds: does this toolchain write, merge and use a profile?
echo 'fn main() { println!("{}", std::env::args().count()); }' > "$WORK/try.rs"
rustc -O "-Cprofile-generate=$WORK/try" -o "$WORK/try.gen" "$WORK/try.rs"
"$WORK/try.gen"
"$PROFDATA" merge -o "$WORK/try.profdata" "$WORK/try"
rustc -O "-Cprofile-use=$WORK/try.profdata" -o "$WORK/try.use" "$WORK/try.rs"
"$WORK/try.use"; echo "PROFILES work here"

git worktree add --detach "$WORK/old-tree" "$OLD^{commit}"
git worktree add --detach "$WORK/tip-tree" "$TIP^{commit}"

# build <arm> <tree> <rustflags>. With --target the flags reach the gateway and
# its crates, not the build scripts.
build() {
  local t0=$SECONDS
  ( cd "$WORK/$2"; RUSTFLAGS="$3" CARGO_TARGET_DIR="$WORK/$1" \
      cargo build --release --locked --target "$TRIPLE" --features "$FEATURES" )
  cp "$WORK/$1/$TRIPLE/release/mcp-gateway" "$WORK/$1.bin"
  echo "BUILD $1: $((SECONDS - t0)) s, $(stat -c %s "$WORK/$1.bin") bytes, commit $(git -C "$WORK/$2" rev-parse HEAD), sha256 $(sha256sum "$WORK/$1.bin" | cut -d' ' -f1)"
}

sed "s#\${WORKLOAD_FIXTURE} --protocol-version echo#$HERE/progress_backend.py#" \
  "$HERE/../workload/gateway.workload.yaml" > "$OUT/gateway.yaml"
grep -q progress_backend.py "$OUT/gateway.yaml"; chmod 600 "$OUT/gateway.yaml"

# serve <binary> <name>: a new gateway with its own home, ready for calls; sets GW.
serve() {
  mkdir "$OUT/$2.home"
  env HOME="$OUT/$2.home" RUST_LOG=error "$1" --config "$OUT/gateway.yaml" --port "$PORT" > "$OUT/$2.gw" 2>&1 & GW=$!
  timeout 60 sh -c "until curl -fsS http://127.0.0.1:$PORT/health > /dev/null 2>&1; do sleep 0.2; done"
}
stop() { kill "$GW"; wait "$GW" || true; }

build old old-tree ""
build tip tip-tree ""
build gen tip-tree "-Cprofile-generate=$OUT/raw"

t0=$SECONDS
serve "$WORK/gen.bin" train
python3 "$HERE/count_client.py" "$PORT" --op init
python3 "$HERE/count_client.py" "$PORT" --op list
# In parts: the configured limit is 500 calls a second.
for _ in 1 2 3 4 5 6; do
  python3 "$HERE/count_client.py" "$PORT" --stream --progress
  sleep 1
done
stop
ls -l "$OUT/raw"
compgen -G "$OUT/raw/*.profraw" > /dev/null || { echo "void: no profile was written"; cat "$OUT/train.gw"; exit 1; }
"$PROFDATA" merge -o "$OUT/tip.profdata" "$OUT/raw"
"$PROFDATA" show "$OUT/tip.profdata"
echo "TRAINING: $((SECONDS - t0)) s"

build pgo tip-tree "-Cprofile-use=$OUT/tip.profdata"
[[ "$(sha256sum "$WORK"/{old,tip,pgo}.bin | cut -d' ' -f1 | sort -u | wc -l)" == 3 ]] \
  || { echo "void: two of the three binaries are the same"; exit 1; }
cp "$WORK/tip.bin" "$WORK/tip2.bin"

echo "MACHINE $(uname -rm), $(nproc) cores, load $(cat /proc/loadavg)"
i=0
while read -r order; do
  i=$((i + 1))
  for arm in $order; do
    serve "$WORK/$arm.bin" "$arm.$i"
    # Three quiet seconds after the warm-up, as in names.sh.
    python3 "$HERE/count_client.py" "$PORT" --before "sleep 3" > "$OUT/$arm.$i.json"
    stop
  done
done < <(python3 -c 'import itertools as t
for _ in range(2):
    for o in t.permutations(("old", "tip", "pgo", "tip2")): print(*o)')
[[ "$i" == "$ROUNDS" ]] || { echo "void: $i rounds, not $ROUNDS"; exit 1; }
echo "MACHINE load $(cat /proc/loadavg)"

python3 - "$OUT" "$ROUNDS" <<'PY'
import json, math, statistics as st, sys
out, rounds = sys.argv[1], int(sys.argv[2])
ms = {arm: [json.load(open(f"{out}/{arm}.{i}.json"))["wall_ms_median"] for i in range(1, rounds + 1)]
      for arm in ("old", "tip", "pgo", "tip2")}
for arm, v in ms.items():
    print(f"ELAPSED {arm:4} {st.median(v):.4f} ms a call [{min(v):.4f}..{max(v):.4f}]")
for a, b in (("old", "tip"), ("old", "pgo"), ("tip", "pgo"), ("tip", "tip2")):
    gap = [y - x for x, y in zip(ms[a], ms[b])]
    print(f"PAIRED {b} minus {a}: {st.fmean(gap):+.4f} ms a call, ±{2 * st.stdev(gap) / math.sqrt(rounds):.4f}"
          f" (two standard errors), {st.fmean(gap) / st.fmean(ms[a]):+.1%}")
PY
