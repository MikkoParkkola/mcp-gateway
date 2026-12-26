#!/usr/bin/env bash
# Throwaway branch only. Diagnostic, grades nothing for the release.
#   lto.sh first <out>  three arms: 3.5.1, the tip profiled as pgo.sh does it (thin),
#                       the same with full link-time optimisation (fat); the builds
#                       and rounds 1 to 72
#   lto.sh rest <out>   rounds 73 to 144, the requests by kind, and the verdict
#   lto.sh names <out>  cycles and instructions by function, 3.5.1 against thin
# Tip, training, client, configuration and rounds are those of pgo.sh, which stays
# frozen. One profile serves both arms. The rule is in lto_read.py.
set -euo pipefail

HERE="$(CDPATH= cd -- "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TIP="$(sed -n 's/^TIP="\([0-9a-f]\{40\}\)".*/\1/p' "$HERE/pgo.sh")"
[[ -n "$TIP" ]] || { echo "void: no tip in pgo.sh"; exit 1; }
MODE="${1:?first, rest or names}"; OUT="${2:?output dir required}"; mkdir -p "$OUT/raw"
WORK="$HOME/lto"; mkdir -p "$WORK"
PORT=29470
FEATURES="$(sed -n 's/^FEATURES=//p' "$HERE/pgo.sh")"
TRIPLE="$(rustc -vV | sed -n 's/^host: //p')"
PROFDATA="$(rustc --print sysroot)/lib/rustlib/$TRIPLE/bin/llvm-profdata"

# build <arm> <commit> <rustflags> <lto>. Every arm keeps its symbol table for
# names; the timed binary is that one stripped, as a release is.
build() {
  local t0=$SECONDS tree="$WORK/tree-$2" log="$WORK/$1.rustc"
  [[ -d "$tree" ]] || git worktree add --detach "$tree" "$2^{commit}"
  ( cd "$tree"; export RUSTC_WRAPPER="$WORK/measured" RUSTC_LOG_FILE="$log"
    RUSTFLAGS="$3" CARGO_TARGET_DIR="$WORK/$1" CARGO_PROFILE_RELEASE_STRIP=none CARGO_PROFILE_RELEASE_LTO="$4" \
      cargo build --release --locked --target "$TRIPLE" --features "$FEATURES" ) || return 1
  local took=$((SECONDS - t0))
  cp "$WORK/$1/$TRIPLE/release/mcp-gateway" "$WORK/$1.sym"
  strip -s -o "$WORK/$1.bin" "$WORK/$1.sym"
  # The compiler run for src/main.rs optimises across crates and links.
  echo "BUILD $1: $took s, lto $4, $(stat -c %s "$WORK/$1.bin") bytes stripped, commit $(git -C "$tree" rev-parse HEAD), sha256 $(sha256sum "$WORK/$1.bin" | cut -d' ' -f1)"
  grep -E ' --crate-name mcp_gateway .*src/main\.rs' "$log" | awk -v arm="$1" '{print "LINK STEP " arm ": peak " int($1 / 1024) " MiB, " $2 " s"}' \
    || echo "void: no compiler run for src/main.rs in the log of $1"
  sort -n "$log" | tail -n 1 | awk -v arm="$1" '{print "LARGEST COMPILER RUN " arm ": peak " int($1 / 1024) " MiB, " $2 " s"}'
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

if [[ "$MODE" == names ]]; then . "$HERE/lto_names.sh"; exit 0; fi

i=72
if [[ "$MODE" == first ]]; then
  i=0
  sudo apt-get update -q && sudo apt-get install -y -q time
  printf '%s\n' '#!/bin/sh' 'exec /usr/bin/time -a -o "$RUSTC_LOG_FILE" -f "%M %e %C" "$@"' > "$WORK/measured"
  chmod +x "$WORK/measured"
  free -m
  build v351 v3.5.1 "" thin
  build gen "$TIP" "-Cprofile-generate=$OUT/raw" thin
  python3 "$HERE/train.py" "$WORK/gen.sym" "$OUT/train"
  compgen -G "$OUT/raw/*.profraw" > /dev/null || { echo "void: no profile was written"; exit 1; }
  "$PROFDATA" merge -o "$OUT/tip.profdata" "$OUT/raw"
  rm -rf "$WORK/gen"
  build thin "$TIP" "-Cprofile-use=$OUT/tip.profdata" thin
  build fat "$TIP" "-Cprofile-use=$OUT/tip.profdata" fat || { echo "FAT DOES NOT BUILD on this machine"; free -m; exit 1; }
fi
[[ "$(sha256sum "$WORK"/{v351,thin,fat}.bin | cut -d' ' -f1 | sort -u | wc -l)" == 3 ]] \
  || { echo "void: two of the three binaries are the same"; exit 1; }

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
for _ in range(12):
    for o in t.permutations(("v351", "thin", "fat")): print(*o)')
echo "ROUNDS done: $i"
if [[ "$MODE" == first ]]; then exit 0; fi
for ((i = 1; i <= 12; i++)); do
  if ((i % 2)); then order="thin fat"; else order="fat thin"; fi
  for arm in $order; do python3 "$HERE/train.py" "$WORK/$arm.bin" "$OUT/side/$arm.$i" > "$OUT/side.$arm.$i.json"; done
done
echo "MACHINE load $(cat /proc/loadavg)"
python3 "$HERE/lto_read.py" times "$OUT" "$WORK/tree-$TIP/benchmarks/workload/eval_workload.py"
