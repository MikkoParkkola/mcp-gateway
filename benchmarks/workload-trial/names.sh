#!/usr/bin/env bash
# Throwaway branch only. Diagnostic, grades nothing. Which functions the user
# cycles, instructions and cache misses of a call go to, by symbol: names.sh <out>.
# old = v3.5.0, new = 376cc01197, sys = new on the system's allocator, as old is.
# oldfp and newfp are old and new again with frame pointers, for call chains only.
# Every counter is open during the timed calls alone.
set -euo pipefail

HERE="$(CDPATH= cd -- "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="${1:?output dir required}"; mkdir -p "$OUT"
TREES="$HOME/names"; PORT=29470; CALLS=300; ROUNDS=21
FEATURES=a2a,webui,config-export,cost-governance,firewall,discovery,semantic-search,tool-profiles,metrics
# Fixed periods, so samples times period is a count. names.py has the same.
SAMPLED='cycles/period=200003/u,instructions/period=100003/u,cache-misses/period=2003/u'
COUNTED=cycles:u,instructions:u,cache-misses:u,cycles:k,instructions:k

sudo apt-get update -q
# libc6-dbg names the functions inside malloc and free.
sudo apt-get install -y -q "linux-tools-$(uname -r)" libc6-dbg binutils
sudo sysctl -q kernel.perf_cpu_time_max_percent=0 kernel.perf_event_max_sample_rate=100000

# perf_on <record|stat> <file> <options...>: the shell lines that start perf
# switched off on process GW, and switch it on; perf_off ends it.
perf_on() {
  local kind="$1" file="$2"; shift 2
  rm -f "$file.ctl" "$file.ack"; mkfifo "$file.ctl" "$file.ack"
  echo "sudo perf $kind $* -D -1 --control fifo:$file.ctl,$file.ack -o $file > $file.log 2>&1 &
    sleep 3
    timeout 60 sh -c 'echo enable > $file.ctl' && timeout 60 head -n 1 $file.ack > /dev/null"
}
perf_off() {
  echo "timeout 60 sh -c 'echo disable > $1.ctl' && timeout 60 head -n 1 $1.ack > /dev/null
    sudo pkill -INT -x perf
    timeout 60 sh -c 'while pgrep -x perf > /dev/null; do sleep 0.1; done'"
}

# Before half an hour of builds: does this machine take these exact options?
python3 -c 'while True: sum(list(range(3000000)))' & probe=$!
sh -ec "$(perf_on record "$OUT/try.rec" -N -e "$SAMPLED" -p "$probe"); sleep 1; $(perf_off "$OUT/try.rec")" \
  || { cat "$OUT/try.rec.log"; exit 1; }
sh -ec "$(perf_on stat "$OUT/try.stat" -x "';'" -e "$COUNTED" -p "$probe"); sleep 1; $(perf_off "$OUT/try.stat")" \
  || { cat "$OUT/try.stat.log"; exit 1; }
kill "$probe"
sudo perf script -i "$OUT/try.rec" -F event,ip,sym,dso > "$OUT/try.txt"
for event in cycles instructions cache-misses; do
  grep -q "$event" "$OUT/try.txt" || { echo "void: no $event sample"; head "$OUT/try.txt"; exit 1; }
done
if grep -q "not supported" "$OUT/try.stat"; then echo "void: a counter is missing"; cat "$OUT/try.stat"; exit 1; fi
sudo cat "$OUT/try.stat"; echo "PERF works here"

declare -A REF=([old]=v3.5.0 [new]=376cc01197 [sys]=376cc01197 [nothp]=376cc01197 [oldfp]=v3.5.0 [newfp]=376cc01197)
for arm in old new sys nothp oldfp newfp; do
  tree="$TREES/$arm"
  git worktree add --detach "$tree" "${REF[$arm]}^{commit}"
  if [[ "$arm" == sys ]]; then
    sed -i '/^mod allocator;$/d' "$tree/src/main.rs"
    [[ "$(git -C "$tree" diff --numstat)" == $'0\t1\tsrc/main.rs' ]] || { echo "void: sys is not one line off"; exit 1; }
  fi
  if [[ "$arm" == nothp ]]; then
    sed -i '/^mimalloc = /s/default-features = false/default-features = false, features = ["no_thp"]/' "$tree/Cargo.toml"
    ( cd "$tree"; cargo tree --locked -e features -i libmimalloc-sys | grep no_thp ) || { echo "void: no_thp is not on"; exit 1; }
  fi
  flags=""; if [[ "$arm" == *fp ]]; then flags="-C force-frame-pointers=yes"; fi
  # The release profile strips the symbol table; keeping it changes no code.
  ( cd "$tree"; if [[ -n "$flags" ]]; then export RUSTFLAGS="$flags"; fi
    CARGO_PROFILE_RELEASE_STRIP=none cargo build --release --locked --features "$FEATURES" )
  bin="$tree/target/release/mcp-gateway"
  nm "$bin" > "$OUT/$arm.nm"
  own="$(grep -c -E ' [Tt] _?mi_(malloc|free|heap|page)' "$OUT/$arm.nm" || true)"
  echo "BINARY $arm commit $(git -C "$tree" rev-parse HEAD) sha256 $(sha256sum "$bin" | cut -d' ' -f1), mimalloc functions $own"
  case "$arm" in new|nothp|newfp) want=yes ;; *) want=no ;; esac
  has=no; if ((own > 0)); then has=yes; fi
  [[ "$has" == "$want" ]] || { echo "void: $arm has the wrong allocator"; exit 1; }
done
[[ "$(sha256sum "$TREES"/*/target/release/mcp-gateway | cut -d' ' -f1 | sort -u | wc -l)" == 6 ]] \
  || { echo "void: two of the six binaries are the same"; exit 1; }

sed "s#\${WORKLOAD_FIXTURE} --protocol-version echo#$HERE/progress_backend.py#" \
  "$HERE/../workload/gateway.workload.yaml" > "$OUT/gateway.yaml"
grep -q progress_backend.py "$OUT/gateway.yaml"; chmod 600 "$OUT/gateway.yaml"

# pass <arm> <bare|stat|idle|rec|chain> <round>: a new gateway, warm-up, calls.
pass() {
  local file="$OUT/$1.$2.$3" gw on off=true calls="$CALLS" build="$1" setting=(RUST_LOG=error)
  # thp: the very binary of new, told not to ask for huge pages.
  if [[ "$1" == thp ]]; then build=new; setting+=(MIMALLOC_ALLOW_THP=0); fi
  mkdir "$file.home"
  env HOME="$file.home" "${setting[@]}" "$TREES/$build/target/release/mcp-gateway" \
    --config "$OUT/gateway.yaml" --port "$PORT" > "$file.gw" 2>&1 & gw=$!
  timeout 60 sh -c "until curl -fsS http://127.0.0.1:$PORT/health > /dev/null 2>&1; do sleep 0.2; done"
  # Three quiet seconds in every kind, so that they differ by perf alone.
  case "$2" in
    bare) on="sleep 3" ;;
    stat) on="$(perf_on stat "$file" -x "';'" -e "$COUNTED" -p "$gw")" ;;
    # Two seconds without a call: what the gateway burns by itself.
    idle) on="$(perf_on stat "$file" -x "';'" -e "$COUNTED" -p "$gw"); sleep 2; $(perf_off "$file")" ;;
    rec) on="$(perf_on record "$file" -N -e "$SAMPLED" -p "$gw")" ;;
    chain) on="$(perf_on record "$file" -N -e cycles/period=200003/u --call-graph fp -p "$gw")" ;;
  esac
  case "$2" in stat|rec|chain) off="$(perf_off "$file")" ;; esac
  python3 "$HERE/count_client.py" "$PORT" --calls "$calls" --before "$on" --after "$off" > "$file.json" \
    || { cat "$file.log"; exit 1; }
  # Did the setting take, and does this machine hand out huge pages at all?
  grep -h -E '^(THP_enabled|VmRSS|AnonHugePages):' "/proc/$gw/status" "/proc/$gw/smaps_rollup" > "$file.pages"
  kill "$gw"; wait "$gw" || true
  case "$2" in
    rec) sudo perf script -i "$file" -F event,ip,sym,dso 2> "$file.err" | c++filt > "$file.txt" ;;
    chain) sudo perf script -i "$file" -F ip,sym,dso 2> "$file.err" | c++filt > "$file.txt" ;;
  esac
}

KINDS=("old stat" "new rec" "sys bare" "old rec" "new bare" "sys stat" "old bare" "new stat" "sys rec"
       "thp bare" "nothp stat" "thp rec" "nothp bare" "thp stat" "nothp rec" "oldfp bare" "newfp chain" "newfp bare" "oldfp chain")
echo "MACHINE $(uname -rm), $(nproc) cores, load $(cat /proc/loadavg), huge pages $(cat /sys/kernel/mm/transparent_hugepage/enabled)"
for ((i = 1; i <= ROUNDS; i++)); do
  # Each goes first in turn.
  for ((k = 0; k < ${#KINDS[@]}; k++)); do
    read -r arm kind <<< "${KINDS[(i + k) % ${#KINDS[@]}]}"
    pass "$arm" "$kind" "$i"
  done
  if ((i <= 7)); then for arm in old new sys thp nothp; do pass "$arm" idle "$i"; done; fi
done
echo "MACHINE load $(cat /proc/loadavg)"
sudo chmod -R a+r "$OUT"
python3 "$HERE/names.py" "$OUT" "$ROUNDS"
