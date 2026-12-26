# Read by lto.sh names, which sets HERE, OUT, WORK, PORT and start(). Perf is
# used as in names.sh: every counter is open during the timed calls alone, user
# side only, so the quiet seconds and the waiting are not counted.
# shellcheck shell=bash
# shellcheck disable=SC2154
ROUNDS=21; CALLS=300
SAMPLED='cycles/period=200003/u,instructions/period=100003/u,cache-misses/period=2003/u'
COUNTED=cycles:u,instructions:u,cache-misses:u,cycles:k,instructions:k

sudo apt-get update -q
sudo apt-get install -y -q "linux-tools-$(uname -r)" libc6-dbg
sudo sysctl kernel.perf_event_max_sample_rate=100000
sudo sysctl kernel.perf_cpu_time_max_percent=0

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

# pass <arm> <stat|idle|rec> <round>
pass() {
  local file="$OUT/$1.$2.$3" on off=true
  start "$WORK/$1.sym" "$file"
  case "$2" in
    stat) on="$(perf_on stat "$file" -x "';'" -e "$COUNTED" -p "$gw")"; off="$(perf_off "$file")" ;;
    # Two seconds without a call: what the gateway burns by itself.
    idle) on="$(perf_on stat "$file" -x "';'" -e "$COUNTED" -p "$gw"); sleep 2; $(perf_off "$file")" ;;
    rec) on="$(perf_on record "$file" -N -e "$SAMPLED" -p "$gw")"; off="$(perf_off "$file")" ;;
  esac
  python3 "$HERE/count_client.py" "$PORT" --calls "$CALLS" --before "$on" --after "$off" > "$file.json" \
    || { cat "$file.log"; exit 1; }
  kill "$gw"; wait "$gw" || true
  if [[ "$2" == rec ]]; then
    sudo perf script -i "$file" -F event,ip,sym,dso 2> "$file.err" | c++filt > "$file.txt"
  fi
}

read -ra ARMS <<< "${NAME_ARMS:-v351 thin}"
KINDS=()
for arm in "${ARMS[@]}"; do KINDS+=("$arm stat"); done
for arm in "${ARMS[@]}"; do KINDS+=("$arm rec"); done
for ((i = 1; i <= ROUNDS; i++)); do
  for ((k = 0; k < ${#KINDS[@]}; k++)); do
    read -r arm kind <<< "${KINDS[(i + k) % ${#KINDS[@]}]}"
    pass "$arm" "$kind" "$i"
  done
  if ((i <= 7)); then for arm in "${ARMS[@]}"; do pass "$arm" idle "$i"; done; fi
done
sudo chmod -R a+r "$OUT"
python3 "${NAME_READ:-$HERE/lto_read.py}" names "$OUT"
