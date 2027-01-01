#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
#
# check-unlocked-install.sh BINARY
#
# Starts BINARY with the key server enabled and passes only when it serves and
# a client that connects sees at least one tool.
# The key server's startup runs the email-hash self-check before any key is
# read, and refuses to start when normalization no longer gives its known
# answers. Run on a binary from `cargo install` without the lock file, this is
# the check that the dependencies a user's install resolves today still give
# the frozen email hash.
set -euo pipefail

bin=${1:?usage: check-unlocked-install.sh BINARY}
dir=$(mktemp -d)
pid=
cleanup() {
  if [ -n "$pid" ]; then
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  fi
  # The CI job uploads the log; the temp dir goes with this script.
  if [ -n "${UNLOCKED_INSTALL_LOG:-}" ] && [ -f "$dir/gateway.log" ]; then
    cp "$dir/gateway.log" "$UNLOCKED_INSTALL_LOG" || true
  fi
  rm -rf "$dir"
}
trap cleanup EXIT

home="$dir/home"
mkdir -p "$home" "$dir/state"
log="$dir/gateway.log"
config="$dir/gateway.yaml"
# The shape tests/b2_single_replica_state.rs starts: the key server needs the
# audit log, and the task store goes to the temp dir.
cat > "$config" <<EOF
server:
  host: 127.0.0.1
  port: 0
auth:
  enabled: false
key_server:
  enabled: true
security:
  transparency_log:
    enabled: true
    path: $dir/audit/transparency.jsonl
tasks:
  store_dir: $dir/tasks
EOF
chmod 600 "$config"

# The log exists before the start. The redirect below opens it in the background
# child, and under load the first poll can run before that child does: reading a
# missing file fails under set -e, and the script would exit having printed
# nothing: a merge train's cheap gate saw exactly that on 2026-11-16 (exit 1,
# empty output, load 10.1). Nothing outside this script can delay the child's
# open, so no self-test row can reproduce this; the guarantee is structural and
# rests on this line.
: > "$log"

# An isolated home on every lookup path, so nothing reads or writes the
# runner's own; RUST_LOG keeps the info-level banner the wait reads.
HOME="$home" USERPROFILE="$home" MCP_GATEWAY_TEST_HOME_DIR="$home" \
  XDG_CONFIG_HOME="$home/.config" XDG_DATA_HOME="$home/.local/share" \
  XDG_STATE_HOME="$home/.local/state" MCP_GATEWAY_CONFIG_DIR="$dir/state" DO_NOT_TRACK=1 \
  RUST_LOG=info "$bin" --config "$config" < /dev/null > "$log" 2>&1 &
pid=$!

fail() {
  echo "::error::$1"
  echo "--- gateway log ---"
  cat "$log"
  exit 1
}

# The wait, in seconds (the self-test shortens it).
wait_s=${UNLOCKED_INSTALL_WAIT:-120}
deadline=$((SECONDS + wait_s))
port=
while :; do
  if ! kill -0 "$pid" 2>/dev/null; then
    status=0
    wait "$pid" || status=$?
    pid=
    fail "the installed gateway exited (status $status) before serving; a refusal by the email-hash self-check names the known answer that missed"
  fi
  # Only complete lines: a last line without its newline may be mid-write, and
  # a prefix such as `port=39` would read as a wrong port. One read per poll:
  # testing the last byte and then reading again is two snapshots, and the
  # binary can write an unterminated line between them. The x keeps a trailing
  # newline that $(...) would strip.
  snap=$(cat "$log"; printf x)
  snap=${snap%x}
  case $snap in
    *$'\n') text=$snap ;;           # every line complete
    *$'\n'*) text=${snap%$'\n'*} ;; # drop the unterminated last line
    *) text= ;;                     # one line, still being written
  esac
  # The bound port from the `Listening` banner, colour codes removed.
  port=$(printf '%s\n' "$text" | sed -E 's/\x1b\[[0-9;]*m//g' | grep 'Listening' | grep -oE 'port=[0-9]+' | tail -n 1 | cut -d= -f2 || true)
  # Both, in one wait: serving, and the line `start_key_server` logs only after
  # `email_hash::self_check()` passed (a failing check stops the start).
  if [ -n "$port" ] &&
    grep -q 'Key server enabled' <<< "$text" &&
    curl -fsS --max-time 5 "http://127.0.0.1:$port/livez" > /dev/null 2>&1; then
    break
  fi
  if [ "$SECONDS" -ge "$deadline" ]; then
    fail "within $wait_s s the installed gateway did not both answer /livez and log that its key server started (the email-hash self-check runs only when it starts)"
  fi
  sleep 1
done

# Serving is not enough: a client must be let in and see tools. One session, each answer a JSON-RPC result.
tools=$(python3 - "$port" 2>&1 <<'PY'
import http.client, json, sys

session = {}


def call(method, params, id=None):
    message = {"jsonrpc": "2.0", "method": method, "params": params} | ({} if id is None else {"id": id})
    connection = http.client.HTTPConnection("127.0.0.1", int(sys.argv[1]), timeout=30)
    connection.request("POST", "/mcp", json.dumps(message), {
        "Content-Type": "application/json", "Accept": "application/json, text/event-stream", **session})
    response = connection.getresponse()
    if response.getheader("Mcp-Session-Id"):
        session["Mcp-Session-Id"] = response.getheader("Mcp-Session-Id")
    raw = response.read().decode()
    if not 200 <= response.status < 300:
        sys.exit(f"{method} was refused (HTTP {response.status}): {raw[:600]}")
    if id is None:
        return None
    # Plain JSON, or an event stream with the answer on a `data:` line.
    for line in raw.splitlines():
        line = line.removeprefix("data:").strip()
        answer = json.loads(line) if line.startswith("{") else {}
        if answer.get("id") == id and isinstance(answer.get("result"), dict):
            return answer["result"]
    sys.exit(f"{method} answered with an error (HTTP {response.status}): {raw[:600]}")


client = {"name": "packaged-crate-check", "version": "0"}
hello = call("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": client}, 1)
session["MCP-Protocol-Version"] = hello["protocolVersion"]
call("notifications/initialized", {})
tools = call("tools/list", {}, 2).get("tools")
if not (isinstance(tools, list) and tools and all(isinstance(t, dict) and t.get("name") for t in tools)):
    sys.exit(f"tools/list gave no list of named tools: {str(tools)[:600]}")
print(len(tools))
PY
) || fail "the installed gateway serves, but not a client: $tools"

echo "ok: the installed gateway started its key server (email-hash self-check passed), answered /livez on port $port and listed $tools tools"
