#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# sign_in_keyring_row.sh <mcp-gateway binary>: the real program puts the key for saved sign-ins into the real
# Linux keyring and reads it back in a new process. It is the only automated run of `os_store`
# (src/oauth/storage/system_keys.rs) that gets a store.
#
# Run by the linux-keychain job of ci.yml and nowhere else. All values are made up, and the sign-in is past its end,
# so no call reaches the network. A failed check prints its name, never a file's content.
set -euo pipefail

if [ "${GITHUB_ACTIONS:-}" != true ] || [ "${MCP_GW_CI_KEYRING_ROW:-}" != 1 ]; then
  echo "sign-in keyring row: runs only in the linux-keychain CI job" >&2
  exit 64
fi

fail() {
  echo "::error::sign-in keyring row, failed check: $1"
  exit 1
}

for tool in dbus-run-session gdbus gnome-keyring-daemon jq secret-tool; do
  command -v "$tool" >/dev/null || fail "$tool is installed"
done
bin="$1"
[ -x "$bin" ] || fail "the program is there"

# Everything below runs in a private D-Bus session, with a throwaway keyring that ends with it.
if [ "${2:-}" != in-session ]; then
  exec dbus-run-session -- "$0" "$bin" in-session
fi
printf 'ci' | gnome-keyring-daemon --unlock --components=secrets >/dev/null || fail "the keyring starts"

home="$(mktemp -d "$RUNNER_TEMP/sign-in-row.XXXXXX")"
folder="$home/.mcp-gateway/oauth"
active="$folder/sign_in_key.json"

# The keyring entry the active-key file names; nothing when there is none.
entry() {
  local id
  id="$(jq -er .key_id "$active" 2>/dev/null)" || return 0
  [[ "$id" =~ ^[0-9a-f]{16}$ ]] || return 0
  echo "mcp-gateway.sign-in-key.$id"
}

# This row's own entry, by its name.
delete_entry() {
  local name
  name="$(entry)"
  [ -z "$name" ] || secret-tool clear -- service "$name"
}

clean_up() {
  delete_entry || echo "::warning::sign-in keyring row: its entry was not deleted"
  rm -rf "$home"
}
trap clean_up EXIT

gdbus call --session --dest org.freedesktop.secrets --object-path /org/freedesktop/secrets \
  --method org.freedesktop.DBus.Peer.Ping >/dev/null 2>&1 || fail "the keyring service answers"

umask 077
mkdir -p "$folder" "$home/caps"
name="$(printf 'rowprobe:rowprobe' | sha256sum | cut -c1-16)"
plain="$folder/${name}_tokens.json"
sealed="$folder/${name}_sign_in.sealed.json"
token="made-up-row-value"
printf '{"access_token":"%s","expires_at":1}' "$token" >"$plain"
printf 'secrets:\n  store: auto\n' >"$home/gateway.yaml"
cat >"$home/caps/row_probe.yaml" <<'YAML'
name: row_probe
description: probe
schema:
  input:
    type: object
    properties: {}
auth:
  required: true
  type: bearer
  key: oauth:rowprobe
providers:
  primary:
    service: rest
    config:
      base_url: https://capability.invalid
      path: /items
      method: GET
YAML

# One start of the program. It always ends with an error, because the sign-in is past its end; the checks read which.
start() {
  env -u MCP_GATEWAY_TEST_HOME_DIR -u MCP_GATEWAY_CONFIG_DIR -u MCP_GATEWAY_SECRETS__STORE \
    HOME="$home" XDG_CONFIG_HOME="$home/.config" XDG_DATA_HOME="$home/.local/share" \
    XDG_STATE_HOME="$home/.local/state" DO_NOT_TRACK=1 \
    "$bin" --config "$home/gateway.yaml" cap test "$home/caps/row_probe.yaml" --args '{}' </dev/null 2>&1 || true
}

start >/dev/null
[ -f "$sealed" ] || fail "the sign-in is encrypted"
[ ! -e "$plain" ] || fail "the unencrypted file is gone"
found=0
grep -rqF -- "$token" "$folder" || found=$?
[ "$found" -eq 1 ] || fail "no file holds the token"

key="$(entry)"
[ -n "$key" ] || fail "a file names the key"
length="$(secret-tool lookup -- service "$key" | base64 -d | wc -c)" || fail "the keyring holds the key"
[ "$length" -eq 32 ] || fail "the key has 32 bytes"

[[ "$(start)" == *"is expired"* ]] || fail "a new process opens the sign-in"

delete_entry || fail "the entry can be deleted"
[[ "$(start)" == *"was encrypted with another key"* ]] || fail "without the entry the sign-in does not open"

# The entry is gone already: without this file the clean-up looks for none.
rm -f "$active"
echo "sign-in keyring row: every check passed"
