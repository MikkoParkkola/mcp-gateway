#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# Throwaway: follow "TLS / mTLS" in docs/DEPLOYMENT.md, commands taken from the
# page itself, from a certificate generation made by the published 3.5.7.
#   cert-rollout-run.sh NEW_BIN_DIR OLD_BIN_DIR OLD_DOC PYTHON
set -euo pipefail

new_bin=$1 old_bin=$2 old_doc=$3 python=$4
doc="$PWD/docs/DEPLOYMENT.md"
client="$PWD/scripts/dev/cert-rollout-client.py"
work="$(mktemp -d)"
live=/etc/mcp-gateway/tls
port=39471
export RUN_TOKEN=rollout-example
pid=""
failures=()
# A failed check is listed at the end; the script goes on after it.
fail() { echo "FAILED CHECK: $1"; failures+=("$1"); }
finish() {
  local status=$?
  [[ -z "$pid" ]] || kill "$pid" 2>/dev/null || true
  printf '\n===== %d failed checks, script status %d\n' "${#failures[@]}" "$status"
  if ((${#failures[@]})); then printf 'FAILED: %s\n' "${failures[@]}"; exit 1; fi
  exit "$status"
}
trap finish EXIT
cd "$work"

say() { printf '\n===== %s\n' "$*"; }

# block TEXT FILE: the first bash block after the line that holds TEXT.
block() {
  awk -v after="$1" 'index($0, after) {on=1} on && /^```bash$/ {p=1; next} p && /^```$/ {exit} p' "$2"
}

accepted() {
  local what=$1; shift
  if "$@" >out.txt 2>&1; then echo "ACCEPTED as expected: $what"; cat out.txt
  else cat out.txt; tail -n 40 gateway.log 2>/dev/null || true; fail "refused: $what"; fi
}

# refused WHAT PATTERN COMMAND...: it fails, and its output matches PATTERN.
refused() {
  local what=$1 pattern=$2; shift 2
  if "$@" >out.txt 2>&1; then cat out.txt; fail "accepted: $what"; return; fi
  cat out.txt
  if grep -qiE "$pattern" out.txt; then echo "REFUSED as expected: $what"
  else fail "refused for another reason: $what"; fi
}

# report WHAT COMMAND...: print the outcome, judge nothing.
report() {
  local what=$1 status=0; shift
  "$@" >out.txt 2>&1 || status=$?
  echo "REPORT exit $status: $what"; cat out.txt
}

stop() {
  [[ -z "$pid" ]] && return
  kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true
  pid=""
}

# restart CA CERT KEY: the documented mtls block with these paths.
restart() {
  stop
  cat >gateway.yaml <<YAML
server:
  host: "127.0.0.1"
  port: $port
security:
  transparency_log:
    enabled: true
    path: "$work/audit/transparency.jsonl"
auth:
  enabled: true
  bearer_token: "$RUN_TOKEN"
mtls:
  enabled: true
  ca_cert: $1
  server_cert: $2
  server_key: $3
  require_client_cert: true
YAML
  chmod 600 gateway.yaml
  HOME="$work" "$new_bin/mcp-gateway" --config gateway.yaml >gateway.log 2>&1 &
  pid=$!
  for _ in $(seq 1 150); do
    kill -0 "$pid" 2>/dev/null || { cat gateway.log; fail "the gateway exited: ca_cert $1, server_cert $2"; return; }
    if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
      echo "gateway restarted: ca_cert $1, server_cert $2"; return
    fi
    sleep 0.2
  done
  cat gateway.log; fail "the gateway never listened: ca_cert $1, server_cert $2"
}

mcp() { "$python" "$client" "$1" "$2" "$3" "$4" "$port"; }

say "Versions"
"$new_bin/mcp-gateway" --version; "$old_bin/mcp-gateway" --version; openssl version; "$python" --version
for action in init-ca issue-server issue-client; do "$new_bin/mcp-gateway" tls "$action" --help; done

say "Existing deployment: the commands of the 3.5.7 page, by 3.5.7"
block '## TLS / mTLS' "$old_doc" >old.sh; cat old.sh
PATH="$old_bin:$PATH" bash -euo pipefail old.sh
find "$live" -type f -exec ls -l {} +
old_client=$live/clients/claude-code-agent
report "openssl -x509_strict on the 3.5.7 chain" \
  openssl verify -x509_strict -purpose sslserver -CAfile $live/ca.crt $live/server.crt
restart $live/ca.crt $live/server.crt $live/server.key
accepted "existing client, before anything changes" mcp compat $live/ca.crt $old_client.crt $old_client.key

say "Step 1: the page's commands, in the new directory ./tls-next"
block '## TLS / mTLS' "$doc" | sed "s#$live#./tls-next#g" >new.sh; cat new.sh
PATH="$new_bin:$PATH" bash -euo pipefail new.sh
find tls-next -type f -exec ls -l {} +
new_client=tls-next/clients/claude-code-agent
openssl x509 -in tls-next/ca.crt -noout -ext keyUsage,basicConstraints
openssl x509 -in tls-next/server.crt -noout -ext authorityKeyIdentifier,subjectAltName,extendedKeyUsage
openssl x509 -in $new_client.crt -noout -ext authorityKeyIdentifier,extendedKeyUsage

say "Check 1: the page's strict openssl commands"
block 'Check a new generation before deploying it' "$doc" >verify.sh; cat verify.sh
grep -c -- '-x509_strict' verify.sh
accepted "the new server and client chains, strict" bash -euo pipefail verify.sh
refused "a host name the certificate does not hold" 'hostname mismatch' \
  openssl verify -x509_strict -purpose sslserver -verify_hostname other.company.com \
  -CAfile tls-next/ca.crt tls-next/server.crt
refused "the new server certificate under the old CA" 'unable to get|signature failure|verification failed' \
  openssl verify -x509_strict -purpose sslserver -CAfile $live/ca.crt tls-next/server.crt
refused "the client certificate used as a server's" 'purpose' \
  openssl verify -x509_strict -purpose sslserver -CAfile tls-next/ca.crt $new_client.crt
refused "the server certificate used as a client's" 'purpose' \
  openssl verify -x509_strict -purpose sslclient -CAfile tls-next/ca.crt tls-next/server.crt

say "Step 2: a trust bundle with both CAs, old leaf certificates kept"
grep -m1 '^ *cat .*> bundle\.crt$' "$doc" >bundle.sh; cat bundle.sh
bash -euo pipefail bundle.sh
cat tls-next/ca.crt $live/ca.crt >bundle-new-first.crt
restart "$work/bundle.crt" $live/server.crt $live/server.key
accepted "existing client, bundle as its trust" mcp compat bundle.crt $old_client.crt $old_client.key
accepted "existing client, still trusting only the old CA" mcp compat $live/ca.crt $old_client.crt $old_client.key
refused "existing client, its bundle with the new CA first" 'certificate signature failure' \
  mcp compat bundle-new-first.crt $old_client.crt $old_client.key
restart "$work/bundle-new-first.crt" $live/server.crt $live/server.key
accepted "existing client, the gateway's bundle with the new CA first" \
  mcp compat bundle.crt $old_client.crt $old_client.key
accepted "new client certificate, the gateway's bundle with the new CA first" \
  mcp compat bundle.crt $new_client.crt $new_client.key

say "Step 3: the new server certificate, and check 2: Python with its strict defaults"
restart "$work/bundle.crt" "$work/tls-next/server.crt" "$work/tls-next/server.key"
accepted "strict client, new certificate, bundle" mcp strict bundle.crt $new_client.crt $new_client.key
accepted "strict client, new certificate, bundle with the new CA first" \
  mcp strict bundle-new-first.crt $new_client.crt $new_client.key
accepted "strict client, new certificate, new CA only" mcp strict tls-next/ca.crt $new_client.crt $new_client.key
accepted "existing client, old certificate, bundle" mcp compat bundle.crt $old_client.crt $old_client.key
export HOST_NAME=other.company.com
refused "strict client, same live gateway, a name its certificate lacks" 'Hostname mismatch' \
  mcp strict tls-next/ca.crt $new_client.crt $new_client.key
unset HOST_NAME
refused "strict client that trusts only the old CA" 'CERTIFICATE_VERIFY_FAILED' \
  mcp strict $live/ca.crt $new_client.crt $new_client.key
no_entry='alert|certificate required|reset|broken pipe|EOF|closed'
refused "strict client without a certificate" "$no_entry" mcp strict tls-next/ca.crt - -
sed 's#\./tls-next#./stranger#g' new.sh >stranger.sh
PATH="$new_bin:$PATH" bash -euo pipefail stranger.sh >/dev/null
refused "strict client with a certificate from another CA" "$no_entry" \
  mcp strict tls-next/ca.crt stranger/clients/claude-code-agent.crt stranger/clients/claude-code-agent.key

say "Step 4: roll back to the old certificate paths, both CAs still trusted"
restart "$work/bundle.crt" $live/server.crt $live/server.key
accepted "the original client with its old certificate" mcp compat bundle.crt $old_client.crt $old_client.key
refused "a client that trusts only the new CA" 'CERTIFICATE_VERIFY_FAILED' \
  mcp compat tls-next/ca.crt $old_client.crt $old_client.key
report "strict client against the old chain" mcp strict bundle.crt $new_client.crt $new_client.key

say "Step 5: forward again, then the old CA is no longer trusted"
restart "$work/tls-next/ca.crt" "$work/tls-next/server.crt" "$work/tls-next/server.key"
accepted "strict client, new certificate" mcp strict tls-next/ca.crt $new_client.crt $new_client.key
refused "the old client certificate" "$no_entry" mcp compat tls-next/ca.crt $old_client.crt $old_client.key
stop
say "The script reached its end"
