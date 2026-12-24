#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# Rows for the -full image's npx, run inside the image by smoke-full-npx.sh.
# Each case starts the way the gateway starts a backend: a cleared environment
# with PATH, HOME and TMPDIR, its own npm_config_cache and working folder.
# With the argument read-only-tmp only the fallback row runs.
set -uo pipefail
FX=/fx
W="${HOME}/rows"                 # every case's folders live here
mkdir -p "${W}"
LOG="${W}/registry.log"
fails=0
pass() { echo "PASS  $1"; }
fail() { echo "FAIL  $1: $2"; fails=$((fails + 1)); }

if [ "${1:-}" = read-only-tmp ]; then
  # /tmp is read-only, HOME is writable: the project lands under HOME and the
  # program still runs from there.
  out="$(cd "${W}" && env -i PATH="${PATH}" HOME="${HOME}" TMPDIR=/tmp npm_config_cache="${W}/c" \
    npx -y "${FX}/pkgs/pid-probe.tgz" 2>&1)"
  if [[ ${out} == *PID=* ]] && [ -d "${HOME}/.cache/npx-run" ]; then pass "16 read-only /tmp: project under HOME, program ran"
  else fail "16 read-only /tmp" "${out}"; fi
  exit "$((fails > 0))"
fi

LOG="${LOG}" PKGS="${FX}/pkgs" TLS="${FX}/tls" node "${FX}/smoke-full-npx-registry.js" &
REGISTRY=$!
trap 'kill ${REGISTRY} 2>/dev/null' EXIT
sleep 1
R=http://127.0.0.1:4873/ S=http://127.0.0.1:4874/ R6=https://127.0.0.1:4877/
# HTTPS_PROXY to the logging proxy makes any request to registry.npmjs.org visible.
WATCH=(HTTPS_PROXY=http://127.0.0.1:4875/ NO_PROXY=127.0.0.1)
n=0
# run [env...] -- npx-args: one case; sets $out, $rc, $case (its folder).
run() {
  local envs=(); while [ "$1" != -- ]; do envs+=("$1"); shift; done; shift
  n=$((n + 1)); case="${W}/case${n}"; mkdir -p "${case}/cwd" "${case}/cache"; : > "${LOG}"
  out="$(cd "${CWD:-${case}/cwd}" && env -i PATH="${PATH}" HOME="${HOME}" TMPDIR="${TMPDIR:-/tmp}" \
    npm_config_cache="${case}/cache" "${envs[@]}" timeout 300 npx "$@" </dev/null 2>&1)"
  rc=$?
}
npmjs_requests() { grep -c 'CONNECT registry.npmjs.org' "${LOG}"; }
requests_to() { grep -c "^$1 " "${LOG}"; }

# 1. Pid: the program runs in the shim's process.
out="$(cd "${W}" && env -i PATH="${PATH}" HOME="${HOME}" TMPDIR=/tmp npm_config_cache="${W}/c1" \
  sh -c 'echo "SHIM=$$"; exec npx -y /fx/pkgs/pid-probe.tgz' 2>&1)"
shim="$(sed -n 's/^SHIM=//p' <<< "${out}")"; prog="$(sed -n 's/^PID=\([0-9]*\).*/\1/p' <<< "${out}")"
if [ -n "${shim}" ] && [ "${shim}" = "${prog}" ]; then pass "1 pid: the program keeps the shim's pid (${prog})"
else fail "1 pid" "shim ${shim:-?} program ${prog:-?}: ${out}"; fi

# 2. A dependency's install script runs (bcrypt fetches its native module).
run -- -y "${FX}/pkgs/parent-probe.tgz"
[[ ${out} == *HASH-OK* ]] && pass "2 dependency install script ran" || fail "2 dependency install script" "${out}"

# 3. ignore-scripts=true: no install script runs, and the program says so by failing.
run npm_config_ignore_scripts=true -- -y "${FX}/pkgs/parent-probe.tgz"
[[ ${out} != *HASH-OK* && ${out} == *bcrypt_lib.node* ]] && pass "3 ignore-scripts honoured" || fail "3 ignore-scripts" "${out}"

# 4. Private registry in the environment, unreachable: fails, nothing goes to npmjs.org.
run "${WATCH[@]}" npm_config_registry=http://127.0.0.1:4876/ -- -y pid-probe
[ "${rc}" != 0 ] && [ "$(npmjs_requests)" = 0 ] && pass "4 unreachable private registry: failed, 0 requests to npmjs.org" \
  || fail "4 unreachable private registry" "exit ${rc}, npmjs requests $(npmjs_requests): ${out}"

# 5. Scoped registry in the environment is used, nothing goes to npmjs.org.
run "${WATCH[@]}" "npm_config_@probe:registry=${S}" -- -y @probe/scoped
[[ ${out} == *SCOPED-OK* ]] && [ "$(requests_to 4874)" -gt 0 ] && [ "$(npmjs_requests)" = 0 ] \
  && pass "5 scoped registry from the environment" || fail "5 scoped registry" "$(cat "${LOG}") ${out}"

# 6. Tokens reach both registries; no file in the project, store or cache holds one.
run "${WATCH[@]}" npm_config_registry="${R}" "npm_config_//127.0.0.1:4873/:_authToken=TOKEN-R-6f1" \
  "npm_config_@probe:registry=${S}" "npm_config_//127.0.0.1:4874/:_authToken=TOKEN-S-6f1" -- -y -p pid-probe -p @probe/scoped scoped
auth="$(grep -c 'auth=present' "${LOG}")"
left="$(grep -rl 'TOKEN-[RS]-6f1' "${case}" "${TMPDIR:-/tmp}/npx-$(id -u)" 2>/dev/null | wc -l)"
[[ ${out} == *SCOPED-OK* ]] && [ "${auth}" -ge 2 ] && [ "${left}" = 0 ] && pass "6 tokens sent, none left in a file" \
  || fail "6 tokens" "auth ${auth}, files with a token ${left}: ${out}"
run npm_config_registry=http://127.0.0.1:4876/ "npm_config_//127.0.0.1:4876/:_authToken=TOKEN-F-6f1" -- -y pid-probe
left="$(grep -rl 'TOKEN-F-6f1' "${case}" "${TMPDIR:-/tmp}/npx-$(id -u)" 2>/dev/null | wc -l)"
[ "${rc}" != 0 ] && [ "${left}" = 0 ] && pass "6 failed install leaves no token in a file" || fail "6 token after a failure" "${left} files"

# 7. cafile from the environment, also relative to the caller's folder.
run npm_config_registry="${R6}" npm_config_cafile="${FX}/tls/ca.pem" -- -y pid-probe
[[ ${out} == *PID=* ]] && pass "7 cafile: private-CA registry reached" || fail "7 cafile" "${out}"
CWD="${FX}" run npm_config_registry="${R6}" npm_config_cafile=tls/ca.pem -- -y pid-probe
[[ ${out} == *PID=* ]] && pass "7 relative cafile resolved against the caller's folder" || fail "7 relative cafile" "${out}"

# 8. Both spellings: pnpm's wins.
run npm_config_registry=http://127.0.0.1:4876/ pnpm_config_registry="${R}" -- -y pid-probe
[[ ${out} == *PID=* ]] && [ "$(requests_to 4873)" -gt 0 ] && pass "8 pnpm spelling wins" || fail "8 both spellings" "${out}"

# 9. Refusals: exit 64 naming the setting, never its value. Unknown: one warning.
refuse() { # expected-name env...
  local want="$1"; shift
  run "$@" -- -y pid-probe
  if [ "${rc}" = 64 ] && [[ ${out} == *"'${want}'"* && ${out} != *SECRET-9* ]]; then pass "9 refused: ${want}"
  else fail "9 refusal ${want}" "exit ${rc}: ${out}"; fi
}
refuse registry "npm_config_registry=$(printf 'http://a/\nSECRET-9')"
refuse @probe:registry 'npm_config_@probe:registry=http://h/${SECRET-9}'
refuse allow-git npm_config_allow_git=none
# A user part in a registry URL is refused whatever follows it (a password
# case is not written here: the repository's hooks refuse one in a file).
refuse registry npm_config_registry=http://someone@127.0.0.1:4874/
refuse _auth npm_config__auth=SECRET-9
run npm_config_registry="${R}" npm_config_prefer_offline=true -- -y pid-probe
[[ ${out} == *"'prefer-offline' has no effect"* && ${out} == *PID=* ]] && pass "9 prefer-offline: one warning, then runs" \
  || fail "9 prefer-offline" "${out}"

# 24. proxy: a made-up registry host reached only through npm_config_proxy, alone
# and beside https_proxy. A client that uses the proxy never looks the name up,
# so the install succeeds only through it; one that ignores it fails the lookup.
run npm_config_registry=http://registry.test/ npm_config_proxy=http://127.0.0.1:4875/ -- -y pid-probe
[[ ${out} == *PID=* ]] && grep -q '^4875 GET http://registry.test/pid-probe' "${LOG}" \
  && pass "24 npm_config_proxy alone: installed through the proxy" || fail "24 proxy alone" "$(cat "${LOG}") ${out}"
run npm_config_registry=http://registry.test/ npm_config_proxy=http://127.0.0.1:4875/ npm_config_https_proxy=http://127.0.0.1:4875/ -- -y pid-probe
[[ ${out} == *PID=* ]] && grep -q '^4875 GET http://registry.test/pid-probe' "${LOG}" \
  && pass "24 proxy and https_proxy together: installed through the proxy" || fail "24 proxy with https_proxy" "$(cat "${LOG}") ${out}"
run npm_config_registry="${R}" npm_config_fund=false -- -y pid-probe
[[ ${out} == *"'fund' has no effect"* && ${out} == *PID=* ]] && pass "9 unknown npm setting: one warning, then runs" \
  || fail "9 unknown setting" "${out}"

# 10. Clean-up: a dead pid's project goes, a live pid's stays; a foreign parent is refused.
runs="${TMPDIR:-/tmp}/npx-$(id -u)"
mkdir -p "${runs}/999999" "${runs}/1"   # 999999: no such pid; 1: tini, alive
run npm_config_registry="${R}" -- -y pid-probe
[ ! -e "${runs}/999999" ] && [ -e "${runs}/1" ] && pass "10 dead pid's project removed, live pid's kept" \
  || fail "10 clean-up" "$(ls "${runs}")"
rmdir "${runs}/1"
mkdir -p "${W}/elsewhere" "${W}/fake-tmp"; ln -sfn "${W}/elsewhere" "${W}/fake-tmp/npx-$(id -u)"
TMPDIR="${W}/fake-tmp" run npm_config_registry="${R}" -- -y pid-probe
[ "${rc}" = 64 ] && [[ ${out} == *"symlink or not owned"* ]] && pass "10 symlinked parent refused" || fail "10 symlinked parent" "${out}"

# 12. Relative specs are the caller's.
mkdir -p "${W}/specs/sub"; cp "${FX}/pkgs/pid-probe.tgz" "${W}/specs/p.tgz"
for spec in ./p.tgz ../p.tgz file:./p.tgz; do
  where="${W}/specs"; [ "${spec}" = ../p.tgz ] && where="${W}/specs/sub"
  CWD="${where}" run -- -y "${spec}"
  [[ ${out} == *PID=* ]] && pass "12 relative spec ${spec}" || fail "12 relative spec ${spec}" "${out}"
done

# 13. Git packages named directly are refused, in every form, as today's npm
# refused them (its own words differ; any refusal counts in the old image).
for spec in github:piuccio/cowsay piuccio/cowsay git+https://github.com/piuccio/cowsay.git; do
  run -- -y -p "${spec}" -c 'cowsay git'
  if [ "${rc}" != 0 ] && [[ ${out} != *'(oo)'* ]]; then pass "13 git package refused: ${spec}"
  else fail "13 git package ${spec}" "exit ${rc}: ${out}"; fi
done
# A plain https tarball URL: recorded, so the shim can match what npm did.
run -- -y https://registry.npmjs.org/cowsay/-/cowsay-1.6.0.tgz tarball
echo "INFO  13 https tarball URL: exit ${rc}: $(tail -2 <<< "${out}" | tr '\n' ' ' | cut -c1-200)"

# 14. A registry set in ~/.npmrc is honoured (HOME is the gateway's own).
printf 'registry=%s\n' "${R}" > "${HOME}/.npmrc"
run -- -y pid-probe
[[ ${out} == *PID=* ]] && [ "$(requests_to 4873)" -gt 0 ] && pass "14 ~/.npmrc registry honoured" || fail "14 ~/.npmrc" "${out}"
rm -f "${HOME}/.npmrc"

# 17. Release age: a version published just now installs by default, and is held
# back when the user sets pnpm's minimum release age.
run npm_config_registry="${R}" -- -y pid-probe
[[ ${out} == *PID=* ]] && pass "17 fresh version installs by default" || fail "17 release age default" "${out}"
run npm_config_registry="${R}" pnpm_config_minimum_release_age=1440 -- -y pid-probe
[[ ${rc} != 0 && ${out} != *PID=* ]] && pass "17 user's minimum release age wins" || fail "17 release age set" "${out}"

# 18. An install script cannot read the server's stdin; the server gets its first line.
n=$((n + 1)); case="${W}/case${n}"; mkdir -p "${case}/cache"
out="$(cd "${W}" && printf 'hello-server\n' | env -i PATH="${PATH}" HOME="${HOME}" TMPDIR=/tmp \
  npm_config_cache="${case}/cache" timeout 300 npx -y "${FX}/pkgs/stdin-probe.tgz" 2>&1)"
[[ ${out} == *GOT:hello-server* && ${out} == *INSTALL-READ-STDIN-BYTES=0* ]] \
  && pass "18 install read 0 bytes of stdin; server got its first line" || fail "18 stdin" "${out}"

# 19, 20. Signals and descriptors match a direct start.
run -- -y "${FX}/pkgs/pid-probe.tgz"
via="$(grep -o 'SIGIGN=[0-9a-f]* FDS=[0-9]*' <<< "${out}")"
mkdir -p "${W}/direct"; tar -xzf "${FX}/pkgs/pid-probe.tgz" -C "${W}/direct"
direct="$(env -i PATH="${PATH}" HOME="${HOME}" node "${W}/direct/package/bin/cli.js" </dev/null | grep -o 'SIGIGN=[0-9a-f]* FDS=[0-9]*')"
[ -n "${via}" ] && [ "${via}" = "${direct}" ] && pass "19/20 ignored signals and open descriptors match a direct start (${via})" \
  || fail "19/20 signals or descriptors" "via shim '${via}', direct '${direct}'"

# 21. The caller's project .npmrc: its registry is used, its ignore-scripts honoured.
mkdir -p "${W}/proj/sub"; printf '{"name":"proj"}' > "${W}/proj/package.json"
printf 'registry=%s\n' "${R}" > "${W}/proj/.npmrc"
CWD="${W}/proj/sub" run "${WATCH[@]}" -- -y pid-probe
[[ ${out} == *PID=* ]] && [ "$(npmjs_requests)" = 0 ] && pass "21 caller's .npmrc registry used, 0 to npmjs.org" || fail "21 caller registry" "${out}"
printf 'ignore-scripts=true\n' > "${W}/proj/.npmrc"
CWD="${W}/proj" run -- -y "${FX}/pkgs/parent-probe.tgz"
[[ ${out} != *HASH-OK* ]] && pass "21 caller's ignore-scripts honoured" || fail "21 caller ignore-scripts" "${out}"

# 22. With -p the command resolves on PATH too.
run -- -y -p "${FX}/pkgs/pid-probe.tgz" node -e 'console.log("NODE-RAN")'
[[ ${out} == *NODE-RAN* ]] && pass "22 -p with a command from PATH" || fail "22 -p system command" "${out}"

# 23. Like npx, a project's own bin wins, found from a subfolder too.
mkdir -p "${W}/lp/node_modules/.bin" "${W}/lp/a/b"
printf '%s\n' '#!/bin/sh' 'echo "LOCAL-COPY $*"' > "${W}/lp/node_modules/.bin/cowsay"; chmod 755 "${W}/lp/node_modules/.bin/cowsay"
CWD="${W}/lp/a/b" run -- cowsay x
[[ ${out} == *"LOCAL-COPY x"* ]] && pass "23 project's own bin from a subfolder" || fail "23 local bin" "${out}"

echo "rows: ${fails} failed"
exit "$((fails > 0))"
