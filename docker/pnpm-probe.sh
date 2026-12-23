#!/bin/bash
# Throwaway evidence probe, round 6 part 1 (online): never merged. pnpm 12.30.1.
# Setup, then "allow every build script" routes for dlx and route E.
set -u
say() { printf '\n===== %s\n' "$*"; }
case "$(uname -m)" in x86_64) pa=x64 ;; aarch64) pa=arm64 ;; *) exit 1 ;; esac
mkdir -p /tmp/dl /po /tmp/tls && chmod 777 /po && cd /tmp/dl || exit 1
curl -fsSL https://registry.npmjs.org/pnpm/-/pnpm-12.30.1.tgz -o w.tgz
curl -fsSL "https://registry.npmjs.org/@pnpm/exe.linux-${pa}/-/exe.linux-${pa}-12.30.1.tgz" -o e.tgz
mkdir -p "/opt/v12/lib/node_modules/@pnpm/exe.linux-${pa}" /opt/v12/bin
tar -xzf w.tgz -C /opt/v12/lib --strip-components=1
tar -xzf e.tgz -C "/opt/v12/lib/node_modules/@pnpm/exe.linux-${pa}" --strip-components=1
(cd /opt/v12/lib && node install.js) && ln -s /opt/v12/lib/pnpm /opt/v12/bin/pnpm
rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack
hash -r; install -m 0755 /npx-shim.sh /usr/local/bin/npx; install -m 0755 /npx-e.sh /usr/local/bin/npx-e
# A CA and a server certificate it signs, for 127.0.0.1.
cd /tmp/tls
openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=probe-ca -keyout ca.key -out ca.pem -days 2 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj /CN=127.0.0.1 -keyout key.pem -out srv.csr 2>/dev/null
printf 'subjectAltName=IP:127.0.0.1\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n' > ext.cnf
openssl x509 -req -in srv.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out cert.pem -days 2 -extfile ext.cnf 2>/dev/null
chmod 644 /tmp/tls/*; cd /tmp/dl
node /probe-registry.js & sleep 1
P=/opt/v12/bin:/usr/local/bin:/usr/bin:/bin
n=0
# One case, as the gateway starts a backend: its own HOME (not the image
# user's), project folder and cache. $1 label; rest: command line as user node.
# @H@ @W@ @C@ in arguments become the case's HOME, project and cache.
run() {
  local label="$1"; shift; n=$((n + 1)); local h="/h/$n" w="/w/$n" c="/c/$n"
  mkdir -p "$h" "$w" "$c"; [ -n "${PREP:-}" ] && (H="$h" W="$w" C="$c" bash -c "${PREP}")
  chown -R node:node "$h" "$w" "$c"; : > /po/reqs.log
  local args=("${@//@H@/$h}"); args=("${args[@]//@W@/$w}"); args=("${args[@]//@C@/$c}")
  local t0; t0=$(date +%s%N)
  out="$(cd "$w" && runuser -u node -- env -i PATH="$P" HOME="$h" "${args[@]}" </dev/null 2>&1)"; local x=$?
  echo "[${label}] exit=${x} ms=$(( ($(date +%s%N) - t0) / 1000000 )) requests=$(wc -l < /po/reqs.log) npmjs-via-proxy=$(grep -c 'CONNECT registry.npmjs.org' /po/reqs.log) built-module=$(find "$c" "$w" -name bcrypt_lib.node 2>/dev/null | wc -l)"
  printf '%s\n' "${out}" | grep -vE '^\s*$|Progress:|↓|^\s+at |\^__\^|\(oo\)|\(__\)|\|\|' | tail -6 | sed 's/^/    /'
  sed 's/^/    log: /' /po/reqs.log | head -3
}
mkdir -p /tmp/pk/package/bin
printf '%s' '{"name":"parent-probe","version":"1.0.0","bin":{"parent-probe":"bin/p.js"},"dependencies":{"bcrypt":"5.1.1"}}' > /tmp/pk/package/package.json
printf '%s\n' '#!/usr/bin/env node' 'console.log("HASH-OK", require("bcrypt").hashSync("x", 4).slice(0, 7))' > /tmp/pk/package/bin/p.js
chmod 755 /tmp/pk/package/bin/p.js && tar -czf /opt/parent.tgz -C /tmp/pk package && chmod 644 /opt/parent.tgz
T=/opt/parent.tgz
DLX=(pnpm_config_cache_dir=@C@/c pnpm_config_store_dir=@C@/s timeout 300 pnpm)
say "BUILD SCRIPTS OF A DEPENDENCY: which route runs bcrypt's"
PREP='mkdir -p $H/.config/pnpm && echo "dangerouslyAllowAllBuilds: true" > $H/.config/pnpm/config.yaml' run config.yaml-in-HOME "${DLX[@]}" dlx --package=$T parent-probe
PREP='mkdir -p $C/xdg/pnpm && echo "dangerouslyAllowAllBuilds: true" > $C/xdg/pnpm/config.yaml' run config.yaml-via-XDG_CONFIG_HOME XDG_CONFIG_HOME=@C@/xdg "${DLX[@]}" dlx --package=$T parent-probe
run allow-build-star "${DLX[@]}" dlx '--allow-build=*' --package=$T parent-probe
PREP='echo dangerously-allow-all-builds=true > $H/.npmrc' run npmrc-in-HOME "${DLX[@]}" dlx --package=$T parent-probe
PREP='echo dangerously-allow-all-builds=true > $W/.npmrc' run npmrc-in-cwd "${DLX[@]}" dlx --package=$T parent-probe
PREP='echo "dangerouslyAllowAllBuilds: true" > $W/pnpm-workspace.yaml' run workspace-yaml-in-cwd "${DLX[@]}" dlx --package=$T parent-probe
run route-E npm_config_cache=@C@ timeout 300 npx-e $T
run route-E-p npm_config_cache=@C@ timeout 300 npx-e -p $T parent-probe
say "PART 1 DONE"
source /pnpm-probe2.sh
kill %1 2>/dev/null
