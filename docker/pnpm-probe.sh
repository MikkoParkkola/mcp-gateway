#!/bin/bash
# Throwaway evidence probe, round 3 (online part): never merged.
# Registry pins for both native packages, the product layout, dependency
# build scripts, minimum release age, and registry settings.
set -u
say() { printf '\n===== %s\n' "$*"; }
V=12.30.1
case "$(uname -m)" in x86_64) pa=x64 ;; aarch64) pa=arm64 ;; *) echo "unknown arch"; exit 1 ;; esac
mkdir -p /tmp/dl && cd /tmp/dl || exit 1

say "PINS: registry dist.integrity vs sha512 of the downloaded tarball"
for n in pnpm @pnpm/exe.linux-x64 @pnpm/exe.linux-arm64; do
  want="$(npm view "${n}@${V}" dist.integrity)"; url="$(npm view "${n}@${V}" dist.tarball)"
  f="$(basename "${url}")"; curl -fsSL "${url}" -o "${f}"
  got="sha512-$(openssl dgst -sha512 -binary "${f}" | openssl base64 -A)"
  [ "${got}" = "${want}" ] && r=AGREE || r=DISAGREE
  echo "PIN ${r} ${n}@${V} registry=${want} computed=${got} url=${url}"
done
say "npm audit signatures over the three packages"
mkdir -p /tmp/sig && cd /tmp/sig && printf '{"name":"sig","version":"1.0.0"}' > package.json
npm install --ignore-scripts --force --no-audit --no-fund "pnpm@${V}" "@pnpm/exe.linux-x64@${V}" "@pnpm/exe.linux-arm64@${V}" 2>&1 | tail -3
npm audit signatures 2>&1 | tail -8
node -e 'const l=require("./package-lock.json").packages;for(const k of Object.keys(l))if(k)console.log("lock",k,l[k].version,l[k].integrity)'
cd /tmp/dl

say "PRODUCT LAYOUT: wrapper in /usr/local/lib/pnpm, native package beside it, install.js links it"
mkdir -p /usr/local/lib/pnpm/node_modules/@pnpm/exe.linux-${pa}
tar -xzf "pnpm-${V}.tgz" -C /usr/local/lib/pnpm --strip-components=1
tar -xzf "exe.linux-${pa}-${V}.tgz" -C "/usr/local/lib/pnpm/node_modules/@pnpm/exe.linux-${pa}" --strip-components=1
ls -la "/usr/local/lib/pnpm/node_modules/@pnpm/exe.linux-${pa}"
(cd /usr/local/lib/pnpm && node install.js) 2>&1 | tail -5; echo "install.js exit=$?"
file /usr/local/lib/pnpm/pnpm; ls -la /usr/local/lib/pnpm/pnpm
echo "same bytes as the package binary: $(cmp -s /usr/local/lib/pnpm/pnpm "/usr/local/lib/pnpm/node_modules/@pnpm/exe.linux-${pa}/pnpm" && echo yes || echo no)"
ln -sf /usr/local/lib/pnpm/pnpm /usr/local/bin/pnpm
rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack
hash -r; command -v npm || echo "npm absent"; command -v corepack || echo "corepack absent"
install -m 0755 /npx-shim.sh /usr/local/bin/npx
say "pnpm $(pnpm --version 2>&1); npx is $(command -v npx)"
mkdir -p /po && chmod 777 /po
asnode() { runuser -u node -- env -i PATH=/usr/local/bin:/usr/bin:/bin HOME=/home/node "$@"; }

say "DEPENDENCY BUILD SCRIPT: a local package whose dependency bcrypt@5.1.1 needs its install script"
mkdir -p /opt/parent/bin
printf '%s' '{"name":"parent-probe","version":"1.0.0","bin":{"parent-probe":"bin/p.js"},"dependencies":{"bcrypt":"5.1.1"}}' > /opt/parent/package.json
printf '%s\n' '#!/usr/bin/env node' 'console.log("HASH-OK", require("bcrypt").hashSync("x", 4).slice(0, 7))' > /opt/parent/bin/p.js
chmod -R a+rX /opt/parent && chmod 755 /opt/parent/bin/p.js
dep() { # $1 label, $2 cache dir, rest: env assignments before the command
  local label="$1" d="$2"; shift 2; mkdir -p "$d" && chown node:node "$d"
  asnode npm_config_cache="$d" "$@" timeout 300 npx -y -p "${SPEC:-file:/opt/parent}" parent-probe </dev/null >/po/o 2>/po/e; echo "[${label}] exit=$?"
  cat /po/o; grep -iE 'ignored|build|script|bcrypt_lib|Cannot find|ERR_' /po/e | head -8
}
dep shim-default /d1
dep operator-false /d2 pnpm_config_dangerously_allow_all_builds=false
mkdir -p /tmp/pk/package && cp -a /opt/parent/. /tmp/pk/package/ && tar -czf /opt/parent.tgz -C /tmp/pk package && chmod 644 /opt/parent.tgz
SPEC=/opt/parent.tgz dep shim-default-tarball /d4
mkdir -p /d3 && chown node:node /d3
asnode pnpm_config_cache_dir=/d3/c pnpm_config_store_dir=/d3/s timeout 300 pnpm dlx --package=file:/opt/parent parent-probe </dev/null >/po/o 2>/po/e; echo "[raw pnpm dlx, no shim env] exit=$?"
cat /po/o; grep -iE 'ignored|build|script|bcrypt_lib|Cannot find|ERR_' /po/e | head -8

say "MINIMUM RELEASE AGE: a version published in the last 24 h"
pick=""
for c in typescript@next react@canary next@canary @types/node@latest @biomejs/biome@nightly vite@beta; do
  pk="${c%@*}"; tg="${c##*@}"
  v="$(curl -fsS "https://registry.npmjs.org/${pk/\//%2F}" | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{const j=JSON.parse(s),v=j["dist-tags"][process.argv[1]];console.log(v,j.time[v])})' "${tg}" 2>/dev/null)"
  echo "candidate ${c}: ${v}"
  t="${v#* }"; [ -n "${t}" ] && [ $(( $(date +%s) - $(date -d "${t}" +%s) )) -lt 86400 ] && { pick="${pk}@${tg}"; want="${v%% *}"; break; }
done
echo "picked=${pick:-none} newest=${want:-}"
if [ -n "${pick}" ]; then
  for mra in shim-default 1440; do
    d="/m-${mra}"; mkdir -p "$d" && chown node:node "$d"
    if [ "${mra}" = shim-default ]; then e=(); else e=(pnpm_config_minimum_release_age=1440); fi
    asnode npm_config_cache="$d" "${e[@]}" timeout 300 npx -y -p "${pick}" -c true </dev/null 2>&1 | grep -E "^\+ |ERR_" | head -3 | sed "s/^/[${mra}] /"
  done
  d=/m-raw; mkdir -p "$d" && chown node:node "$d"
  asnode pnpm_config_cache_dir=$d/c pnpm_config_store_dir=$d/s timeout 300 pnpm dlx --package="${pick}" -c true </dev/null 2>&1 | grep -E "^\+ |ERR_" | head -3 | sed 's/^/[raw pnpm default] /'
fi

say "REGISTRY SETTINGS: each points at http://127.0.0.1:9/, so a failure naming it proves it was read"
reg() { local label="$1"; shift; mkdir -p /r && chown node:node /r
  out="$(cd "${RD:-/}" && asnode npm_config_cache=/r "$@" timeout 60 npx -y left-pad@1.3.0 </dev/null 2>&1)"
  echo "[${label}] $(printf '%s' "$out" | grep -c '127.0.0.1:9') mentions; $(printf '%s' "$out" | tail -2 | tr '\n' ' ' | cut -c1-200)"; }
reg npm_config_registry npm_config_registry=http://127.0.0.1:9/
reg NPM_CONFIG_REGISTRY NPM_CONFIG_REGISTRY=http://127.0.0.1:9/
reg pnpm_config_registry pnpm_config_registry=http://127.0.0.1:9/
printf 'registry=http://127.0.0.1:9/\n' > /home/node/.npmrc && chown node:node /home/node/.npmrc
reg home-npmrc; rm -f /home/node/.npmrc
mkdir -p /proj && printf 'registry=http://127.0.0.1:9/\n' > /proj/.npmrc && chmod -R a+rX /proj
RD=/proj reg project-npmrc
say "ONLINE PART DONE"
