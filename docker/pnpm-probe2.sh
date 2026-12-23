#!/bin/bash
# Throwaway evidence probe, round 4 part 2 (online): never merged.
# Dependency build scripts and minimum release age, pnpm 12 and 11.
set -u
say() { printf '\n===== %s\n' "$*"; }
mkdir -p /opt/parent/bin /tmp/pk
printf '%s' '{"name":"parent-probe","version":"1.0.0","bin":{"parent-probe":"bin/p.js"},"dependencies":{"bcrypt":"5.1.1"}}' > /opt/parent/package.json
printf '%s\n' '#!/usr/bin/env node' 'console.log("HASH-OK", require("bcrypt").hashSync("x", 4).slice(0, 7))' > /opt/parent/bin/p.js
chmod 755 /opt/parent/bin/p.js && rm -rf /tmp/pk/package && cp -a /opt/parent /tmp/pk/package
tar -czf /opt/parent.tgz -C /tmp/pk package && chmod 644 /opt/parent.tgz
dep() { # $1 version, $2 label, rest: command line run as node (env assignments allowed first)
  local v="$1" label="$2"; shift 2; rm -rf /d && mkdir -p /d && chown node:node /d
  out="$(runuser -u node -- env -i PATH="/opt/v${v}/bin:/usr/local/bin:/usr/bin:/bin" HOME=/home/node "$@" </dev/null 2>&1)"; local x=$?
  echo "[v${v} ${label}] exit=${x} built-module=$(find /d -name bcrypt_lib.node | wc -l)"
  printf '%s\n' "${out}" | grep -vE '^\s*$|Progress:|↓' | tail -25 | sed 's/^/    /'
}
P=/opt/parent.tgz
for v in 12 11; do
  say "DEPENDENCY SCRIPTS v${v}: parent-probe depends on bcrypt@5.1.1 (install script fetches bcrypt_lib.node)"
  dep "$v" shim-default npm_config_cache=/d timeout 300 npx -y -p "$P" parent-probe
  dep "$v" raw-default pnpm_config_cache_dir=/d/c pnpm_config_store_dir=/d/s timeout 300 pnpm dlx --package="$P" parent-probe
  dep "$v" allow-build-flag pnpm_config_cache_dir=/d/c pnpm_config_store_dir=/d/s timeout 300 pnpm dlx --allow-build=bcrypt --package="$P" parent-probe
  dep "$v" config-flag pnpm_config_cache_dir=/d/c pnpm_config_store_dir=/d/s timeout 300 pnpm --config.dangerously-allow-all-builds=true dlx --package="$P" parent-probe
  dep "$v" env-upper pnpm_config_cache_dir=/d/c pnpm_config_store_dir=/d/s PNPM_CONFIG_DANGEROUSLY_ALLOW_ALL_BUILDS=true timeout 300 pnpm dlx --package="$P" parent-probe
  dep "$v" env-allow-builds pnpm_config_cache_dir=/d/c pnpm_config_store_dir=/d/s 'pnpm_config_allow_builds={"bcrypt":true}' timeout 300 pnpm dlx --package="$P" parent-probe
  dep "$v" env-only-built pnpm_config_cache_dir=/d/c pnpm_config_store_dir=/d/s 'pnpm_config_only_built_dependencies=bcrypt' timeout 300 pnpm dlx --package="$P" parent-probe
done
say "MINIMUM RELEASE AGE"
nv="$(curl -fsS https://registry.npmjs.org/react | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{const j=JSON.parse(s),v=j["dist-tags"].canary;console.log(v,j.time[v])})')"
echo "react@canary newest: ${nv} now=$(date -u +%FT%TZ)"
for v in 12 11; do
  for e in "" pnpm_config_minimum_release_age=0; do
    rm -rf /d && mkdir -p /d && chown node:node /d
    runuser -u node -- env -i PATH="/opt/v${v}/bin:/usr/local/bin:/usr/bin:/bin" HOME=/home/node pnpm_config_cache_dir=/d/c pnpm_config_store_dir=/d/s ${e} \
      timeout 300 pnpm dlx --package=react@canary -c true </dev/null 2>&1 | grep -E '^\+ |ERR_' | sed "s/^/[v${v} ${e:-default}] /"
  done
done
say "ONLINE PART 2 DONE"
