#!/bin/bash
# Throwaway evidence probe, round 5 part 2 (online): never merged. pnpm 12.30.1.
# Dependency build scripts and minimum release age, each case with its own
# HOME, project folder and cache.
set -u
say() { printf '\n===== %s\n' "$*"; }
P=/opt/v12/bin:/usr/local/bin:/usr/bin:/bin
mkdir -p /tmp/pk/package/bin
printf '%s' '{"name":"parent-probe","version":"1.0.0","bin":{"parent-probe":"bin/p.js"},"dependencies":{"bcrypt":"5.1.1"}}' > /tmp/pk/package/package.json
printf '%s\n' '#!/usr/bin/env node' 'console.log("HASH-OK", require("bcrypt").hashSync("x", 4).slice(0, 7))' > /tmp/pk/package/bin/p.js
chmod 755 /tmp/pk/package/bin/p.js && tar -czf /opt/parent.tgz -C /tmp/pk package && chmod 644 /opt/parent.tgz
n=100
dep() { # $1 label, rest: command line run as node (env assignments allowed first); D is the case's cache
  local label="$1"; shift; n=$((n + 1)); local h="/h/$n" w="/w/$n"; D="/c/$n"; mkdir -p "$h" "$w" "$D"; chown -R node:node "$h" "$w" "$D"
  out="$(cd "$w" && runuser -u node -- env -i PATH="$P" HOME="$h" "${@//@D@/$D}" </dev/null 2>&1)"; local x=$?
  echo "[${label}] exit=${x} built-module=$(find "$D" -name bcrypt_lib.node | wc -l)"
  printf '%s\n' "${out}" | grep -vE '^\s*$|Progress:|↓' | tail -25 | sed 's/^/    /'
}
T=/opt/parent.tgz
say "DEPENDENCY SCRIPTS: parent-probe depends on bcrypt@5.1.1 (its install script fetches bcrypt_lib.node)"
dep shim-default npm_config_cache=@D@ timeout 300 npx -y -p "$T" parent-probe
dep raw-default pnpm_config_cache_dir=@D@/c pnpm_config_store_dir=@D@/s timeout 300 pnpm dlx --package="$T" parent-probe
dep allow-build-flag pnpm_config_cache_dir=@D@/c pnpm_config_store_dir=@D@/s timeout 300 pnpm dlx --allow-build=bcrypt --package="$T" parent-probe
dep config-flag pnpm_config_cache_dir=@D@/c pnpm_config_store_dir=@D@/s timeout 300 pnpm --config.dangerously-allow-all-builds=true dlx --package="$T" parent-probe
dep env-lower pnpm_config_cache_dir=@D@/c pnpm_config_store_dir=@D@/s pnpm_config_dangerously_allow_all_builds=true timeout 300 pnpm dlx --package="$T" parent-probe
dep env-upper pnpm_config_cache_dir=@D@/c pnpm_config_store_dir=@D@/s PNPM_CONFIG_DANGEROUSLY_ALLOW_ALL_BUILDS=true timeout 300 pnpm dlx --package="$T" parent-probe
dep env-allow-builds-json pnpm_config_cache_dir=@D@/c pnpm_config_store_dir=@D@/s 'pnpm_config_allow_builds={"bcrypt":true}' timeout 300 pnpm dlx --package="$T" parent-probe
dep env-only-built pnpm_config_cache_dir=@D@/c pnpm_config_store_dir=@D@/s pnpm_config_only_built_dependencies=bcrypt timeout 300 pnpm dlx --package="$T" parent-probe
dep direct-bcrypt-control pnpm_config_cache_dir=@D@/c pnpm_config_store_dir=@D@/s timeout 300 pnpm dlx --package=bcrypt@5.1.1 -c true
say "MINIMUM RELEASE AGE"
nv="$(curl -fsS https://registry.npmjs.org/react | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{const j=JSON.parse(s),v=j["dist-tags"].canary;console.log(v,j.time[v])})')"
echo "react@canary newest: ${nv} now=$(date -u +%FT%TZ)"
dep age-shim npm_config_cache=@D@ timeout 300 npx -y -p react@canary -c 'echo ran'
dep age-raw-default pnpm_config_cache_dir=@D@/c pnpm_config_store_dir=@D@/s timeout 300 pnpm dlx --package=react@canary -c 'echo ran'
say "ONLINE PART 2 DONE"
