#!/bin/bash
# Throwaway evidence probe, round 4 (online part): never merged.
# pnpm 12.30.1 (native) and 11.29.1 side by side: tar, registry and auth
# settings against a logging server, other npm settings, dependency build
# scripts, minimum release age.
set -u
say() { printf '\n===== %s\n' "$*"; }
case "$(uname -m)" in x86_64) pa=x64 ;; aarch64) pa=arm64 ;; *) exit 1 ;; esac
mkdir -p /tmp/dl /po && chmod 777 /po && cd /tmp/dl || exit 1
get() { # $1 name, $2 version -> tarball in cwd, integrity line printed
  local want url f got; want="$(npm view "$1@$2" dist.integrity)"; url="$(npm view "$1@$2" dist.tarball)"; f="$(basename "${url}")"
  curl -fsSL "${url}" -o "${f}"; got="sha512-$(openssl dgst -sha512 -binary "${f}" | openssl base64 -A)"
  [ "${got}" = "${want}" ] && echo "PIN AGREE $1@$2 ${want}" || echo "PIN DISAGREE $1@$2 registry=${want} computed=${got}"; }

say "pnpm 12.30.1: product layout"
get pnpm 12.30.1; get "@pnpm/exe.linux-${pa}" 12.30.1
mkdir -p "/opt/v12/lib/node_modules/@pnpm/exe.linux-${pa}" /opt/v12/bin
tar -xzf pnpm-12.30.1.tgz -C /opt/v12/lib --strip-components=1
tar -xzf "exe.linux-${pa}-12.30.1.tgz" -C "/opt/v12/lib/node_modules/@pnpm/exe.linux-${pa}" --strip-components=1
(cd /opt/v12/lib && node install.js) && ln -s /opt/v12/lib/pnpm /opt/v12/bin/pnpm

say "pnpm 11.29.1: what it is"
get pnpm 11.29.1
npm view pnpm@11.29.1 optionalDependencies dependencies bin --json 2>&1 | head -30
mkdir -p /opt/v11/lib /opt/v11/bin && tar -xzf pnpm-11.29.1.tgz -C /opt/v11/lib --strip-components=1
find /opt/v11/lib -maxdepth 2 | head -40; du -sh /opt/v11/lib
echo "bin field: $(node -p 'JSON.stringify(require("/opt/v11/lib/package.json").bin)')"
for f in $(node -p 'Object.values(require("/opt/v11/lib/package.json").bin).join(" ")'); do echo "$f: $(file -b "/opt/v11/lib/$f" | cut -c1-80)"; done
say "pnpm 11 tar: package.json files and versions"
find /opt/v11/lib -path '*node_modules/tar/package.json' | while read -r f; do echo "$f $(node -p "require('$f').version")"; done
say "pnpm 11 node-tar markers per file (files with any)"
grep -rlE 'TAR_BAD_ARCHIVE|TAR_ENTRY_INVALID|TAR_SYMLINK_ERROR' /opt/v11/lib 2>/dev/null | while read -r f; do
  echo "$f bad=$(grep -c TAR_BAD_ARCHIVE "$f") sym=$(grep -c TAR_SYMLINK_ERROR "$f") ver=$(grep -oE '"?version"?[:=] ?"[0-9]+\.[0-9]+\.[0-9]+"' "$f" | head -1)"; done | head -30
grep -rhoE '.{0,60}(node-tar|isaacs/node-tar).{0,60}' /opt/v11/lib 2>/dev/null | sort -u | head -8
b11="$(node -p 'require("/opt/v11/lib/package.json").bin.pnpm')"; ln -s "/opt/v11/lib/${b11}" /opt/v11/bin/pnpm
for v in 12 11; do echo "v${v}: $(/opt/v${v}/bin/pnpm --version 2>&1 | tail -1)"; done

rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack
hash -r; install -m 0755 /npx-shim.sh /usr/local/bin/npx
node /probe-registry.js & sleep 1
mkdir -p /proj && printf 'registry=http://127.0.0.1:4873/\n' > /proj/.npmrc && chmod -R a+rX /proj
# One run through the shim as user node, with pnpm VERSION first on PATH.
# Prints exit, output tail, and every request the logging server saw.
run() { # $1 version, $2 label, $3 cwd, $4 npmrc text ('' = none), rest: env, then -- and npx args
  local v="$1" label="$2" wd="$3" rc="$4"; shift 4; local envs=()
  while [ "$1" != -- ]; do envs+=("$1"); shift; done; shift
  rm -rf /home/node/.npmrc /c && mkdir -p /c && chown node:node /c && : > /po/reqs.log
  [ -n "${rc}" ] && printf '%b' "${rc}" > /home/node/.npmrc && chown node:node /home/node/.npmrc
  out="$(cd "${wd}" && runuser -u node -- env -i PATH="/opt/v${v}/bin:/usr/local/bin:/usr/bin:/bin" HOME=/home/node \
    npm_config_cache=/c "${envs[@]}" timeout 45 npx "$@" </dev/null 2>&1)"; local x=$?
  echo "[v${v} ${label}] exit=${x}"; printf '%s\n' "${out}" | tail -6 | sed 's/^/    /'
  echo "    requests: $(wc -l < /po/reqs.log)"; head -4 /po/reqs.log | sed 's/^/    /'
}
R=http://127.0.0.1:4873/
for v in 12 11; do
  say "REGISTRY v${v}"
  run "$v" baseline / '' -- -y cowsay@1.6.0 base
  run "$v" npm_config_registry / '' npm_config_registry=$R -- -y cowsay@1.6.0 x
  run "$v" NPM_CONFIG_REGISTRY / '' NPM_CONFIG_REGISTRY=$R -- -y cowsay@1.6.0 x
  run "$v" pnpm_config_registry / '' pnpm_config_registry=$R -- -y cowsay@1.6.0 x
  run "$v" home-npmrc / "registry=$R\n" -- -y cowsay@1.6.0 x
  run "$v" project-npmrc /proj '' -- -y cowsay@1.6.0 x
  run "$v" scoped-npmrc / "@probe:registry=http://127.0.0.1:4874/\n" -- -y @probe/cowsay@1.0.0 x
  run "$v" scoped-env-npm / '' "npm_config_@probe:registry=http://127.0.0.1:4874/" -- -y @probe/cowsay@1.0.0 x
  run "$v" token-npmrc / "registry=$R\n//127.0.0.1:4873/:_authToken=PROBE-TOKEN\n" -- -y cowsay@1.6.0 x
  run "$v" token-env-npm / '' npm_config_registry=$R "npm_config_//127.0.0.1:4873/:_authToken=PROBE-ENV-TOKEN" pnpm_config_registry=$R -- -y cowsay@1.6.0 x
  say "OTHER NPM SETTINGS v${v} (each should fail or reach :4875 if honoured)"
  run "$v" npm_config_https_proxy / '' npm_config_https_proxy=http://127.0.0.1:4875/ -- -y cowsay@1.6.0 x
  run "$v" pnpm_config_https_proxy / '' pnpm_config_https_proxy=http://127.0.0.1:4875/ -- -y cowsay@1.6.0 x
  run "$v" HTTPS_PROXY / '' HTTPS_PROXY=http://127.0.0.1:4875/ -- -y cowsay@1.6.0 x
  run "$v" npm_config_cafile / '' npm_config_cafile=/nonexistent.pem -- -y cowsay@1.6.0 x
  run "$v" pnpm_config_cafile / '' pnpm_config_cafile=/nonexistent.pem -- -y cowsay@1.6.0 x
  run "$v" npm_config_strict_ssl_false / '' npm_config_strict_ssl=false npm_config_registry=https://127.0.0.1:4873/ pnpm_config_registry=https://127.0.0.1:4873/ -- -y cowsay@1.6.0 x
  run "$v" npmrc-proxy / "https-proxy=http://127.0.0.1:4875/\n" -- -y cowsay@1.6.0 x
done
kill %1 2>/dev/null
say "ONLINE PART 1 DONE"
