#!/bin/bash
# Throwaway evidence probe, round 5 (online): never merged. pnpm 12.30.1 only.
# The shim's npm_config_* mapping, each case with its own HOME, project and
# cache; the unreachable private registry; CA, TLS, offline and allow-git;
# dependency build scripts; minimum release age.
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
hash -r; install -m 0755 /npx-shim.sh /usr/local/bin/npx
openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=127.0.0.1 -addext subjectAltName=IP:127.0.0.1 \
  -keyout /tmp/tls/key.pem -out /tmp/tls/cert.pem -days 1 2>/dev/null; chmod 644 /tmp/tls/*.pem
node /probe-registry.js & sleep 1
P=/opt/v12/bin:/usr/local/bin:/usr/bin:/bin

say "ENV SURVIVAL: a name that is no shell identifier"
env 'npm_config_@probe:registry=X' bash -c 'echo "bash /proc environ: $(tr "\0" "\n" < /proc/$$/environ | grep -c "^npm_config_@probe")"; echo "bash child env: $(env | grep -c "^npm_config_@probe")"'
env 'npm_config_@probe:registry=X' sh -c 'echo "dash child env: $(env | grep -c "^npm_config_@probe")"'

say "EXACT VALUES through the shim into pnpm (fake pnpm prints what it got)"
mkdir -p /opt/fake/bin
printf '%s\n' '#!/usr/bin/env node' 'const e=process.env;for(const k of Object.keys(e).sort())if(/^pnpm_config_/i.test(k))console.log(JSON.stringify(k)+"="+JSON.stringify(e[k]));console.log("argv",JSON.stringify(process.argv.slice(2)))' > /opt/fake/bin/pnpm
chmod 755 /opt/fake/bin/pnpm
env -i PATH="/opt/fake/bin:$P" HOME=/tmp npm_config_cache=/tmp/c npm_config_registry=http://a/ NPM_CONFIG_STRICT_SSL=false \
  'npm_config_@probe:registry=http://127.0.0.1:4874/' 'npm_config_//h/:_authToken=tok' "npm_config_probe_value=$(printf 'tok a=b\nc d')" \
  npm_config_cache_dir=/elsewhere npm_config_proxy=http://p/ pnpm_config_proxy=http://pnpm-wins/ PNPM_CONFIG_STRICT_SSL=true \
  bash /usr/local/bin/npx -y cowsay@1.6.0 moo

# One case: own HOME, project and cache. $1 label, $2 ~/.npmrc text, rest: env, then -- and npx args.
n=0
run() {
  local label="$1" rc="$2"; shift 2; local envs=(); n=$((n + 1))
  while [ "$1" != -- ]; do envs+=("$1"); shift; done; shift
  local h="/h/$n" w="/w/$n" c="/c/$n"; mkdir -p "$h" "$w" "$c"; [ -n "${rc}" ] && printf '%b' "${rc}" > "$h/.npmrc"
  chown -R node:node "$h" "$w" "$c"; : > /po/reqs.log
  out="$(cd "$w" && runuser -u node -- env -i PATH="$P" HOME="$h" npm_config_cache="$c" "${envs[@]}" timeout 60 npx "$@" </dev/null 2>&1)"; local x=$?
  echo "[${label}] exit=${x} requests=$(wc -l < /po/reqs.log) npmjs-via-proxy=$(grep -c 'CONNECT registry.npmjs.org' /po/reqs.log)"
  printf '%s\n' "${out}" | grep -vE '^\s*$|\^__\^|\(oo\)|\(__\)|\|\|' | tail -5 | sed 's/^/    /'
  sed 's/^/    log: /' /po/reqs.log | head -4
}
R=http://127.0.0.1:4873/
# HTTPS_PROXY to the logging proxy makes any request to registry.npmjs.org visible.
W=(HTTPS_PROXY=http://127.0.0.1:4875/ NO_PROXY=127.0.0.1)
say "REGISTRY THROUGH THE MAPPING"
run npm_config_registry '' "${W[@]}" npm_config_registry=$R -- -y cowsay@1.6.0 x
run NPM_CONFIG_REGISTRY '' "${W[@]}" NPM_CONFIG_REGISTRY=$R -- -y cowsay@1.6.0 x
run scoped-env '' "${W[@]}" 'npm_config_@probe:registry=http://127.0.0.1:4874/' -- -y @probe/cowsay@1.0.0 x
run token-env '' "${W[@]}" npm_config_registry=$R 'npm_config_//127.0.0.1:4873/:_authToken=T0K' -- -y cowsay@1.6.0 x
run both-spellings-pnpm-wins '' "${W[@]}" npm_config_registry=http://127.0.0.1:4874/ pnpm_config_registry=$R -- -y cowsay@1.6.0 x
run KEY-unreachable-private-registry '' "${W[@]}" npm_config_registry=http://127.0.0.1:4876/ -- -y cowsay@1.6.0 x
run KEY-unreachable-scoped '' "${W[@]}" 'npm_config_@probe:registry=http://127.0.0.1:4876/' -- -y @probe/cowsay@1.0.0 x
run npm_config_https_proxy '' npm_config_https_proxy=http://127.0.0.1:4875/ -- -y cowsay@1.6.0 x
say "TLS AND CA"
run https-default '' pnpm_config_registry=https://127.0.0.1:4877/ -- -y cowsay@1.6.0 x
run npm_config_strict_ssl=false '' pnpm_config_registry=https://127.0.0.1:4877/ npm_config_strict_ssl=false -- -y cowsay@1.6.0 x
run npm_config_cafile=real '' pnpm_config_registry=https://127.0.0.1:4877/ npm_config_cafile=/tmp/tls/cert.pem -- -y cowsay@1.6.0 x
run pnpm_config_cafile=real '' pnpm_config_registry=https://127.0.0.1:4877/ pnpm_config_cafile=/tmp/tls/cert.pem -- -y cowsay@1.6.0 x
run npmrc-cafile=real "registry=https://127.0.0.1:4877/\ncafile=/tmp/tls/cert.pem\n" -- -y cowsay@1.6.0 x
run npm_config_cafile=not-a-cert '' npm_config_cafile=/etc/hostname -- -y cowsay@1.6.0 x
run pnpm_config_cafile=not-a-cert '' pnpm_config_cafile=/etc/hostname -- -y cowsay@1.6.0 x
say "OFFLINE"
run npm_config_offline=true '' npm_config_registry=$R npm_config_offline=true -- -y cowsay@1.6.0 x
run npm_config_prefer_offline=true '' npm_config_prefer_offline=true -- -y cowsay@1.6.0 x
say "ALLOW-GIT: a package with a git dependency"
mkdir -p /tmp/gk/package/bin
printf '%s' '{"name":"git-probe","version":"1.0.0","bin":{"git-probe":"bin/g.js"},"dependencies":{"is-number":"git+https://github.com/jonschlinkert/is-number.git#7.0.0"}}' > /tmp/gk/package/package.json
printf '%s\n' '#!/usr/bin/env node' 'console.log("GIT-DEP-OK", require("is-number")(5))' > /tmp/gk/package/bin/g.js
chmod 755 /tmp/gk/package/bin/g.js && tar -czf /opt/git-probe.tgz -C /tmp/gk package && chmod 644 /opt/git-probe.tgz
run git-dep-default '' -- -y -p /opt/git-probe.tgz git-probe
run npm_config_allow_git=none '' npm_config_allow_git=none -- -y -p /opt/git-probe.tgz git-probe
run NPM_CONFIG_ALLOW_GIT=none '' NPM_CONFIG_ALLOW_GIT=none -- -y -p /opt/git-probe.tgz git-probe
kill %1 2>/dev/null
say "ONLINE PART 1 DONE"
