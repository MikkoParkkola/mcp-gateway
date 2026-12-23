#!/bin/bash
# Throwaway evidence probe, round 2 (online part): never merged.
# How pnpm 12's launcher gets its native binary, a pinned install of that
# binary, install scripts, minimum release age, TMPDIR, and the shim.
set -u
say() { printf '\n===== %s\n' "$*"; }
V=12.30.1
arch="$(uname -m)"; case "${arch}" in x86_64) pa=x64 ;; aarch64) pa=arm64 ;; esac
say "arch ${arch} -> ${pa}"

mkdir -p /opt/pnpm /tmp/dl && cd /tmp/dl || exit 1
curl -fsSL "https://registry.npmjs.org/pnpm/-/pnpm-${V}.tgz" -o pnpm.tgz && tar -xzf pnpm.tgz -C /opt/pnpm --strip-components=1
say "launcher package.json"; cat /opt/pnpm/package.json
say "launcher bin/pnpm (sh?)"; head -40 /opt/pnpm/pnpm
say "native-binary.mjs"; cat /opt/pnpm/native-binary.mjs
say "install.js"; cat /opt/pnpm/install.js
say "bin/pnpm.mjs"; head -60 /opt/pnpm/bin/pnpm.mjs
say "@pnpm names the launcher mentions"; grep -ohE '@pnpm/[a-z0-9.-]+' /opt/pnpm/*.mjs /opt/pnpm/*.js /opt/pnpm/bin/*.mjs /opt/pnpm/package.json | sort -u

say "candidate native packages at ${V}: version, integrity, tarball, files"
for n in @pnpm/linux-x64 @pnpm/linux-arm64 @pnpm/exe @pnpm/linux-x64-gnu @pnpm/linux-arm64-gnu; do
  echo "--- ${n}: $(npm view "${n}@${V}" version dist.integrity dist.tarball 2>&1 | tr '\n' ' ' | head -c 400)"
done

say "minimum release age in the launcher's CHANGELOG"
grep -n -i -E -B2 -A4 'minimum.?release.?age|minimumReleaseAge' /opt/pnpm/CHANGELOG.md | head -80
say "build-script policy in the CHANGELOG"
grep -n -i -E -A3 'onlyBuiltDependencies|allowBuilds|dangerouslyAllowAllBuilds|Ignored build scripts|ERR_PNPM_IGNORED_BUILDS' /opt/pnpm/CHANGELOG.md | head -60

say "registry versions before npm goes"
for p in @modelcontextprotocol/server-everything bcrypt; do v="$(npm view "$p" version)"; echo "$p latest=$v published=$(npm view "$p" "time[$v]")"; done
nx="$(npm view typescript dist-tags.next)"; echo "typescript next=${nx} published=$(npm view typescript "time[${nx}]") now=$(date -u +%FT%TZ)"
echo "${nx}" > /typescript-next

# Pinned native install: the package for this arch, sha512 checked, no launcher.
n="@pnpm/linux-${pa}"
want="$(npm view "${n}@${V}" dist.integrity)"; url="$(npm view "${n}@${V}" dist.tarball)"
say "native ${n}@${V} integrity ${want} url ${url}"
if [ -n "${url}" ]; then
  curl -fsSL "${url}" -o native.tgz
  got="sha512-$(openssl dgst -sha512 -binary native.tgz | openssl base64 -A)"
  test "${got}" = "${want}" && echo "NATIVE INTEGRITY MATCH" || echo "NATIVE INTEGRITY MISMATCH ${got}"
  mkdir -p /opt/pnpm-native && tar -xzf native.tgz -C /opt/pnpm-native --strip-components=1
  say "native package tree"; find /opt/pnpm-native -maxdepth 3 -exec ls -ld {} \; | head -40
  cat /opt/pnpm-native/package.json
  exe="$(find /opt/pnpm-native -type f -printf '%s %p\n' | sort -n | tail -1 | cut -d' ' -f2-)"; chmod +x "${exe}"; echo "exe=${exe}"
  echo "native candidate sha512: $(sha512sum "${exe}")"
  file "${exe}" 2>/dev/null; ldd "${exe}" 2>&1 | head
  echo "node-gyp or tar inside native package: $(find /opt/pnpm-native -path '*node-gyp*' -o -path '*node_modules/tar*' | head -3 | tr '\n' ' ')"
  ln -sf "${exe}" /usr/local/bin/pnpm
fi
[ -n "${exe:-}" ] || { echo "NO NATIVE PACKAGE FOUND: falling back to the launcher"; exe=/opt/pnpm/pnpm; ln -sf /opt/pnpm/pnpm /usr/local/bin/pnpm; }
say "what the real launcher fetches on first run (online, from a copy)"
cp -a /opt/pnpm /opt/pnpm-run && touch /tmp/launch-marker && sleep 1
HOME=/tmp/launch-home /opt/pnpm-run/pnpm --version 2>&1 | tail -3
find / -xdev \( -path /proc -o -path /opt/pnpm-native -o -path /tmp/dl \) -prune -o -newer /tmp/launch-marker -type f -size +1M -print 2>/dev/null | while read -r f; do echo "fetched: ${f} $(sha512sum "${f}" | cut -d' ' -f1)"; done
echo "launcher strings naming a host:"; grep -ohE 'https?://[a-zA-Z0-9./_${}-]+' /opt/pnpm/native-binary.mjs /opt/pnpm/install.js /opt/pnpm/bin/pnpm.mjs 2>/dev/null | sort -u
cp -a /opt/pnpm /opt/pnpm-pristine

rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack
hash -r
say "pnpm is $(readlink -f "$(command -v pnpm)") version $(pnpm --version 2>&1)"; command -v npm || echo "npm absent"
say "tar package.json files, all:"; find / -xdev -path '*node_modules/tar/package.json' 2>/dev/null
say "tar package.json files, excluding /opt/pnpm* (the shipped layout if only the native binary ships):"
find / -xdev -path '/opt/pnpm*' -prune -o -path '*node_modules/tar/package.json' -print 2>/dev/null
say "does the native binary look for its JS dist (node-gyp)?"; strings "${exe}" 2>/dev/null | grep -E 'node-gyp|node_modules/pnpm|dist/node_modules' | sort -u | head -15
install -m 0755 /npx-shim.sh /usr/local/bin/npx
mkdir -p /po && chmod 777 /po
asnode() { runuser -u node -- env -i PATH=/usr/local/bin:/usr/bin:/bin HOME=/home/node "$@"; }

say "install scripts: bcrypt@5.1.1 (needs its install script) through the shim"
mkdir -p /s1 /s2 && chown node:node /s1 /s2
asnode npm_config_cache=/s1 timeout 300 npx -y -p bcrypt@5.1.1 -c 'echo ran' </dev/null >/po/o 2>/po/e; echo "exit=$?"
cat /po/o; echo "--- stderr:"; cat /po/e | tail -25
echo ".node files: $(find /s1 -name '*.node' | head -3 | tr '\n' ' ')"
say "same with --allow-build=bcrypt"
asnode pnpm_config_cache_dir=/s2/c pnpm_config_store_dir=/s2/s timeout 300 pnpm dlx --allow-build=bcrypt --package=bcrypt@5.1.1 -c 'echo ran' </dev/null >/po/o 2>/po/e; echo "exit=$?"
tail -15 /po/e; echo ".node files: $(find /s2 -name '*.node' | head -3 | tr '\n' ' ')"
say "env switch pnpm_config_dangerously_allow_all_builds=true"
mkdir -p /s3 && chown node:node /s3
asnode npm_config_cache=/s3 pnpm_config_dangerously_allow_all_builds=true timeout 300 npx -y -p bcrypt@5.1.1 -c 'echo ran' </dev/null >/po/o 2>/po/e; echo "exit=$?"
tail -8 /po/e; echo ".node files: $(find /s3 -name '*.node' | head -3 | tr '\n' ' ')"
mkdir -p /s8 && chown node:node /s8
asnode npm_config_cache=/s8 PNPM_CONFIG_DANGEROUSLY_ALLOW_ALL_BUILDS=true timeout 300 npx -y -p bcrypt@5.1.1 -c 'echo ran' </dev/null >/po/o 2>/po/e; echo "UPPER exit=$?"
tail -4 /po/e; echo ".node files: $(find /s8 -name '*.node' | head -3 | tr '\n' ' ')"

say "minimum release age: typescript@next (published within a day?) via dlx"
mkdir -p /s4 && chown node:node /s4
asnode npm_config_cache=/s4 timeout 300 npx -p typescript@next -c 'tsc -v' </dev/null 2>&1 | tail -6
echo "registry next was $(cat /typescript-next)"
say "positive control: same with pnpm_config_minimum_release_age=1440 (fresh cache)"
mkdir -p /s6 && chown node:node /s6
asnode npm_config_cache=/s6 pnpm_config_minimum_release_age=1440 timeout 300 npx -p typescript@next -c 'tsc -v' </dev/null 2>&1 | tail -6
mkdir -p /s7 && chown node:node /s7
asnode npm_config_cache=/s7 PNPM_CONFIG_MINIMUM_RELEASE_AGE=1440 timeout 300 npx -p typescript@next -c 'tsc -v' </dev/null 2>&1 | tail -3
asnode npm_config_cache=/s4 timeout 300 npx -p "typescript@$(cat /typescript-next)" -c 'tsc -v' </dev/null 2>&1 | tail -6

say "TMPDIR: does the lock dir follow it?"
mkdir -p /s5/tmp && chown -R node:node /s5
asnode npm_config_cache=/s5 TMPDIR=/s5/tmp timeout 120 npx -y cowsay@1.6.0 tmp </dev/null >/dev/null 2>&1; echo "exit=$?"
echo "in /s5/tmp:"; find /s5/tmp | head; echo "in /tmp locks:"; find /tmp -maxdepth 2 -name '*lock*' -exec ls -l {} \; | head
echo "lock file sizes (locks only = 0 bytes):"; find /tmp /s5/tmp -path '*operation-locks*' -type f -printf '%s %p\n' | head

say "shim changes"
mkdir -p /c1 && chown node:node /c1
shim() { say "npx $*"; out="$(asnode npm_config_cache=/c1 timeout 120 npx "$@" </dev/null 2>&1)"; rc=$?; printf '%s\n' "$out" | tail -4; echo "exit=$rc"; }
shim -c 'cowsay nopkg'
shim -p cowsay@1.6.0 -c 'cowsay withpkg | head -2'
shim -q cowsay@1.6.0 q
shim --bogus x
mkdir -p /tmp/proj/node_modules/.bin && printf '#!/bin/sh\necho LOCAL-BIN "$@"\n' >/tmp/proj/node_modules/.bin/cowsay && chmod -R a+rX /tmp/proj && chmod 755 /tmp/proj/node_modules/.bin/cowsay
say "local bin, no -p (expect LOCAL-BIN a b)"; (cd /tmp/proj && asnode npm_config_cache=/c1 npx cowsay a b </dev/null 2>&1 | tail -3)
say "local bin, with -p (expect a download)"; (cd /tmp/proj && asnode npm_config_cache=/c1 npx -p cowsay@1.6.0 cowsay dl </dev/null 2>&1 | tail -3)

say "MCP backend through the shim on the native binary"
printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"probe","version":"0"}}}' \
  '{"jsonrpc":"2.0","method":"notifications/initialized"}' '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' > /tmp/mcp-in.jsonl
( cat /tmp/mcp-in.jsonl; sleep 30 ) | asnode npm_config_cache=/c1 timeout 120 npx -y @modelcontextprotocol/server-everything >/po/o 2>/po/e
echo "tools/list reply=$(grep -c '"id":2' /po/o) non-JSON stdout lines=$(grep -vc '^{' /po/o)"
chmod 644 /tmp/mcp-in.jsonl
say "ONLINE PART DONE"
