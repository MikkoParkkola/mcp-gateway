#!/bin/bash
# Throwaway evidence probe: never merged. Prints whether pnpm carries node-tar
# and how `pnpm dlx` handles the npx forms, then fails the build on purpose.
set -u
say() { printf '\n===== %s\n' "$*"; }

say "node $(node --version), npm $(npm --version)"
say "dist-tags"; npm view pnpm dist-tags --json
ver="$(npm view pnpm@latest version)"
integ="$(npm view "pnpm@${ver}" dist.integrity)"
url="$(npm view "pnpm@${ver}" dist.tarball)"
say "pnpm ${ver} integrity ${integ} tarball ${url}"
say "registry dependencies (expect none)"; npm view "pnpm@${ver}" dependencies --json

mkdir -p /opt/pnpm /tmp/dl && cd /tmp/dl || exit 1
curl -fsSL "${url}" -o pnpm.tgz || exit 1
got="sha512-$(openssl dgst -sha512 -binary pnpm.tgz | openssl base64 -A)"
say "computed ${got}"; test "${got}" = "${integ}" && echo "INTEGRITY MATCH" || echo "INTEGRITY MISMATCH"
tar -xzf pnpm.tgz -C /opt/pnpm --strip-components=1 || exit 1

say "pnpm package tree (files, sizes)"; find /opt/pnpm -maxdepth 3 | head -80; du -sh /opt/pnpm
say "every package.json under pnpm"; find /opt/pnpm -name package.json | head -200
say "any tar package.json under pnpm"; find /opt/pnpm -path '*node_modules/tar/package.json' -exec sh -c 'echo "$1"; node -p "require(\"$1\").version"' _ {} \;
say "archives or native modules shipped inside pnpm"; find /opt/pnpm \( -name '*.tgz' -o -name '*.tar' -o -name '*.node' -o -name '*.wasm' \) | head -50

say "node-tar marker strings in pnpm files (count per file)"
for m in TAR_BAD_ARCHIVE TAR_ENTRY_INVALID TAR_ENTRY_UNSUPPORTED TAR_ABORT TAR_SYMLINK_ERROR \
         'Unrecognized archive format' 'isaacs/node-tar' 'node-tar' 'minipass' 'Minipass' 'pax header'; do
  echo "--- ${m}"
  grep -rlF -- "${m}" /opt/pnpm 2>/dev/null | while read -r f; do echo "$(grep -oF -- "${m}" "$f" | wc -l) ${f}"; done | head -200
done
say "context around TAR_ markers (first 6)"
grep -rhoE '.{0,80}TAR_(BAD_ARCHIVE|ENTRY_INVALID|SYMLINK_ERROR).{0,80}' /opt/pnpm 2>/dev/null | head -6
say "pnpm's own tarball parser markers"
grep -rlE 'parseTarball|tarball-worker|cafs' /opt/pnpm 2>/dev/null | head -20

# Remove npm before running pnpm, so the dlx runs below prove pnpm needs no npm.
say "registry latest versions and publish times (what npx would take)"
for p in @modelcontextprotocol/server-everything cowsay better-sqlite3; do
  v="$(npm view "$p" version)"; echo "$p latest=$v published=$(npm view "$p" "time[$v]")"
done
rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack \
       /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack
ln -s "/opt/pnpm/$(node -p 'require("/opt/pnpm/package.json").bin.pnpm')" /usr/local/bin/pnpm
say "bin field: $(node -p 'JSON.stringify(require("/opt/pnpm/package.json").bin)')"
say "dist listing"; ls -la /opt/pnpm/dist 2>&1 | head -100
say "marker counts per top-level dist file"
for f in /opt/pnpm/dist/*.*js /opt/pnpm/dist/*.mjs; do [ -f "$f" ] || continue
  printf '%s:' "$f"; for m in TAR_BAD_ARCHIVE TAR_ENTRY_INVALID TAR_SYMLINK_ERROR node-tar Minipass; do printf ' %s=%s' "$m" "$(grep -cF -- "$m" "$f")"; done; echo
done
say "pnpm --version: $(pnpm --version)"; command -v npm || echo "npm absent"
say "find / node_modules/tar/package.json after npm removal"
find / -path '*node_modules/tar/package.json' -not -path '/proc/*' 2>/dev/null

say "pnpm dlx --help"; pnpm dlx --help 2>&1 | head -60
export HOME=/tmp/home && mkdir -p "$HOME"
export pnpm_config_cache_dir=/tmp/pc/cache pnpm_config_store_dir=/tmp/pc/store
try() { say "RUN: $*"; out="$(timeout 120 "$@" </dev/null 2>&1)"; rc=$?; printf '%s\n' "${out}" | tail -15; echo "exit=${rc}"; }
try pnpm dlx cowsay@1.6.0 moo
try pnpm dlx --package=cowsay@1.6.0 cowsay moo
try pnpm --package=cowsay@1.6.0 dlx cowsay moo
try pnpm dlx -p cowsay@1.6.0 -p semver@7.6.3 semver 1.2.3
try pnpm dlx -c 'echo shell-ok; cowsay hi | head -2' --package cowsay@1.6.0
try pnpm --package=cowsay@1.6.0 dlx -c 'cowsay hi | head -2'
try pnpm --silent dlx cowsay@1.6.0 quiet
try pnpm dlx --yes cowsay@1.6.0 yes
say "MCP server via dlx: initialize + tools/list over stdio"
printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"probe","version":"0"}}}' \
  '{"jsonrpc":"2.0","method":"notifications/initialized"}' '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' \
  > /tmp/mcp-in.jsonl
srv=@modelcontextprotocol/server-everything@2025.11.25
mcp() { # $1 label, rest: pnpm options; fresh cache each time; stdout and stderr apart
  label="$1"; shift; rm -rf /tmp/mc && mkdir -p /tmp/mc
  ( cat /tmp/mcp-in.jsonl; sleep 60 ) | pnpm_config_cache_dir=/tmp/mc/c pnpm_config_store_dir=/tmp/mc/s \
    timeout 120 pnpm "$@" >/tmp/mc.out 2>/tmp/mc.err
  say "MCP ${label}: exit=$? stdout first 300 bytes:"; head -c 300 /tmp/mc.out; echo
  echo "stdout non-JSON lines: $(grep -vc '^{' /tmp/mc.out)"; echo "tools/list reply present: $(grep -c '"id":2' /tmp/mc.out)"
  echo "stderr tail:"; tail -8 /tmp/mc.err
}
mcp plain dlx "${srv}"
mcp silent --silent dlx "${srv}"
mcp reporter-silent --reporter=silent dlx "${srv}"
mcp latest dlx @modelcontextprotocol/server-everything
say "failure visibility: missing package, plain and --silent"
for q in "" --silent; do
  timeout 120 pnpm ${q} dlx no-such-pkg-zz9-probe </dev/null >/tmp/f.out 2>/tmp/f.err; rc=$?
  echo "[${q:-plain}] exit=${rc} stdout=$(head -c 300 /tmp/f.out | tr '\n' ' ')"; echo "[${q:-plain}] stderr=$(head -c 300 /tmp/f.err | tr '\n' ' ')"
done
say "where dlx landed"; find /tmp/pc -maxdepth 3 | head -30; ls -la "$HOME" "$HOME/.cache" 2>&1 | head
say "default dirs without env"; unset pnpm_config_cache_dir pnpm_config_store_dir
try pnpm dlx cowsay@1.6.0 default; find "$HOME" -maxdepth 4 -type d | head -30
say "pnpm config list"; pnpm config list 2>&1 | head -40
say "build scripts policy"; pnpm config get onlyBuiltDependencies 2>&1; pnpm config get minimumReleaseAge 2>&1
pnpm config get minimum-release-age 2>&1; pnpm config get dangerouslyAllowAllBuilds 2>&1

say "===== SHIM TESTS (as user node, clean env) ====="
install -m 0755 /npx-shim.sh /usr/local/bin/npx
mkdir -p /po && touch /po/o /po/e && chmod 666 /po/o /po/e
asnode() { runuser -u node -- env -i PATH=/usr/local/bin:/usr/bin:/bin HOME=/home/node "$@"; }
for d in /c1 /c2 /c3 /c4; do mkdir -p "$d" && chown node:node "$d"; done
iso() { # $1 cache dir: one MCP backend start through the shim; then what was written outside it
  m="/po/m$1"; mkdir -p "$(dirname "$m")"; touch "$m"; sleep 1
  ( cat /tmp/mcp-in.jsonl; sleep 30 ) | asnode npm_config_cache="$1" timeout 120 npx -y @modelcontextprotocol/server-everything >/po/o 2>/po/e
  say "iso $1: exit=$? tools/list reply=$(grep -c '"id":2' /po/o) non-JSON stdout lines=$(grep -vc '^{' /po/o)"
  echo "stderr tail:"; tail -5 /po/e
  echo "installed server version: $(find "$1" -path '*server-everything/package.json' -exec node -p 'require(process.argv[1]).version' {} \; | sort -u | tr '\n' ' ')"
  echo "top of $1:"; find "$1" -maxdepth 2 | head -20
  echo "written outside $1 since start:"
  find / -xdev \( -path /proc -o -path /sys -o -path /dev -o -path "$1" -o -path /po \) -prune -o -newer "$m" -print 2>/dev/null | head -40
}
iso /c1
iso /c2
say "sharing between /c1 and /c2"
echo "symlinks leaving their own dir:"
for d in /c1 /c2; do find "$d" -type l | while read -r l; do t="$(readlink -f "$l")"; case "$t" in "$d"/*) ;; *) echo "$l -> $t" ;; esac; done | head -10; done
echo "inodes present in both:"
comm -12 <(find /c1 -type f -printf '%i\n' | sort -u) <(find /c2 -type f -printf '%i\n' | sort -u) | head -5

say "install scripts: better-sqlite3 (native) through the shim, default policy"
asnode npm_config_cache=/c3 timeout 300 npx -y -p better-sqlite3 -c 'echo ran' </dev/null >/po/o 2>/po/e; echo "exit=$?"
cat /po/o; tail -15 /po/e
echo ".node files: $(find /c3 -name '*.node' | head -5 | tr '\n' ' ')"
say "install scripts: --allow-build=better-sqlite3"
asnode pnpm_config_cache_dir=/c4/pc pnpm_config_store_dir=/c4/ps timeout 300 pnpm dlx --allow-build=better-sqlite3 -p better-sqlite3 -c 'echo ran' </dev/null >/po/o 2>/po/e; echo "exit=$?"
tail -10 /po/e; echo ".node files: $(find /c4 -name '*.node' | head -5 | tr '\n' ' ')"

say "shim forms"
shim() { say "npx $*"; out="$(asnode npm_config_cache=/c1 timeout 120 npx "$@" </dev/null 2>&1)"; rc=$?; printf '%s\n' "$out" | tail -6; echo "exit=$rc"; }
shim cowsay@1.6.0 bare
shim -y cowsay@1.6.0 yes
shim --yes --quiet cowsay@1.6.0 quiet
shim -q cowsay@1.6.0 q
shim -p cowsay@1.6.0 cowsay p
shim --package cowsay@1.6.0 cowsay pkg
shim --package=cowsay@1.6.0 cowsay pkgeq
shim -p cowsay@1.6.0 -c 'cowsay shell | head -3'
shim -c 'cowsay nopkg'
shim --registry=x cowsay
shim --bogus cowsay
shim
shim -q no-such-pkg-zz9-probe
say "local preference: npx would run ./node_modules/.bin/cowsay"
mkdir -p /tmp/proj/node_modules/.bin && printf '#!/bin/sh\necho LOCAL-BIN\n' >/tmp/proj/node_modules/.bin/cowsay && chmod 755 /tmp/proj/node_modules/.bin/cowsay && chmod -R a+rX /tmp/proj
(cd /tmp/proj && asnode npm_config_cache=/c1 timeout 120 npx cowsay hi </dev/null 2>&1 | tail -4)

say "PROBE DONE: failing on purpose so the image build stops here"
exit 1
