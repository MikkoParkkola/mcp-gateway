#!/usr/bin/env bash
# THROWAWAY probe (never merged): does npm 12.0.2 work with node-tar 8.2.0
# unpacked over its own copy, the way the Dockerfile patches npm's tree today?
# Runs as root in node:24-trixie-slim. Prints everything; never stops early.
set -u
say() { printf '\n===== %s\n' "$*"; }
ok() { echo "CHECK PASS  $*"; }
bad() { echo "CHECK FAIL  $*"; }
apt-get update -qq && apt-get install -y -qq --no-install-recommends ca-certificates curl git >/dev/null

say "npm 12.0.2"
npm install -g --silent npm@12.0.2 && hash -r
ND="$(npm root -g)/npm"; echo "npm $(npm --version) at ${ND}; node $(node --version)"
ver() { node -p "try{require('$1/package.json').version}catch(e){'-'}"; }
say "npm's own copies before the patch"
for d in tar minipass minizlib chownr yallist @isaacs/fs-minipass mkdirp; do echo "$d $(ver "${ND}/node_modules/$d")"; done
echo "who in npm's tree depends on tar, and on which range:"
find "${ND}/node_modules" -name package.json -not -path '*/test/*' -exec node -e '
  const p = require(process.argv[1]); const r = (p.dependencies || {}).tar;
  if (r) console.log("  " + p.name + "@" + p.version + " wants tar " + r);' {} \;

say "tar 8.2.0 and what it needs"
npm view tar@8.2.0 version dist.integrity dependencies --json
deps="$(npm view tar@8.2.0 dependencies --json)"

say "patch: tar 8.2.0 over npm's copy, then each dependency npm's copy does not satisfy"
mkdir -p /tmp/patch && cd /tmp/patch || exit 1
put() { # name version
  npm pack --silent "$1@$2" >/dev/null || { echo "pack $1@$2 failed"; return 1; }
  local f; f="$(ls -t ./*.tgz | head -1)"; local dest="${ND}/node_modules/$1"
  rm -rf "${dest}" && mkdir -p "${dest}" && tar -xzf "${f}" -C "${dest}" --strip-components=1 && rm -f "${f}"
  echo "  put $1@$(ver "${dest}")"
}
put tar 8.2.0
node -e '
  const semver = require(process.argv[1] + "/node_modules/semver");
  const deps = JSON.parse(process.argv[2]);
  for (const [n, r] of Object.entries(deps)) {
    let have = "-"; try { have = require(process.argv[1] + "/node_modules/" + n + "/package.json").version; } catch {}
    console.log(n + " " + r + " " + have + " " + (have !== "-" && semver.satisfies(have, r) ? "ok" : "NEED"));
  }' "${ND}" "${deps}" | while read -r n r have state; do
  echo "  dep ${n} wants ${r}, npm has ${have}: ${state}"
  if [ "${state}" = NEED ]; then put "${n}" "$(npm view "${n}@${r}" version | tail -1 | tr -d "'" | awk '{print $NF}')"; fi
done
echo "tar in npm's tree now: $(ver "${ND}/node_modules/tar")"

say "the Dockerfile's four checks"
mkdir -p /tmp/smoke && cd /tmp/smoke || exit 1
printf '%s' '{"name":"smoke","version":"1.0.0"}' > package.json
if npm pack --loglevel=error >/tmp/pack.out 2>&1 && test -s smoke-1.0.0.tgz; then ok "1 npm pack"; else bad "1 npm pack: $(tail -5 /tmp/pack.out)"; fi
mkdir -p unpack && cd unpack && printf '%s' '{"name":"unpack","version":"1.0.0"}' > package.json
if npm install --loglevel=error --no-audit --no-fund ../smoke-1.0.0.tgz >/tmp/inst.out 2>&1 && test -f node_modules/smoke/package.json; then ok "2 install the packed tarball"
else bad "2 install: $(tail -5 /tmp/inst.out)"; fi
[ "$(npm --version)" = 12.0.2 ] && ok "3 npm --version" || bad "3 npm --version"
npx --version >/dev/null 2>&1 && ok "4 npx --version" || bad "4 npx --version"

say "real use"
cd /tmp || exit 1
out="$(npx -y cowsay@1.6.0 moo 2>&1)"; [[ ${out} == *'^__^'* ]] && ok "5 npx of a real package" || bad "5 npx: $(tail -5 <<< "${out}")"
mkdir -p /tmp/scr && cd /tmp/scr && printf '%s' '{"name":"scr","version":"1.0.0"}' > package.json
out="$(npm install --no-audit --no-fund bcrypt@5.1.1 2>&1 && node -e 'console.log("HASH-OK", require("bcrypt").hashSync("x", 4).slice(0, 7))' 2>&1)"
[[ ${out} == *HASH-OK* ]] && ok "6 install with an install script (bcrypt)" || bad "6 install script: $(tail -5 <<< "${out}")"
mkdir -p /tmp/scope && cd /tmp/scope && printf '%s' '{"name":"scope","version":"1.0.0"}' > package.json
printf '@types:registry=https://registry.npmjs.org/\n' > .npmrc
out="$(npm install --no-audit --no-fund @types/node@22 2>&1)"; [ -f node_modules/@types/node/package.json ] && ok "7 scoped registry install" || bad "7 scoped: $(tail -5 <<< "${out}")"
out="$(npx -y @modelcontextprotocol/server-everything@2.5.0 </dev/null 2>&1 | head -3)"; echo "INFO 7b scoped npx: ${out}" | head -2

say "a tarball with links and long paths"
L=/tmp/links/package; mkdir -p "${L}"
long="$(printf 'd%.0s' $(seq 1 60))/$(printf 'e%.0s' $(seq 1 60))/$(printf 'f%.0s' $(seq 1 40))"
mkdir -p "${L}/${long}" && echo deep > "${L}/${long}/file-with-a-long-name-$(printf 'x%.0s' $(seq 1 80)).txt"
echo target > "${L}/target.txt"; ln -s target.txt "${L}/link.txt"; ln "${L}/target.txt" "${L}/hard.txt"
printf '%s' '{"name":"links","version":"1.0.0"}' > "${L}/package.json"
tar -czf /tmp/links-gnu.tgz -C /tmp/links package
cd "${L}" && npm pack --loglevel=error >/tmp/lpack.out 2>&1 && mv links-1.0.0.tgz /tmp/links-npm.tgz && ok "8 npm pack of long paths and links" || bad "8 npm pack long: $(tail -5 /tmp/lpack.out)"
for t in /tmp/links-gnu.tgz /tmp/links-npm.tgz; do
  [ -f "${t}" ] || continue
  d="$(mktemp -d)"; cd "${d}" && printf '%s' '{"name":"x","version":"1.0.0"}' > package.json
  if npm install --no-audit --no-fund "${t}" >/tmp/li.out 2>&1 && find node_modules/links -name 'file-with-a-long-name-*' | grep -q . ; then
    ok "8 install ${t##*/}: long path present; link.txt is $(stat -c %F node_modules/links/link.txt 2>/dev/null)"
  else bad "8 install ${t##*/}: $(tail -5 /tmp/li.out)"; fi
done

say "if source.once appears: the call sites"
if grep -rq 'source.once' /tmp/*.out 2>/dev/null; then
  grep -rn 'source.once is not a function' /tmp/*.out | head -3
  grep -rn --include='*.js' -E "require\\(['\"]tar['\"]\\)|from ['\"]tar['\"]" "${ND}/node_modules" "${ND}/lib" | grep -v '/tar/' | head -20
  grep -rn --include='*.js' 'source.once\|\.once(' "${ND}/node_modules/tar/dist/commonjs" | head -10
fi
say "PROBE DONE"
