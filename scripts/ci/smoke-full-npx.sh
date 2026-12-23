#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# The -full image's npx (docker/npx.js) against its rows: pid, scripts,
# registries, tokens, CA, refusals, clean-up, stdin, signals. The host makes
# the fixtures (a test CA, small packages) and the rows run inside the image as
# its own user, with a logging registry on 127.0.0.1. Called by
# smoke-full-image.sh. Usage: smoke-full-npx.sh <image-ref>
set -euo pipefail
IMAGE="${1:?usage: smoke-full-npx.sh <image-ref>}"
HERE="$(cd "$(dirname "$0")" && pwd)"
# The image's size, for comparing a build with the one before it.
echo "image size: $(docker image inspect -f '{{.Size}}' "${IMAGE}") bytes"
FX="$(mktemp -d "${RUNNER_TEMP:-/tmp}/smoke-full-npx.XXXXXX")"
trap 'rm -rf "${FX}"' EXIT

# A test CA and a server certificate it signs, for https://127.0.0.1:4877.
mkdir -p "${FX}/tls"
openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=smoke-ca -keyout "${FX}/tls/ca.key" -out "${FX}/tls/ca.pem" -days 2 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj /CN=127.0.0.1 -keyout "${FX}/tls/key.pem" -out "${FX}/tls/srv.csr" 2>/dev/null
printf 'subjectAltName=IP:127.0.0.1\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n' > "${FX}/tls/ext.cnf"
openssl x509 -req -in "${FX}/tls/srv.csr" -CA "${FX}/tls/ca.pem" -CAkey "${FX}/tls/ca.key" -CAcreateserial \
  -out "${FX}/tls/cert.pem" -days 2 -extfile "${FX}/tls/ext.cnf" 2>/dev/null

# Packages: <name> <bin-json> <package.json extra> <bin source> [install script source].
pkg() {
  local name="$1" bin="$2" extra="$3" src="$4" install="${5:-}" d
  d="$(mktemp -d)"; mkdir -p "${d}/package/bin"
  if [ -n "${install}" ]; then
    extra="${extra},\"scripts\":{\"postinstall\":\"node bin/install.js\"}"
    printf '%s\n' "${install}" > "${d}/package/bin/install.js"
  fi
  printf '{"name":"%s","version":"1.0.0","bin":%s%s}\n' "${name}" "${bin}" "${extra}" > "${d}/package/package.json"
  printf '%s\n' '#!/usr/bin/env node' "${src}" > "${d}/package/bin/cli.js"
  chmod 755 "${d}/package/bin/cli.js"
  tar -czf "${FX}/pkgs/${name/\//__}.tgz" -C "${d}" package
  printf '%s' "${bin}" > "${FX}/pkgs/${name/\//__}.tgz.bin"
  rm -rf "${d}"
}
mkdir -p "${FX}/pkgs"
# Prints its pid, ignored signals and open descriptors, then its args.
REPORT='const fs=require("fs");const st=fs.readFileSync("/proc/self/status","utf8");console.log("PID="+process.pid+" SIGIGN="+(/SigIgn:\s*(\S+)/.exec(st)[1])+" FDS="+fs.readdirSync("/proc/self/fd").filter(f=>+f>2).length+" ARGS="+process.argv.slice(2).join(","))'
pkg pid-probe '{"pid-probe":"bin/cli.js"}' '' "${REPORT}"
pkg @probe/scoped '{"scoped":"bin/cli.js"}' '' 'console.log("SCOPED-OK")'
# A package whose own install script reads stdin, and whose program answers
# the first line it reads: an install must not eat the server's messages.
pkg stdin-probe '{"stdin-probe":"bin/cli.js"}' '' \
  'require("readline").createInterface({input:process.stdin}).once("line",l=>{console.log("GOT:"+l);process.exit(0)})' \
  'let n=0;process.stdin.on("data",d=>{n+=d.length}).on("end",()=>console.error("INSTALL-READ-STDIN-BYTES="+n))'
# Depends on bcrypt 5.1.1, whose install script fetches its native module.
pkg parent-probe '{"parent-probe":"bin/cli.js"}' ',"dependencies":{"bcrypt":"5.1.1"}' \
  'console.log("HASH-OK", require("bcrypt").hashSync("x", 4).slice(0, 7))'
cp "${HERE}/smoke-full-npx-registry.js" "${HERE}/smoke-full-npx-rows.sh" "${FX}/"
chmod -R a+rX "${FX}"

status=0
docker run -e DO_NOT_TRACK=1 --rm --pull never --user 1001:1001 -v "${FX}:/fx:ro" --entrypoint bash \
  "${IMAGE}" /fx/smoke-full-npx-rows.sh || status=$?
# Read-only root filesystem with a writable HOME, as the Helm chart runs it:
# the project falls back from /tmp to HOME, and a server still starts there.
docker run -e DO_NOT_TRACK=1 --rm --pull never --user 1001:1001 --read-only \
  --tmpfs /home/gateway:rw,exec,uid=1001,gid=1001,mode=0700 -e TMPDIR=/tmp -v "${FX}:/fx:ro" --entrypoint bash \
  "${IMAGE}" /fx/smoke-full-npx-rows.sh read-only-tmp || status=$?
exit "${status}"
