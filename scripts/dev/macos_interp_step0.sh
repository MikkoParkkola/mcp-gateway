#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# Measurement only, never merged: runs node and npm under the macOS preview's
# run and fetch profiles for three node layouts and names every denied
# operation. The profile text mirrors src/preview_sandbox/macos/profile.rs.
set -uo pipefail

work="$(realpath "${RUNNER_TEMP:?}")/step0"
home="$work/home"
protected="$work/protected"
mkdir -p "$home" "$protected"
summary="${GITHUB_STEP_SUMMARY:-/dev/stdout}"

# The profile.rs baseline, then the layout's allows, the extras a round
# found, the layout's own denies, the home, the protected denies, the reach.
profile() { # $1 allows file, $2 extras file, $3 denies file, $4 phase
  cat <<'EOF'
(version 1)
(deny default)
(allow process-fork)
(allow process-exec)
(allow signal (target same-sandbox))
(allow file-read* (literal "/"))
(allow file-read* (subpath "/usr"))
(allow file-read* (subpath "/bin"))
(allow file-read* (subpath "/System"))
(allow file-read* (subpath "/Library/Frameworks"))
(allow file-read* file-write* (literal "/dev/null"))
(allow file-read* file-write* (literal "/dev/zero"))
(allow file-read* (literal "/dev/urandom"))
(allow file-read* (literal "/private/var/select/sh"))
(deny mach-lookup (global-name-prefix "com.apple.securityd"))
(deny mach-lookup (global-name "com.apple.SecurityServer"))
(deny file-read* file-write* (subpath "/usr/local"))
(deny file-read* file-write* (subpath "/Users"))
(deny file-read* file-write* (subpath "/System/Volumes"))
EOF
  cat "$1" "$2" "$3"
  # The home's own ancestors, stat only: node resolves real paths through
  # every one of them.
  ancestors "$home"
  printf '(allow file-read* file-write* (subpath "%s"))\n' "$home"
  printf '(deny file-write-mode (literal "%s"))\n' "$home"
  printf '(deny file-write-flags (literal "%s"))\n' "$home"
  printf '(deny file-write-acl (literal "%s"))\n' "$home"
  printf '(deny file-write-owner (literal "%s"))\n' "$home"
  printf '(deny file-read* file-write* (subpath "%s"))\n' "$protected"
  if [ "$4" = fetch ]; then
    echo '(allow network-outbound (remote tcp "localhost:9"))'
  fi
}

# Stat-only literals for every ancestor of $1 below /.
ancestors() {
  local d
  d="$(dirname "$1")"
  while [ "$d" != / ]; do
    printf '(allow file-read-metadata (literal "%s"))\n' "$d"
    d="$(dirname "$d")"
  done
}

# One denial line from the kernel's log as the narrowest allow for it, or
# nothing (printed as unmapped) when no exact filter exists.
allow_for() { # $1 operation, $2 argument
  case "$1" in
    file-read*|file-test-existence) printf '(allow file-read* (literal "%s"))\n' "$2" ;;
    file-write-data) printf '(allow file-write-data (literal "%s"))\n' "$2" ;;
    sysctl-read) printf '(allow sysctl-read (sysctl-name "%s"))\n' "$2" ;;
    mach-lookup) printf '(allow mach-lookup (global-name "%s"))\n' "$2" ;;
    iokit-open*) printf '(allow iokit-open (iokit-user-client-class "%s"))\n' "$2" ;;
    ipc-posix-shm-read*) printf '(allow ipc-posix-shm-read-data (ipc-posix-name "%s"))\n' "$2" ;;
    *) return 1 ;;
  esac
}

# One run of $@ under profile file $1; the exit status is the command's.
attempt() { # $1 profile file, $2 output file, rest: the command
  local sb="$1" out="$2"
  shift 2
  # shellcheck disable=SC2086 # MEASURE_ENV is a list of NAME=value words
  (cd "$home" && env HOME="$home" PATH="${MEASURE_PATH:-/usr/bin:/bin}" ${MEASURE_ENV:-} \
    perl -e 'alarm shift; exec @ARGV' 60 sandbox-exec -f "$sb" "$@" \
    <"${MEASURE_STDIN:-/dev/null}" >"$out" 2>&1)
}

# Run $@ under the profile, round by round, adding the exact allow for each
# new denial until the command succeeds or a round adds nothing; then drop
# each added allow in turn and keep only those the command fails without.
measure() { # $1 name, $2 allows, $3 denies, $4 phase, rest: the command
  local name="$1" allows="$2" denies="$3" phase="$4"
  shift 4
  local extras="$work/$name.extras" sb="$work/$name.sb" out="$work/$name.out"
  : >"$extras"
  local round=0 rc=1 since
  while [ "$round" -lt 12 ]; do
    round=$((round + 1))
    profile "$allows" "$extras" "$denies" "$phase" >"$sb"
    since="$(date '+%Y-%m-%d %H:%M:%S')"
    sleep 1
    attempt "$sb" "$out" "$@"
    rc=$?
    sleep 2
    local new=0
    while read -r op arg; do
      [ -n "$op" ] || continue
      echo "  round $round deny: $op $arg"
      local rule
      if rule="$(allow_for "$op" "$arg")"; then
        if ! grep -qxF "$rule" "$extras"; then
          echo "$rule" >>"$extras"
          new=1
        fi
      else
        echo "  round $round UNMAPPED: $op $arg"
      fi
    done < <(sudo log show --start "$since" --style compact \
      --predicate 'eventMessage CONTAINS "deny("' 2>/dev/null |
      grep -E 'Sandbox: (node|env|sh|bash|npm|step0-fixture)\(' |
      sed -n 's/.*Sandbox: [^ ]*([0-9]*) deny([0-9]*) \([^ ]*\) *\(.*\)$/\1 \2/p' | sort -u)
    if [ "$rc" -eq 0 ] || [ "$new" -eq 0 ]; then
      break
    fi
  done
  echo "RESULT $name phase=$phase exit=$rc rounds=$round extras=$(wc -l <"$extras" | tr -d ' ')"
  echo "  output: $(head -c 300 "$out" | tr '\n' ' ')"
  grep -E '^(EXECPATH|BIN|MCP) ' "$out" | sed 's/^/  saw: /'
  sed 's/^/  seen: /' "$extras"
  if [ "$rc" -eq 0 ]; then
    # Drop each added allow in turn; keep it only if the command fails
    # without it (three tries, so one flaky pass cannot drop a needed one).
    local kept="$work/$name.kept" trial="$work/$name.trial" rule
    cp "$extras" "$kept"
    while IFS= read -r rule; do
      grep -vxF "$rule" "$kept" >"$trial"
      profile "$allows" "$trial" "$denies" "$phase" >"$sb"
      local ok=1 try
      for try in 1 2 3; do
        attempt "$sb" "$work/$name.trial.out" "$@" || { ok=0; break; }
      done
      if [ "$ok" -eq 1 ]; then cp "$trial" "$kept"; fi
    done <"$extras"
    sed 's/^/  REQUIRED: /' "$kept"
    cp "$kept" "$extras"
  fi
  {
    echo "### $name ($phase): exit $rc after $round rounds"
    echo '```'
    cat "$extras"
    echo '```'
  } >>"$summary"
}

# The three commands, under both phases.
run_layout() { # $1 name, $2 node (real path), $3 npm-cli.js, $4 allows, $5 denies
  local name="$1" node="$2" cli="$3"
  echo "== $name: $node"
  otool -L "$node" | sed 's/^/  links: /'
  for phase in run fetch; do
    measure "$name-version-$phase" "$4" "$5" "$phase" "$node" --version
    MEASURE_STDIN="$home/request.json" measure "$name-mcp-$phase" "$4" "$5" "$phase" "$node" "$home/server.js"
    measure "$name-npm-$phase" "$4" "$5" "$phase" "$node" "$cli" --version
  done
  # node started again by name, PATH leading to the real node's folder: a
  # server spawning `node`, a script through `#!/usr/bin/env node`, and an
  # npm install script.
  MEASURE_PATH="$(dirname "$node"):/usr/bin:/bin" measure "$name-spawn-run" "$4" "$5" run \
    "$node" -e "require('child_process').execFileSync('node',['-e','console.log(\"EXECPATH\",process.execPath)'],{stdio:'inherit'})"
  MEASURE_PATH="$(dirname "$node"):/usr/bin:/bin" measure "$name-shebang-run" "$4" "$5" run "$home/shebang.js"
  rm -rf "$home/node_modules" "$home/package-lock.json" "$home/package.json"
  MEASURE_PATH="$(dirname "$node"):/usr/bin:/bin" measure "$name-installscript-fetch" "$4" "$5" fetch \
    "$node" "$cli" install --offline --no-audit --no-fund --foreground-scripts "$home/fixture.tgz"
}

# An MCP-shaped server: one JSON-RPC request on stdin, one answer on stdout,
# loading the modules servers commonly load.
cat >"$home/server.js" <<'EOF'
const readline = require('readline'); require('http'); require('https'); require('crypto'); require('fs'); require('os'); require('path'); require('url');
const rl = readline.createInterface({ input: process.stdin });
rl.on('line', (line) => { const req = JSON.parse(line); console.log('MCP ' + JSON.stringify({ jsonrpc: '2.0', id: req.id, result: { serverInfo: { name: 'step0' } } })); rl.close(); });
EOF
echo '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' >"$home/request.json"
printf '#!/usr/bin/env node\nconsole.log("BIN", process.execPath);\n' >"$home/shebang.js"
chmod 755 "$home/shebang.js"

# The fixture package, as an npm tarball (a `package/` prefix), in the home.
mkdir -p "$work/pkg/package"
cat >"$work/pkg/package/package.json" <<'EOF'
{"name": "step0-fixture", "version": "1.0.0", "bin": {"step0-fixture": "bin.js"},
 "scripts": {"install": "node -e \"console.log('EXECPATH', process.execPath)\""}}
EOF
printf '#!/usr/bin/env node\nconsole.log("BIN", process.execPath);\n' >"$work/pkg/package/bin.js"
chmod 755 "$work/pkg/package/bin.js"
tar -czf "$home/fixture.tgz" -C "$work/pkg" package

# A tree allow with its ancestors.
tree() { printf '(allow file-read* (subpath "%s"))\n' "$1"; ancestors "$1"; }
deny() { printf '(deny file-read* file-write* (subpath "%s"))\n' "$1"; }

sw_vers
base=https://nodejs.org/dist/latest-v24.x
curl -fsSL "$base/SHASUMS256.txt" -o "$work/SHASUMS256.txt"
fetch() { # $1 file name: download into $work and check its sum
  curl -fsSL "$base/$1" -o "$work/$1"
  (cd "$work" && grep " $1\$" SHASUMS256.txt | shasum -a 256 -c -)
}

# 1. Homebrew node on Apple silicon.
P=/opt/homebrew
HOMEBREW_NO_AUTO_UPDATE=1 brew list node >/dev/null 2>&1 || HOMEBREW_NO_AUTO_UPDATE=1 brew install node
{ tree "$P/Cellar"; tree "$P/opt"; tree "$P/lib/node_modules/npm"; } >"$work/brew.allows"
{ deny "$P/etc"; deny "$P/var"; echo '(allow file-read* (regex #"^/opt/homebrew/etc/openssl@[0-9.]+/openssl\.cnf$"))'; } >"$work/brew.denies"
if [ "${STEP0_ONLY:-}" = repeat ]; then
  # The Homebrew shebang case 20 times on the final profile: the six reads.
  for name in hw.pagesize_compat kern.ostype kern.osrelease kern.version kern.hostname hw.machine; do
    printf '(allow sysctl-read (sysctl-name "%s"))\n' "$name"
  done >"$work/six"
  profile "$work/brew.allows" "$work/six" "$work/brew.denies" run >"$work/repeat.sb"
  node="$(realpath "$P/bin/node")"
  failures=0
  for try in $(seq 1 20); do
    since="$(date '+%Y-%m-%d %H:%M:%S')"
    sleep 1
    if MEASURE_PATH="$(dirname "$node"):/usr/bin:/bin" attempt "$work/repeat.sb" "$work/repeat.out" "$home/shebang.js"; then
      echo "TRY $try ok: $(tr '\n' ' ' <"$work/repeat.out")"
    else
      failures=$((failures + 1))
      sleep 2
      echo "TRY $try FAILED: $(head -c 300 "$work/repeat.out" | tr '\n' ' ')"
      sudo log show --start "$since" --style compact --predicate 'eventMessage CONTAINS "deny("' 2>/dev/null |
        grep -E 'Sandbox: (node|env|sh|bash)\(' | sed 's/^/  denial: /'
    fi
  done
  echo "REPEAT failures: $failures of 20"
  exit 0
fi
run_layout brew "$(realpath "$P/bin/node")" "$P/lib/node_modules/npm/bin/npm-cli.js" "$work/brew.allows" "$work/brew.denies"
# The rule opens openssl.cnf only: a file beside it and npm's npmrc stay shut.
echo canary | sudo tee "$P/etc/openssl@4/openssl.cnf.bak" "$P/etc/npmrc.step0" >/dev/null
for f in "$P/etc/openssl@4/openssl.cnf" "$P/etc/openssl@4/openssl.cnf.bak" "$P/etc/npmrc.step0"; do
  profile "$work/brew.allows" /dev/null "$work/brew.denies" run >"$work/canary.sb"
  if sandbox-exec -f "$work/canary.sb" /bin/cat "$f" >/dev/null 2>&1; then echo "CANARY read: $f"; else echo "CANARY refused: $f"; fi
done

# 2. nvm's layout, from the official tarball (what `nvm install` unpacks).
tarball="$(awk '/darwin-arm64\.tar\.gz$/ {print $2}' "$work/SHASUMS256.txt")"
fetch "$tarball"
version="${tarball#node-}"
version="${version%-darwin-arm64.tar.gz}"
root="$(realpath ~)/.nvm/versions/node/$version"
mkdir -p "$root"
tar -xzf "$work/$tarball" -C "$root" --strip-components 1
tree "$root" >"$work/nvm.allows"
deny "$root/etc" >"$work/nvm.denies"
run_layout nvm "$root/bin/node" "$root/lib/node_modules/npm/bin/npm-cli.js" "$work/nvm.allows" "$work/nvm.denies"

# 3. The node.org installer: /usr/local/bin/node and npm's package only.
echo "before the installer:"
ls -la /usr/local/bin/node /usr/local/lib/node_modules 2>&1 | sed 's/^/  /'
pkg="$(awk '/\.pkg$/ {print $2}' "$work/SHASUMS256.txt")"
fetch "$pkg"
sudo installer -pkg "$work/$pkg" -target /
{
  printf '(allow file-read* (literal "%s"))\n' /usr/local/bin/node
  ancestors /usr/local/bin/node
  tree /usr/local/lib/node_modules/npm
} >"$work/pkg.allows"
deny /usr/local/etc >"$work/pkg.denies"
run_layout pkg "$(realpath /usr/local/bin/node)" /usr/local/lib/node_modules/npm/bin/npm-cli.js "$work/pkg.allows" "$work/pkg.denies"
echo "the installer's files outside its two paths:"
pkgutil --pkgs | grep -i node | while read -r id; do pkgutil --files "$id" | sed -n '1,400p' | grep -v -E '^(usr/local/bin/node|usr/local/lib/node_modules/npm)' | head -20 | sed "s/^/  $id: /"; done
