#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# A dispatch-only measurement, kept off the line: an npm fetch under the
# macOS preview's fetch profile, through a local proxy on one port, into a
# 1 GiB image home; the profile's network reach from inside; and where each
# node layout keeps npm. The profile text follows the line's profile.rs plus
# the node layout rules measured for the run phase.
set -uo pipefail

work="$(realpath "${RUNNER_TEMP:?}")/fstep0"
mkdir -p "$work"
summary="${GITHUB_STEP_SUMMARY:-/dev/stdout}"
cred=step0cred
pkgspec=is-number@7.0.0

sw_vers

# --- The proxy: CONNECT only, the credential checked, registry only. Each
# request is logged as one line, so the run can say what npm asked for.
cat >"$work/proxy.py" <<'EOF'
import base64, socket, sys, threading
port, log, cred = int(sys.argv[1]), sys.argv[2], sys.argv[3]
want = "Basic " + base64.b64encode(("x:" + cred).encode()).decode()
allow = {"registry.npmjs.org:443"}
def note(s):
    with open(log, "a") as f: f.write(s + "\n")
def pipe(a, b):
    try:
        while True:
            d = a.recv(65536)
            if not d: break
            b.sendall(d)
    except OSError: pass
    finally:
        for s in (a, b):
            try: s.shutdown(socket.SHUT_RDWR)
            except OSError: pass
def serve(c):
    head = b""
    while b"\r\n\r\n" not in head:
        d = c.recv(4096)
        if not d: return c.close()
        head += d
    lines = head.split(b"\r\n")
    method, target = lines[0].split(b" ")[:2]
    auth = [l.split(b":", 1)[1].strip().decode() for l in lines[1:] if l.lower().startswith(b"proxy-authorization:")]
    target = target.decode()
    if method != b"CONNECT" or target not in allow or auth != [want]:
        note("REFUSED %s %s auth=%s" % (method.decode(), target, bool(auth)))
        c.sendall(b"HTTP/1.1 403 Forbidden\r\n\r\n"); return c.close()
    note("CONNECT %s" % target)
    host, p = target.rsplit(":", 1)
    u = socket.create_connection((host, int(p)), timeout=20)
    c.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
    threading.Thread(target=pipe, args=(u, c), daemon=True).start()
    pipe(c, u)
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", port)); s.listen(64)
while True:
    c, _ = s.accept()
    threading.Thread(target=serve, args=(c,), daemon=True).start()
EOF
# A second localhost listener: anything that reaches it is logged.
cat >"$work/other.py" <<'EOF'
import socket, sys
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", int(sys.argv[1]))); s.listen(8)
while True:
    c, a = s.accept()
    open(sys.argv[2], "a").write("REACHED %s\n" % (a,)); c.close()
EOF
proxy_port=18080
other_port=18081
python3 "$work/proxy.py" "$proxy_port" "$work/proxy.log" "$cred" &
python3 "$work/other.py" "$other_port" "$work/other.log" &
sleep 1

# --- The home: a sparse APFS image of 1 GiB, made and attached with the
# flags the gateway's home code passes, under the per-user temporary folder.
tmp="$(realpath "$(getconf DARWIN_USER_TEMP_DIR)")"
dir="$tmp/mcp-gateway-previews/step0/p1"
mkdir -p "$dir"
chmod 700 "$dir"
hdiutil create -quiet -size 1g -type SPARSE -fs APFS -volname mcp-preview "$dir/home.sparseimage"
mkdir "$dir/home"
hdiutil attach -nobrowse -noautoopen -owners on -mountpoint "$dir/home" "$dir/home.sparseimage" | sed 's/^/attach: /'
home="$dir/home"
echo "home: $home ($(stat -f '%Su %Sp' "$home"))"
protected="$work/protected"
mkdir -p "$protected"

# The trust files npm is given (cafile and two empty npmrc files, as the
# Linux fetch has them): a copy of the system bundle in a folder of its own,
# each file opened by one literal.
cfg="$home/.preview-config"
mkdir -p "$cfg"
cp /etc/ssl/cert.pem "$cfg/ca.pem"
: >"$cfg/empty-user.npmrc"
: >"$cfg/empty-global.npmrc"

# --- The profile, assembled in the line's order: base, system table, the
# key-service denies, the system denies, the layout's rules, the home with its
# ancestors, the trust files, the protected deny, then the proxy port.
lit() { printf '(%s %s (literal "%s"))\n' "$1" "$2" "$3"; }
sub() { printf '(%s %s (subpath "%s"))\n' "$1" "$2" "$3"; }
stat_up() { # stat-only literals for each ancestor of $1 below /
  local d
  d="$(dirname "$1")"
  while [ "$d" != / ]; do lit allow file-read-metadata "$d"; d="$(dirname "$d")"; done
}
profile() { # $1 layout rules file, $2 extra allows file
  printf '(version 1)\n(deny default)\n'
  for op in process-fork process-exec; do printf '(allow %s)\n' "$op"; done
  printf '(allow signal (target same-sandbox))\n'
  lit allow file-read* /
  for p in /usr /bin /System /Library/Frameworks; do sub allow file-read* "$p"; done
  for p in /dev/null /dev/zero; do lit allow 'file-read* file-write*' "$p"; done
  for p in /dev/urandom /private/var/select/sh; do lit allow file-read* "$p"; done
  for n in hw.pagesize_compat kern.ostype kern.osrelease kern.version kern.hostname hw.machine; do
    printf '(allow sysctl-read (sysctl-name "%s"))\n' "$n"
  done
  printf '(deny mach-lookup (global-name-prefix "com.apple.securityd"))\n'
  printf '(deny mach-lookup (global-name "com.apple.SecurityServer"))\n'
  for p in /usr/local /Users /System/Volumes; do sub deny 'file-read* file-write*' "$p"; done
  cat "$1" "$2"
  stat_up "$home"
  sub allow 'file-read* file-write*' "$home"
  for op in file-write-mode file-write-flags; do lit deny "$op" "$home"; done
  # The trust folder lives in the home, written before any process, and no
  # phase may write it.
  sub deny file-write* "$cfg"
  sub deny 'file-read* file-write*' "$protected"
  printf '(allow network-outbound (remote tcp "localhost:%s"))\n' "$proxy_port"
}

# The narrowest allow for one logged denial, or failure when none exists.
rule_for() { # $1 operation, $2 argument
  case "$1" in
    file-read*|file-test-existence) lit allow file-read* "$2" ;;
    file-write*) lit allow "$1" "$2" ;;
    sysctl-read) printf '(allow sysctl-read (sysctl-name "%s"))\n' "$2" ;;
    mach-lookup) printf '(allow mach-lookup (global-name "%s"))\n' "$2" ;;
    # A network denial is reported, never opened: the reach is the question.
    *) return 1 ;;
  esac
}

# One run of the command under profile $1, with exactly the environment in
# the file $FENV (one NAME=value per line), cwd the home, 120 s at most.
attempt() { # $1 profile, $2 output file, rest: the command
  local sb="$1" out="$2"
  shift 2
  local envs=()
  while IFS= read -r line; do envs+=("$line"); done <"$FENV"
  (cd "$home" && env -i "${envs[@]}" /usr/bin/perl -e 'alarm shift; exec @ARGV' 120 \
    /usr/bin/sandbox-exec -f "$sb" "$@" </dev/null >"$out" 2>&1)
}

# The denials the kernel logged since $1 for the sandboxed processes.
denials() {
  sudo log show --start "$1" --style compact --predicate 'eventMessage CONTAINS "deny("' 2>/dev/null |
    grep -E 'Sandbox: [^ ]+\([0-9]+\) deny' |
    sed -n 's/.*Sandbox: \([^ ]*\)([0-9]*) deny([0-9]*) \([^ ]*\) *\(.*\)$/\2 \3	\1/p' | sort -u
}

# Run the command as is first (the answer to "does it complete"), then round
# by round with the exact allow for each new denial, then drop each added
# allow in turn and keep the ones the command fails without.
measure() { # $1 name, $2 layout rules file, rest: the command
  local name="$1" rules="$2"
  shift 2
  local extras="$work/$name.extras" sb="$work/$name.sb" out="$work/$name.out"
  : >"$extras"
  local round=0 rc=1 since first=""
  while [ "$round" -lt 8 ]; do
    round=$((round + 1))
    profile "$rules" "$extras" >"$sb"
    since="$(date '+%Y-%m-%d %H:%M:%S')"
    sleep 1
    attempt "$sb" "$out" "$@"
    rc=$?
    [ -n "$first" ] || { first="$rc"; cp "$out" "$work/$name.first.out"; }
    sleep 2
    local new=0 op arg who rule
    while IFS=$'\t' read -r oparg who; do
      [ -n "$oparg" ] || continue
      op="${oparg%% *}"; arg="${oparg#* }"
      echo "  round $round deny ($who): $op $arg"
      if rule="$(rule_for "$op" "$arg")"; then
        grep -qxF "$rule" "$extras" || { echo "$rule" >>"$extras"; new=1; }
      else
        echo "  round $round UNMAPPED ($who): $op $arg"
      fi
    done < <(denials "$since")
    { [ "$rc" -eq 0 ] || [ "$new" -eq 0 ]; } && break
  done
  echo "RESULT $name first_exit=$first final_exit=$rc rounds=$round"
  echo "  first output: $(tail -c 600 "$work/$name.first.out" | tr '\n' ' ')"
  echo "  final output: $(tail -c 400 "$out" | tr '\n' ' ')"
  if [ "$rc" -eq 0 ] && [ -s "$extras" ]; then
    local kept="$work/$name.kept" trial="$work/$name.trial"
    cp "$extras" "$kept"
    while IFS= read -r rule; do
      grep -vxF "$rule" "$kept" >"$trial"
      profile "$rules" "$trial" >"$sb"
      if attempt "$sb" "$work/$name.trial.out" "$@"; then cp "$trial" "$kept"; fi
    done <"$extras"
    cp "$kept" "$extras"
  fi
  sed 's/^/  REQUIRED: /' "$extras"
  { echo "### $name: first exit $first, final $rc, $round rounds"; echo '```'; cat "$extras"; echo '```'; } >>"$summary"
}

# --- The fetch, in the Linux fetch's two npm steps: a lock first, then a
# clean install from it, scripts off both times.
cat >"$work/fetch.sh" <<'EOF'
#!/bin/sh
# $1 node, $2 npm-cli.js, $3 spec; the home is the working directory.
rm -rf pkg .npm && mkdir pkg || exit 90
"$1" "$2" install --package-lock-only --ignore-scripts --prefix "$PWD/pkg" "$3" || exit 91
test -s pkg/package-lock.json || exit 92
"$1" "$2" ci --ignore-scripts --prefix "$PWD/pkg" || exit 93
ls pkg/node_modules
EOF
chmod 755 "$work/fetch.sh"
cp "$work/fetch.sh" "$home/fetch.sh"

# The fetch's whole environment, the same set of names and values the Linux
# fetch step sets (npm's own settings first here, the proxy ones after).
fetch_env() { # $1 node's folder, $2 npm's folder
  local proxy="http://x:$cred@127.0.0.1:$proxy_port" k
  for k in audit=false fund=false update_notifier=false strict_ssl=true \
    ignore_scripts=true git=/nonexistent/git registry=https://registry.npmjs.org/ \
    cafile="$cfg/ca.pem" userconfig="$cfg/empty-user.npmrc" globalconfig="$cfg/empty-global.npmrc" \
    proxy="$proxy" https_proxy="$proxy"; do
    echo "npm_config_$k"
  done
  for k in HTTP_PROXY HTTPS_PROXY; do echo "$k=$proxy"; done
  echo "NO_PROXY="
  echo "HOME=$home"
  echo "TMPDIR=$home"
  echo "PATH=$1:$2:/usr/bin:/bin"
}

# Where a layout keeps npm: each candidate, its real path, and the version it
# answers when started as `<node> <npm-cli.js>` outside any profile.
npm_places() { # $1 name, $2 node (as named), rest: candidate npm-cli.js paths
  local name="$1" node="$2"
  shift 2
  echo "== npm places, $name: node $node -> $(realpath "$node") ($("$node" --version))"
  for c in "$@"; do
    if [ -e "$c" ]; then
      echo "  candidate $c -> $(realpath "$c"): npm $("$node" "$c" --version 2>&1 | tail -1)"
    else
      echo "  candidate $c: absent"
    fi
  done
}

# One layout: the fetch under the fetch profile, and what the proxy saw.
layout() { # $1 name, $2 node (canonical), $3 npm-cli.js, $4 layout rules file
  local name="$1" node="$2" cli="$3"
  fetch_env "$(dirname "$node")" "$(dirname "$cli")" >"$work/$name.env"
  : >"$work/proxy.log"
  FENV="$work/$name.env" measure "$name-fetch" "$4" /bin/sh "$home/fetch.sh" "$node" "$cli" "$pkgspec"
  sort "$work/proxy.log" | uniq -c | sed 's/^/  proxy saw: /'
}

tree() { sub allow file-read* "$1"; stat_up "$1"; }
deny() { sub deny 'file-read* file-write*' "$1"; }
P=/opt/homebrew
export HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_INSTALL_CLEANUP=1
brew list node >/dev/null 2>&1 || brew install node
brew list node@22 >/dev/null 2>&1 || brew install node@22
{ tree "$P/Cellar"; tree "$P/opt"; tree "$P/lib/node_modules/npm"; } >"$work/brew.rules"
{ deny "$P/etc"; deny "$P/var"; printf '(allow file-read* (regex #"^/opt/homebrew/etc/openssl@[0-9.]+/openssl\\.cnf$"))\n'; } >>"$work/brew.rules"
k22="$(brew --prefix node@22)"
npm_places brew-node "$P/bin/node" "$P/lib/node_modules/npm/bin/npm-cli.js" \
  "$(dirname "$(realpath "$P/bin/node")")/../lib/node_modules/npm/bin/npm-cli.js"
npm_places brew-node@22 "$k22/bin/node" "$k22/lib/node_modules/npm/bin/npm-cli.js" \
  "$P/lib/node_modules/npm/bin/npm-cli.js"
ls -la "$P/lib/node_modules" "$k22/lib/node_modules" 2>&1 | sed 's/^/  ls: /'
layout brew-node "$(realpath "$P/bin/node")" "$(realpath "$P/lib/node_modules/npm/bin/npm-cli.js")" "$work/brew.rules"
layout brew-node22 "$(realpath "$k22/bin/node")" "$(realpath "$k22/lib/node_modules/npm/bin/npm-cli.js")" "$work/brew.rules"

# Node 24's current files from nodejs.org, each checked against the release's
# published sums before use.
dist=https://nodejs.org/dist/latest-v24.x
curl -fsSL -o "$work/sums" "$dist/SHASUMS256.txt"
pick() { awk -v pat="$1" '$2 ~ pat {print $2}' "$work/sums"; }
download() {
  curl -fsSL -o "$work/$1" "$dist/$1" || return 1
  local want got
  want="$(awk -v f="$1" '$2 == f {print $1}' "$work/sums")"
  got="$(shasum -a 256 "$work/$1" | cut -d ' ' -f 1)"
  [ -n "$want" ] && [ "$want" = "$got" ] && echo "sum ok: $1"
}

# nvm's layout: the darwin-arm64 tarball unpacked where `nvm install` puts
# it; the rules open node's own file and npm's package, nothing else there.
tgz="$(pick 'darwin-arm64[.]tar[.]gz$')"
download "$tgz" || { echo "download refused: $tgz"; exit 1; }
v="$(echo "$tgz" | sed -E 's/^node-(v[0-9.]+)-.*/\1/')"
nvm="$(realpath ~)/.nvm/versions/node/$v"
mkdir -p "$nvm"
tar -xzf "$work/$tgz" --strip-components 1 -C "$nvm"
{ lit allow file-read* "$nvm/bin/node"; stat_up "$nvm/bin/node"; tree "$nvm/lib/node_modules/npm"; } >"$work/nvm.rules"
npm_places nvm "$nvm/bin/node" "$nvm/lib/node_modules/npm/bin/npm-cli.js"
layout nvm "$nvm/bin/node" "$nvm/lib/node_modules/npm/bin/npm-cli.js" "$work/nvm.rules"

# The installer package: it writes /usr/local/bin/node and npm's package.
pkgf="$(pick '[.]pkg$')"
download "$pkgf" || { echo "download refused: $pkgf"; exit 1; }
sudo installer -target / -pkg "$work/$pkgf" >/dev/null
{ lit allow file-read* /usr/local/bin/node; stat_up /usr/local/bin/node; tree /usr/local/lib/node_modules/npm; } >"$work/org.rules"
npm_places node.org /usr/local/bin/node /usr/local/lib/node_modules/npm/bin/npm-cli.js
layout node.org "$(realpath /usr/local/bin/node)" "$(realpath /usr/local/lib/node_modules/npm/bin/npm-cli.js)" "$work/org.rules"

# --- Reach from inside the fetch profile (Homebrew node): the proxy port, a
# second localhost port, a direct connection out, and a name lookup. Each
# line reads OK or the error code; the other port's own log says whether
# anything reached it. Outside the profile first, so a refusal inside is the
# profile's and not a closed port.
cat >"$home/reach.js" <<'EOF'
const net = require('net'), dns = require('dns');
const [proxy, other] = process.argv.slice(2).map(Number);
const cases = [['127.0.0.1', proxy], ['::1', proxy], ['localhost', proxy], ['127.0.0.1', other], ['1.1.1.1', 443]];
(async () => {
  for (const [host, port] of cases) {
    await new Promise((done) => {
      const s = net.connect({ host, port, timeout: 4000 });
      const end = (r) => { console.log(`REACH ${host}:${port} ${r}`); s.destroy(); done(); };
      s.on('connect', () => end('OK')); s.on('timeout', () => end('TIMEOUT')); s.on('error', (e) => end(e.code));
    });
  }
  await new Promise((done) => dns.lookup('registry.npmjs.org', (e, a) => { console.log(`LOOKUP registry.npmjs.org ${e ? e.code : 'OK ' + a}`); done(); }));
})();
EOF
bnode="$(realpath "$P/bin/node")"
echo "== reach, outside any profile"
(cd "$home" && "$bnode" reach.js "$proxy_port" "$other_port")
: >"$work/other.log"
printf '%s\n' "PATH=/usr/bin:/bin" "HOME=$home" >"$work/reach.env"
echo "== reach, inside the fetch profile"
# Once each, never round by round: a denial here is the answer, not a gap.
once() { # $1 name, rest: the command
  local name="$1" since
  shift
  profile "$work/brew.rules" /dev/null >"$work/$name.sb"
  since="$(date '+%Y-%m-%d %H:%M:%S')"
  sleep 1
  FENV="$work/reach.env" attempt "$work/$name.sb" "$work/$name.out" "$@"
  echo "RESULT $name exit=$?"
  sed 's/^/  out: /' "$work/$name.out"
  sleep 2
  denials "$since" | sed 's/^/  denied: /'
}
once reach-node "$bnode" "$home/reach.js" "$proxy_port" "$other_port"
once reach-nc /usr/bin/nc -z -w 3 127.0.0.1 "$other_port"
# Writes into the trust folder from inside the profile: each must fail, and
# ca.pem must be unchanged after.
sum_before="$(shasum -a 256 "$cfg/ca.pem")"
once cfg-overwrite /bin/sh -c "echo x > '$cfg/ca.pem'"
once cfg-create /bin/sh -c "echo x > '$cfg/new.txt'"
once cfg-rename /bin/mv "$cfg" "$home/moved"
[ "$(shasum -a 256 "$cfg/ca.pem")" = "$sum_before" ] && echo "CFG ca.pem unchanged" || echo "CFG ca.pem CHANGED"
ls -la "$cfg" "$home/moved" 2>&1 | sed 's/^/  cfg ls: /'
echo "other port log inside the profile: $(wc -l <"$work/other.log" | tr -d ' ') connections"

hdiutil detach -quiet "$home" || hdiutil detach -quiet -force "$home"
echo "done"

