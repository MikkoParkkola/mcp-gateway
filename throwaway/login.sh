#!/bin/bash
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# Throwaway: the login keychain of a GitHub-hosted runner, which is wiped after
# the job. Own entry names and made-up values only; lists no other entry.
set -u
[ "${GITHUB_ACTIONS:-}" = true ] && [ "${RUNNER_ENVIRONMENT:-}" = github-hosted ] ||
  { echo "runs on a GitHub-hosted runner only"; exit 1; }
src=$(cd "$(dirname "$0")" && pwd)
dir=$(mktemp -d "$RUNNER_TEMP/login.XXXXXX")
cd "$dir" || exit 1
p=mcp-gateway-measure
names="$p-today $p-b $p-app-today $p-app-b $p-old"
lim() { perl -e 'alarm 20; exec @ARGV' "$@"; }
sec() { lim /usr/bin/security "$@"; }
gone() { sec delete-generic-password -a mcp-gateway -s "$1" </dev/null >/dev/null 2>&1; }
# shellcheck disable=SC2329 # called by the trap
cleanup() {
  for n in $names; do
    gone "$n"
    sec find-generic-password -a mcp-gateway -s "$n" </dev/null >/dev/null 2>&1
    echo "cleanup | $n | find afterwards exits $? (44 = not there)"
  done
}
trap cleanup EXIT

echo "=== login keychain on $(sw_vers -productVersion) $(uname -m)"
echo "default: $(sec default-keychain) ; $(sec show-keychain-info 2>&1)"
for n in 1 2 3; do
  clang -DBUILD=$n -o "c$n" "$src/probe.c" -framework Security -framework CoreFoundation || exit 1
done
cp c1 same
cp c1 resigned && codesign -f -s - -i other-build resigned

c() { # LABEL PROGRAM ACTION NAME
  local out rc
  out=$(lim "./$2" - "$3" "$4" 2>&1); rc=$?
  # A partition list is a property list written as hex: show it as text.
  echo "$1 | $2 | $out | exit $rc" |
    perl -pe 's/text ([0-9a-f]{40,})/my $t = pack("H*", $1); $t =~ s{\s+}{ }g; "text (decoded) $t"/e'
}

echo "--- 1: today's write and b, side by side"
c 1 c1 write "$p-today"
c 1 c1 write-any "$p-b"
for prog in c1 same resigned c2; do
  c 1 "$prog" read "$p-today"
  c 1 "$prog" read "$p-b"
done
cp c1 app
c 1 app write "$p-app-today"
c 1 app write-any "$p-app-b"
cp c2 next && mv -f next app
c 1-replaced app read "$p-app-today"
c 1-replaced app read "$p-app-b"
cp c3 next && mv -f next app
c 1-replaced-twice app read "$p-app-today"
c 1-replaced-twice app read "$p-app-b"
c 1-control c1 read "$p-today"

echo "--- 2: the access lists macOS attached"
c 2 c1 access "$p-today"
c 2 c1 access "$p-b"

echo "--- 4: search with attributes only"
for prog in c1 c2; do
  c 4 "$prog" exists "$p-today"
  c 4 "$prog" exists "$p-b"
done
c 4 c2 exists "$p-never-written"

echo "--- 3: deletes and the repair of an old entry"
c 3 c2 delete "$p-b"
c 3 c2 exists "$p-b"
c 3 c2 delete "$p-today"
c 3 c1 write "$p-old"
c 3 c2 read "$p-old"
gone "$p-old"
echo "3 | step 1, security delete | exit $?"
lim expect "$src/prompt.exp" "$p-old"
echo "3 | step 2, security add with the terminal question | exit $?"
c 3 c1 read "$p-old"
c 3 c2 read "$p-old"
c 3 c1 access "$p-old"
c 3 c2 delete "$p-old"
