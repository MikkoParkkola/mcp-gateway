#!/bin/bash
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# Throwaway measurement, GitHub's macOS runner only. Usage: probe.sh ARCH
# Uses its own keychain; never the login keychain, never the search list.
set -u
[ "${GITHUB_ACTIONS:-}" = true ] || { echo "runs on GitHub only"; exit 1; }
arch=$1
src=$(cd "$(dirname "$0")" && pwd)
dir=$(mktemp -d "$RUNNER_TEMP/probe.XXXXXX")
cd "$dir" || exit 1
kc="$dir/measure.keychain-db"
lim() { perl -e 'alarm 20; exec @ARGV' "$@"; }
sec() { lim /usr/bin/security "$@"; }

echo "=== $arch on $(sw_vers -productVersion)"
for n in 1 2 3; do
  clang -arch "$arch" -DBUILD=$n -o "build$n" "$src/probe.c" \
    -framework Security -framework CoreFoundation || exit 1
done
cp build1 same
cp build1 resigned && codesign -f -s - -i other-build resigned
cp build1 resigned2 && codesign -f -s - -i third-build resigned2
for f in build1 build2 same resigned resigned2; do
  echo "$f: $(codesign -dvvv "$f" 2>&1 | grep -E '^(Identifier|CDHash|Signature|CodeDirectory|TeamIdentifier)|not signed' | tr '\n' ' ')"
done

sec create-keychain -p throwaway "$kc" && sec unlock-keychain -p throwaway "$kc" || exit 1
sec set-keychain-settings "$kc"

run() { # LABEL PROGRAM ACTION NAME
  local out rc
  out=$(lim "$2" "$kc" "$3" "$4" 2>&1); rc=$?
  echo "$1 | $(basename "$2") | $out | exit $rc"
}

echo "--- a: today's write"
run a ./build1 write a
run a ./build1 access a
for p in build1 same resigned build2; do run a "./$p" read a; done
run a-control-again ./build1 read a

echo "--- b: any application"
run b ./build1 write-any b
run b ./build1 access b
for p in build1 same resigned build2; do run b "./$p" read b; done

echo "--- c: b after a second change, and at the same path"
for p in resigned2 build3; do run c "./$p" read b; done
cp build1 app
run c ./app write-any c-any
run c ./app write c-today
run c ./app read c-any
cp build2 next && mv -f next app
run c-replaced-once ./app read c-any
run c-replaced-once ./app read c-today
cp build3 next && mv -f next app
run c-replaced-twice ./app read c-any
run c-replaced-twice ./app read c-today

echo "--- d: the security program, value on stdin"
printf 'add-generic-password -a mcp-gateway -s d -l d -w measured-value "%s"\n' "$kc" | sec -i
echo "d | write by security -i | exit $?"
got=$(sec find-generic-password -a mcp-gateway -s d -w "$kc" 2>&1 </dev/null); rc=$?
[ "$got" = measured-value ] && got="value matches"
echo "d | read by security | $got | exit $rc"
run d ./build1 access d
for p in build1 build2; do run d-read-by-program "./$p" read d; done

echo "--- e: entries written the old way, handled by a new build"
for n in e-delete e-update e-access; do run e ./build1 write $n; done
run e ./build2 delete e-delete
run e-gone ./build2 read e-delete
run e-again ./build2 write-any e-delete
run e-again ./build3 read e-delete
run e ./build2 update e-update
run e-after-update ./build2 read e-update
run e-after-update ./build1 read e-update
run e ./build2 access e-access

sec delete-keychain "$kc"
echo "=== end $arch"
