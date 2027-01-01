#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# verify-artifact-licenses.sh — every published artifact must carry the license
# files, not just the git repo (counsel: verify license/notice files in the
# crates tarball, npm tarball, container filesystem, and Homebrew output).
#
# This is a static manifest audit: it asserts each channel's packaging config
# references the required files. It is fast and needs no network/build. Where a
# real build is cheap and the tools exist (cargo), it also does a live check.
set -euo pipefail
cd "$(dirname "$0")/../.."

REQUIRED=(LICENSE LICENSE-MIT LICENSE-NONCOMMERCIAL LICENSES.md NOTICE.md)
rc=0
fail() { echo "FAIL: $*" >&2; rc=1; }
ok()   { echo "ok: $*"; }

# 0. The files exist in the repo.
for f in "${REQUIRED[@]}"; do
  [ -f "$f" ] || fail "repo is missing $f"
done

# 1. crates.io tarball — Cargo.toml `include` must list each file (or there must
#    be no `include`, in which case cargo ships everything not git-ignored).
if grep -Eq '^include[[:space:]]*=[[:space:]]*\[' Cargo.toml; then
  inc="$(awk '/^include[[:space:]]*=[[:space:]]*\[/{f=1} f{print} f&&/\]/{exit}' Cargo.toml)"
  for f in "${REQUIRED[@]}"; do
    grep -q "\"/\{0,1\}$f\"" <<<"$inc" || fail "Cargo.toml include[] omits $f"
  done
  ok "Cargo.toml include[] lists all license files"
else
  ok "Cargo.toml has no include[] (cargo ships all non-ignored files)"
fi
# Live check when cargo is present (lists the exact tarball contents).
if command -v cargo >/dev/null 2>&1; then
  if listing="$(cargo package --list --allow-dirty 2>/dev/null)"; then
    for f in "${REQUIRED[@]}"; do
      grep -qx "$f" <<<"$listing" || fail "cargo package tarball would omit $f"
    done
    ok "cargo package --list contains all license files"
  fi
fi

# 2. npm tarball — package.json `files` must list each, and prepack copies them
#    into the package dir (they live one level up from npm/).
if [ -f npm/package.json ]; then
  for f in "${REQUIRED[@]}"; do
    grep -q "\"$f\"" npm/package.json || fail "npm/package.json files[] omits $f"
  done
  grep -q '"prepack"' npm/package.json || fail "npm/package.json has no prepack to stage license files"
  ok "npm/package.json files[] + prepack cover all license files"
fi

# 3. container image — Dockerfile must COPY the license files into the final image.
if [ -f Dockerfile ]; then
  for f in "${REQUIRED[@]}"; do
    grep -Eq "COPY([^#]*)\b$f\b" Dockerfile || fail "Dockerfile does not COPY $f into the image"
  done
  ok "Dockerfile copies all license files into the image"
fi

# 4. Homebrew — bare-binary formula can't embed a text file, so the caveats
#    block users see on install must point to the commercial terms. Only the
#    text the method returns counts (MIK-7972). The method must be blank or
#    comment lines, one heredoc and `end`: Ruby discards a heredoc that another
#    value follows, so any other shape yields nothing and fails. A comment
#    naming the method, or one inside it, is never printed.
caveats() {
  awk -v q="'" '
    function trim(s) { gsub(/^[ \t]+|[ \t]+$/, "", s); return s }
    !f && /^[ \t]*def caveats[ \t]*$/ { f = 1; next }
    !f { next }
    f != 2 && /^[ \t]*(#.*)?$/ { next }
    f == 1 {
      tag = trim($0)
      if (tag !~ /^<<[~-]?/) exit
      sub(/^<<[~-]?/, "", tag)
      c = substr(tag, 1, 1)
      if (c == q || c == "\"") {
        if (length(tag) < 3 || substr(tag, length(tag), 1) != c) exit
        tag = substr(tag, 2, length(tag) - 2)
      }
      if (tag !~ /^[A-Za-z_][A-Za-z0-9_]*$/) exit
      f = 2; next
    }
    f == 2 { if (trim($0) == tag) { f = 3; next } body = body $0 "\n"; next }
    f == 3 { if (trim($0) == "end") ok = 1; exit }
    END { if (ok) printf "%s", body }
  ' "$1"
}
caveat_rc=0
for f in homebrew/mcp-gateway.rb .github/workflows/release.yml; do
  [ -f "$f" ] || continue
  grep -q 'COMMERCIAL\.md' <<<"$(caveats "$f")" \
    || { fail "$f: formula caveats must point to COMMERCIAL.md"; caveat_rc=1; }
done
[ "$caveat_rc" -eq 0 ] && ok "homebrew formula caveats point to COMMERCIAL.md"

# 5. Package metadata (ADR-013) — the crates and both Homebrew formulas declare
#    the SPDX identifier the file headers carry; npm points at LICENSES.md.
SPDX="PolyForm-Noncommercial-1.0.0"
id="${SPDX//./\\.}"
meta_rc=0
meta_fail() { fail "$@"; meta_rc=1; }
need() { # <file> <extended regex> <what>
  [ -f "$1" ] || { meta_fail "missing $1"; return; }
  grep -Eq "$2" "$1" || meta_fail "$1: $3 must be $SPDX"
}
for f in Cargo.toml crates/*/Cargo.toml; do
  need "$f" "^license[[:space:]]*=[[:space:]]*\"$id\"$" "license"
done
grep -Eq '^[[:space:]]*"license":[[:space:]]*"SEE LICENSE IN LICENSES\.md",?$' npm/package.json \
  || meta_fail "npm/package.json: \"license\" must be \"SEE LICENSE IN LICENSES.md\" (ADR-013)"
need homebrew/mcp-gateway.rb "^[[:space:]]*license \"$id\"$" "license"
need .github/workflows/release.yml "^[[:space:]]*license \"$id\"$" "generated formula license"
[ "$meta_rc" -eq 0 ] && ok "package metadata matches ADR-013"

[ "$rc" -eq 0 ] && echo "ok: all packaged artifacts carry the license files"
exit $rc
