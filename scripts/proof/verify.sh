#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
#
# Prove crates/gateway-access: every contract in it, the statements in
# proof.rs and the cases in witnesses.rs. Exits 0 only when all hold.
#
#   scripts/proof/verify.sh [CRATE_DIR]
#
# The verifier is pinned by version and digest and kept in VERUS_HOME
# (default: ~/.cache/gateway-proof). The first run downloads it (about 40 MB)
# and the Rust toolchain it is built for.
set -euo pipefail

VERUS_VERSION=0.2026.12.20.7c69201
VERUS_SHA256=eadaef1792343e7bb8c220d63411d228d898085f5a66bca79e15754cf443b365
VERUS_TOOLCHAIN=1.100.1

root=$(cd "$(dirname "$0")/../.." && pwd)
crate=${1:-$root/crates/gateway-access}
home=${VERUS_HOME:-$HOME/.cache/gateway-proof}
verus=$home/$VERUS_VERSION/verus-x86-linux/verus

if [ ! -x "$verus" ]; then
  if [ "$(uname -sm)" != "Linux x86_64" ]; then
    echo "verify.sh: the pinned verifier is for Linux x86_64" >&2
    exit 2
  fi
  work=$(mktemp -d)
  trap 'rm -rf "$work"' EXIT
  curl --proto '=https' -fsSL -o "$work/verus.zip" \
    "https://github.com/verus-lang/verus/releases/download/release/$VERUS_VERSION/verus-$VERUS_VERSION-x86-linux.zip"
  echo "$VERUS_SHA256  $work/verus.zip" | sha256sum -c --quiet
  mkdir -p "$home/$VERUS_VERSION"
  unzip -q "$work/verus.zip" -d "$home/$VERUS_VERSION"
fi
if ! grep -q "^$VERUS_TOOLCHAIN" <<<"$(rustup toolchain list)"; then
  rustup toolchain install "$VERUS_TOOLCHAIN" --profile minimal --no-self-update
fi

# Nothing may be taken on trust silently: the verifier refuses assumed facts
# (--no-cheating), and the check below refuses a function with no contract,
# which the verifier would skip without a word.
python3 "$root/scripts/proof/contracts.py" "$crate"

cd "$crate"
out=$("$verus" --crate-type lib --edition=2024 --crate-name gateway_access \
  --no-cheating src/lib.rs 2>&1) || { printf '%s\n' "$out"; exit 1; }
verdict=$(grep -E '^verification results::' <<<"$out")
echo "$verdict"
[[ $verdict =~ ^verification\ results::\ [1-9][0-9]*\ verified,\ 0\ errors ]]
