#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
#
# Prove the packaged crate, and run the test suite after a merge (#1812).
#
# The published crate holds the product and no tests. `build`, on every pull
# request, checks its size and that no product file is missing
# (check_crate_contents.py), then compiles the unpacked crate and starts it.
# `run` is the one full Linux run of the suite after a merge. It uses the
# checkout, which has the tests, with the same skip list as ci.yml's `test`
# job, and as an official release build, which no other test run is.
# `install-unlocked` installs the packaged crate the way `cargo install
# mcp-gateway` does (dependencies resolved today, not from the shipped lock) and
# starts it with the key server, whose startup runs the email-hash self-check
# (unlocked-install.yml). Its evidence goes to $UNLOCKED_INSTALL_OUT.
#
#   scripts/ci/packaged-tests.sh build|run|install-unlocked
set -euo pipefail

mode="${1:-}"
case "$mode" in
  build | run | install-unlocked) ;;
  *)
    echo "usage: $0 build|run|install-unlocked" >&2
    exit 2
    ;;
esac

root="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$root"
target="${CARGO_TARGET_DIR:-$root/target}"
export CARGO_TARGET_DIR="$target"

if [ "$mode" = run ]; then
  # The two skips are ci.yml `test`'s: each has a dedicated job that
  # provisions what it needs. The wiring test holds those lists equal.
  # The lib test binary one part at a time, then the other targets, then the doctests, through the shared helper.
  export MCP_GATEWAY_OFFICIAL_RELEASE=1
  "$root/scripts/ci/lib-parts.sh" run --all-features --locked -- \
    --skip a_real_sdk_job_outlives_the_gateway_and_its_owner_reads_the_result \
    --skip mik_7479_full_burst
  exit
fi

cargo package --locked --no-verify
version="$(cargo metadata --format-version 1 --no-deps --locked \
  | python3 -c 'import json,sys; print(next(p["version"] for p in json.load(sys.stdin)["packages"] if p["name"] == "mcp-gateway"))')"
crate="$target/package/mcp-gateway-$version.crate"
test -s "$crate"
# A build from the packaged crate (what `cargo install mcp-gateway` does) is an official release build only through
# .cargo_vcs_info.json, which cargo writes into the .crate alone (scripts/dev/official-build.rs). grep reads the
# whole list (no -q), so pipefail never sees tar cut off early.
if ! tar -tzf "$crate" | grep -xF "mcp-gateway-$version/.cargo_vcs_info.json" >/dev/null; then
  echo "::error::the packaged crate lists no .cargo_vcs_info.json, so a build from it would not count as official" >&2
  exit 1
fi

# Unpacked under the runner's own temp directory, never /tmp: the preview
# sandbox refuses to bind a program that sits under /tmp (a security rule), and
# its rows place their tools inside the crate directory. Off a runner, the
# caller's TMPDIR as before.
unpacked="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/packaged.XXXXXX")"
trap 'rm -rf -- "$unpacked"' EXIT
tar -xzf "$crate" -C "$unpacked"
cd "$unpacked/mcp-gateway-$version"

# The rule, compiled as the crate ships it, must call the unpacked crate official with no marker set.
probe="$unpacked/official-probe"
printf '#[path = "%s"]\nmod official_build;\nfn main() {\n    let here = std::env::current_dir().expect("cwd");\n    std::process::exit(i32::from(!official_build::is_official(None, &here)));\n}\n' \
  "$PWD/scripts/dev/official-build.rs" >"$probe.rs"
rustc --edition 2021 -A dead_code -o "$probe" "$probe.rs"
if ! "$probe"; then
  echo "::error::the unpacked crate is not an official build by scripts/dev/official-build.rs" >&2
  exit 1
fi
if [ "$mode" = install-unlocked ]; then
  out="${UNLOCKED_INSTALL_OUT:?set UNLOCKED_INSTALL_OUT to the evidence directory}"
  mkdir -p "$out"
  # The crate must carry its lock: `cargo install --locked` builds from it.
  if [ ! -s Cargo.lock ]; then
    echo "::error::the packaged crate carries no Cargo.lock, so cargo install --locked cannot rebuild the tested versions"
    exit 1
  fi
  cp Cargo.lock "$out/shipped-Cargo.lock"
  # Exactly what `cargo install mcp-gateway` does: no lock, so every dependency
  # resolves as of today (dev-dependencies left out of the solve). The build
  # log names each version that was compiled; the normalizer's are echoed.
  rm Cargo.lock
  cargo install --path . --debug --root "$out/root" 2>&1 | tee "$out/install.txt"
  # The lock the install's own solve wrote, when it leaves one.
  if [ -f Cargo.lock ]; then
    cp Cargo.lock "$out/resolved-Cargo.lock"
  fi
  sed -E 's/\x1b\[[0-9;]*m//g' "$out/install.txt" \
    | grep -E 'Compiling (icu_|zerovec|zerotrie|tinystr|yoke|potential_utf)' || true
  UNLOCKED_INSTALL_LOG="$out/gateway.log" \
    bash "$root/scripts/ci/check-unlocked-install.sh" "$out/root/bin/mcp-gateway"
elif [ "$mode" = build ]; then
  python3 "$root/scripts/ci/check_crate_contents.py" "$crate" "$root"
  # Cargo drops the test targets from the published manifest; one left behind would warn on every install.
  if ! noise="$(cargo metadata --no-deps --locked --format-version 1 2>&1 >/dev/null)" || grep -qi warning <<<"$noise"; then
    echo "::error::reading the unpacked crate fails or warns: $noise" >&2
    exit 1
  fi
  # Every optional feature compiles, then what `cargo install --locked` builds, which must serve a client.
  cargo check --locked --all-features --bins --examples
  cargo build --locked --release
  bash "$root/scripts/ci/check-unlocked-install.sh" "$target/release/mcp-gateway"
fi
