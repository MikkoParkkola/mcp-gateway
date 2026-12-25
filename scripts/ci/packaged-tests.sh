#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
#
# Build, or run, the test suite from the packaged crate (#1812).
#
# A test that reads a repository file compiles and passes in the checkout even
# when Cargo.toml `include` leaves that file out of the published crate; only a
# build from the packaged crate sees the gap. `build` compiles every test
# target there and runs on every pull request; `run` also executes them, with
# the same skip list as ci.yml's `test` job, after a merge.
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

# The gateway's own workspace crates are packages of their own, and the packaged gateway names them by version. Packed
# together, cargo resolves them from here: a new version of one is not on crates.io before the release.
members=()
while IFS= read -r member; do
  members+=("$member")
done < <(cargo metadata --format-version 1 --no-deps --locked | python3 -c '
import json, sys
gateway = next(p for p in json.load(sys.stdin)["packages"] if p["name"] == "mcp-gateway")
for d in gateway["dependencies"]:
    if d.get("path") and d["kind"] is None:
        print(d["name"])
')
packages=(-p mcp-gateway)
for member in ${members[@]+"${members[@]}"}; do
  packages+=(-p "$member")
done
cargo package --locked --no-verify "${packages[@]}"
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
# Each packed crate beside it stands in for the registry's copy, which does not exist before the release.
if [ "${#members[@]}" -gt 0 ]; then
  mkdir -p "$unpacked/.cargo"
  echo '[patch.crates-io]' >"$unpacked/.cargo/config.toml"
fi
for member in ${members[@]+"${members[@]}"}; do
  for packed in "$target/package/$member"-[0-9]*.crate; do
    tar -xzf "$packed" -C "$unpacked"
    printf '%s = { path = "%s" }\n' "$member" "$unpacked/$(basename "$packed" .crate)" >>"$unpacked/.cargo/config.toml"
  done
done
cd "$unpacked/mcp-gateway-$version"
for member in ${members[@]+"${members[@]}"}; do
  cargo update --quiet -p "$member"
done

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
  # The lib test binary one part at a time, as the Linux part legs build it (the whole one swaps the 16 GB runner
  # past its own step timeouts), N from the packaged build script; then every other test target, named by kind,
  # since `--tests` would select the lib again (scripts/ci/check_swap_jobs.py holds this shape).
  n="$(sed -nE 's/.*const[[:space:]]+N[[:space:]]*:[[:space:]]*u32[[:space:]]*=[[:space:]]*([0-9]+)[[:space:]]*;.*/\1/p' \
    scripts/dev/test-parts-build.rs)"
  if [ -z "$n" ]; then
    echo "::error::the packaged crate's build script declares no const N: u32" >&2
    exit 1
  fi
  for k in $(seq 1 "$n"); do
    MCP_GATEWAY_TEST_PART="$k" cargo test --all-features --locked --lib --no-run
  done
  cargo test --all-features --locked --no-run --test '*' --bins --examples
else
  # The first two skips are ci.yml `test`'s: each has a dedicated job that
  # provisions what it needs. The wiring test holds those lists equal.
  # (mik_5843_ is no longer skipped: docs/SHADOW_SCAN.md and README.md ship in
  # the crate, and packaged-suite is the post-merge run of ci.yml `test`, MIK-8163.)
  # The lib test binary one part at a time, then the other targets, then the doctests, through the shared helper
  # (the crate does not ship scripts/ci, so it runs from the checkout with the unpacked crate as its directory).
  "$root/scripts/ci/lib-parts.sh" run --all-features --locked -- \
    --skip a_real_sdk_job_outlives_the_gateway_and_its_owner_reads_the_result \
    --skip mik_7479_full_burst
fi
