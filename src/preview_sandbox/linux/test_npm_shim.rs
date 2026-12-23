// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A fake npm for the fetch rows: a shell shim in an NVM-shaped tree whose
//! `install` step writes a given lock and whose `ci` step installs a given
//! program as the package `mcp-shim`'s bin. Standard library only, so the
//! lib's fetch rows and the route's integration rows share this one file
//! (`#[path]`); each crate's root declares `test_stub`, which writes the
//! shim's files.
#![allow(
    dead_code,
    reason = "each crate that includes this file uses part of it"
)]

use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use crate::test_stub;

/// The lock a passing shim's first step writes: one registry tarball.
pub(crate) const LOCK: &str = r#"{"lockfileVersion":3,"packages":{"":{"dependencies":{"mcp-shim":"1.0.0"}},"node_modules/mcp-shim":{"version":"1.0.0","resolved":"https://registry.npmjs.org/mcp-shim/-/mcp-shim-1.0.0.tgz"}}}"#;

/// npm as a shell script: `--version` answers on the host; `install` and
/// `ci` record their argv and exact environment, write `lock` or the bin
/// under the `--prefix` they were given, then run `hook` with `$step` and
/// `$pkg` set. A missing prefix or a failed lock write fails the step. The
/// fetch's PATH holds only node's and npm's directories, so the shim names
/// the system tools' directories after reading its own environment
/// (`/proc/$$/environ` keeps the exec'd one).
fn npm_shim(tree: &Path, lock: &str, hook: &str) -> String {
    let run_bin = run_bin_in(tree);
    format!(
        r#"#!/bin/sh
case "$1" in
--version) echo 10.2.0; exit 0;;
install|ci) step=$1;;
*) echo "shim: unexpected $1" >&2; exit 2;;
esac
PATH=/usr/bin:/bin
export PATH
home=${{SHIM_HOME:-/preview-home}}
obs=$home/obs
pkg=
prev=
for a in "$@"; do [ "$prev" = --prefix ] && pkg=$a; prev=$a; done
[ -n "$pkg" ] || {{ echo "shim: $step without --prefix" >&2; exit 4; }}
mkdir -p "$obs"
printf '%s\n' "$@" > "$obs/$step.argv"
tr '\0' '\n' < /proc/$$/environ | LC_ALL=C sort > "$obs/$step.env"
if [ "$step" = install ]; then
  printf '%s' '{lock}' > "$pkg/package-lock.json" || {{ echo "shim: writing the lock failed" >&2; exit 5; }}
else
  # As npm ci lays it out: the package with its manifest naming its bin, and
  # the .bin link; the run's entry point is read from the manifest.
  mkdir -p "$pkg/node_modules/mcp-shim" "$pkg/node_modules/.bin"
  printf '%s' '{{"name":"mcp-shim","version":"1.0.0","bin":{{"mcp-shim":"cli.sh"}}}}' \
    > "$pkg/node_modules/mcp-shim/package.json"
  cp "{run_bin}" "$pkg/node_modules/mcp-shim/cli.sh"
  chmod 755 "$pkg/node_modules/mcp-shim/cli.sh"
  ln -sf ../mcp-shim/cli.sh "$pkg/node_modules/.bin/mcp-shim"
fi
{hook}
exit 0
"#,
        run_bin = run_bin.display()
    )
}

/// Where the installed program lives: inside npm's package, the one
/// directory of the tree besides node's file that the root shows.
pub(crate) fn run_bin_in(tree: &Path) -> PathBuf {
    tree.join("lib/node_modules/npm/run-bin.sh")
}

/// The shim's tree under `root`, its first step writing `lock` (no single
/// quote in it) and its `ci` step installing `program`: the tree's `bin`
/// directory, which holds `node`, `npm` and `npx`.
pub(crate) fn build(root: &Path, lock: &str, hook: &str, program: &str) -> PathBuf {
    let tree = root.join(".nvm/versions/node/v20.0.0");
    let bin = tree.join("bin");
    let npm_pkg = tree.join("lib/node_modules/npm/bin");
    std::fs::create_dir_all(&bin).expect("bin");
    std::fs::create_dir_all(&npm_pkg).expect("npm package");
    let script = test_stub::write_executable;
    script(&run_bin_in(&tree), program);
    script(&npm_pkg.join("npm-cli.js"), &npm_shim(&tree, lock, hook));
    script(&npm_pkg.join("npx-cli.js"), "#!/bin/sh\nexit 3\n");
    script(&bin.join("node"), "#!/bin/sh\nexit 3\n");
    symlink(npm_pkg.join("npm-cli.js"), bin.join("npm")).expect("npm link");
    symlink(npm_pkg.join("npx-cli.js"), bin.join("npx")).expect("npx link");
    bin
}
