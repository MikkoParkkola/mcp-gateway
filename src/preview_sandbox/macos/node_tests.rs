// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Rows for the macOS node layouts (ADR-027): which canonical
//! paths are a supported node, which are system tools by the profile's own
//! table, and which are refused by name. Pure paths: every unix test build
//! that includes test part 1.

use std::path::{Path, PathBuf};

use super::{Layout, Node, PYTHON, UNSUPPORTED, beside, classify, program};
use crate::preview_sandbox::Refusal;

const HOME: &str = "/Users/u";
const BREW: &str = "/opt/homebrew/Cellar/node/9.8.7/bin/node";
const NVM: &str = "/Users/u/.nvm/versions/node/v9.8.7/bin/node";

fn node(path: &str) -> Result<Node, Refusal> {
    classify(Path::new(path), Path::new(HOME))
}

fn unsupported() -> Refusal {
    Refusal::Command(UNSUPPORTED.to_owned())
}

/// Kills "a formula other than node or node@<digits> gets the store rule"
/// (m-shape-open, m-anchor-loose) and "a file other than the keg's
/// bin/node counts".
#[test]
fn homebrew_node_is_the_node_keg_bin_node_only() {
    for good in [BREW, "/opt/homebrew/Cellar/node@22/22.0.5/bin/node"] {
        let found = node(good).expect(good);
        assert_eq!(found.layout, Layout::Homebrew, "{good}");
        assert_eq!(found.binary, PathBuf::from(good));
    }
    for bad in [
        "/opt/homebrew/Cellar/node-foo/1/bin/node",
        "/opt/homebrew/Cellar/node@22x/1/bin/node",
        "/opt/homebrew/Cellar/node@/1/bin/node",
        "/opt/homebrew/Cellar/node/9.8.7/bin/node2",
        "/opt/homebrew/Cellar/node/9.8.7/libexec/bin/node",
        "/opt/homebrew/Cellar/node/bin/node",
        "/opt/homebrew/bin/node",
        "/usr/local/Cellar/node/9.8.7/bin/node",
    ] {
        assert_eq!(node(bad), Err(unsupported()), "{bad}");
    }
}

/// Kills "any tree under the home counts as nvm" and "another user's nvm
/// counts".
#[test]
fn nvm_node_is_a_version_trees_bin_node_in_the_users_own_home() {
    let found = node(NVM).expect("nvm");
    assert_eq!(
        found.layout,
        Layout::Nvm(PathBuf::from("/Users/u/.nvm/versions/node/v9.8.7"))
    );
    for bad in [
        "/Users/u/.nvm/other/bin/node",
        "/Users/u/.nvm/versions/node/bin/node",
        "/Users/u/.nvm/versions/node/v9.8.7/lib/node",
        "/Users/v/.nvm/versions/node/v9.8.7/bin/node",
        "/Users/u/.volta/tools/image/node/9.8.7/bin/node",
    ] {
        assert_eq!(node(bad), Err(unsupported()), "{bad}");
    }
}

/// Kills "anything under /usr/local counts as the node.org installer".
#[test]
fn the_installer_node_is_usr_local_bin_node_alone() {
    let found = node("/usr/local/bin/node").expect("installer");
    assert_eq!(found.layout, Layout::Installer);
    for bad in ["/usr/local/bin/nodejs", "/usr/local/opt/node/bin/node"] {
        assert_eq!(node(bad), Err(unsupported()), "{bad}");
    }
}

/// Kills "node@22 is given the shared npm" (that one is the plain formula's,
/// of another version) and "a versioned keg's profile still opens it".
#[test]
fn each_node_gets_its_own_npm() {
    let shared = "/opt/homebrew/lib/node_modules/npm";
    let table = [
        (BREW, shared),
        (
            "/opt/homebrew/Cellar/node@22/22.0.5/bin/node",
            "/opt/homebrew/Cellar/node@22/22.0.5/lib/node_modules/npm",
        ),
        (
            NVM,
            "/Users/u/.nvm/versions/node/v9.8.7/lib/node_modules/npm",
        ),
        ("/usr/local/bin/node", "/usr/local/lib/node_modules/npm"),
    ];
    for (binary, npm) in table {
        let found = node(binary).expect(binary);
        assert_eq!(found.npm_package(), PathBuf::from(npm), "{binary}");
        let opens_shared = found.rules().trees.contains(&PathBuf::from(shared));
        assert_eq!(opens_shared, npm == shared, "{binary}");
    }
}

/// Kills "npm's own configuration stays readable": every layout denies the
/// `npmrc` in the npm package it opens, where a token may be kept.
#[test]
fn every_layout_denies_npms_own_npmrc() {
    for binary in [
        BREW,
        "/opt/homebrew/Cellar/node@22/22.0.5/bin/node",
        NVM,
        "/usr/local/bin/node",
    ] {
        let found = node(binary).expect(binary);
        let npmrc = found.npm_package().join("npmrc");
        assert!(found.rules().denies.contains(&npmrc), "{binary}");
    }
}

/// An nvm tree under a temporary user home, with `bin/npx` the link npm
/// installs, and `bin/node` when `with_node`: the home and npx's path.
fn npx_tree(with_node: bool) -> (tempfile::TempDir, PathBuf, PathBuf) {
    let temp = tempfile::tempdir().expect("a temporary base");
    let user = temp.path().canonicalize().expect("canonical");
    let tree = user.join(".nvm/versions/node/v9.8.7");
    let cli = tree.join("lib/node_modules/npm/bin");
    std::fs::create_dir_all(&cli).expect("npm's folder");
    std::fs::create_dir_all(tree.join("bin")).expect("bin");
    std::fs::write(cli.join("npx-cli.js"), "").expect("npx-cli.js");
    let npx = tree.join("bin/npx");
    std::os::unix::fs::symlink("../lib/node_modules/npm/bin/npx-cli.js", &npx).expect("npx");
    if with_node {
        std::fs::write(tree.join("bin/node"), "").expect("node");
    }
    (temp, user, npx)
}

/// Kills "node is looked for beside npx's real file", which lies inside
/// npm's package: the node is the one installed next to the npx link.
#[test]
fn an_npx_names_the_node_installed_beside_it() {
    let (_temp, user, npx) = npx_tree(true);
    let found = beside(&npx, &user).expect("the node beside npx");
    assert_eq!(found.binary, npx.with_file_name("node"));
    let (_temp, user, npx) = npx_tree(false);
    let refused = beside(&npx, &user).expect_err("no node there");
    assert!(
        matches!(&refused, Refusal::Step(why) if why.starts_with("finding node beside ")),
        "{refused:?}"
    );
}

/// Kills "a missing npm is found out only when node runs it": the pick
/// itself refuses, in the fetch's own words.
#[test]
fn a_node_without_npm_is_refused_before_the_fetch() {
    let (_temp, user, npx) = npx_tree(true);
    let found = beside(&npx, &user).expect("the node beside npx");
    let refused = found.npm_cli().expect_err("no npm-cli.js yet");
    assert_eq!(
        refused,
        Refusal::Step("preparing the fetch (no npm beside this node)".to_owned())
    );
    let cli = found.npm_package().join("bin/npm-cli.js");
    std::fs::write(&cli, "").expect("npm-cli.js");
    assert_eq!(found.npm_cli(), Ok(cli));
}

/// Kills "a Python interpreter gets the generic refusal" and "a system
/// Python runs as a system tool": every Python is refused by name, before
/// the system roots are looked at.
#[test]
fn every_python_is_refused_by_name() {
    for python in [
        "/usr/bin/python3",
        "/opt/homebrew/Cellar/python@3.9/3.9.1/bin/python3.9",
        "/Library/Developer/CommandLineTools/usr/bin/python3",
        "/Users/u/.local/share/uv/python/cpython-3.9.1-macos-aarch64-none/bin/python3.9",
    ] {
        assert_eq!(
            program(Path::new(python), Path::new(HOME)),
            Err(Refusal::Command(PYTHON.to_owned())),
            "{python}"
        );
    }
}

/// Kills "a system tool gets an allow" and "a program outside the system
/// roots and the node layouts runs".
#[test]
fn a_system_tool_needs_no_allow_and_any_other_program_is_refused() {
    for tool in ["/bin/cat", "/usr/bin/true", "/usr/libexec/path_helper"] {
        assert_eq!(
            program(Path::new(tool), Path::new(HOME)),
            Ok(None),
            "{tool}"
        );
    }
    let via = program(Path::new(BREW), Path::new(HOME));
    assert!(
        matches!(
            via,
            Ok(Some(Node {
                layout: Layout::Homebrew,
                ..
            }))
        ),
        "{via:?}"
    );
    for other in [
        "/opt/homebrew/Cellar/some-server/1.0/bin/some-server",
        "/usr/local/bin/some-server",
        "/Users/u/bin/server",
        // Not read by the profile's table: refused, never a system tool.
        "/sbin/ping",
        "/System/Volumes/Data/opt/tool",
    ] {
        assert_eq!(
            program(Path::new(other), Path::new(HOME)),
            Err(unsupported()),
            "{other}"
        );
    }
}
