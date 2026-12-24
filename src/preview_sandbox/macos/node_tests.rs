// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Rows for the macOS node layouts (ADR-027): which canonical
//! paths are a supported node, which are refused by name, and that npx's
//! npm must lie in node's own layout. Pure paths: every unix test build that
//! includes test part 1.

use std::path::{Path, PathBuf};

use super::{Layout, Node, PYTHON, UNSUPPORTED, classify, npm_cli, program};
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
    ] {
        assert_eq!(
            program(Path::new(other), Path::new(HOME)),
            Err(unsupported()),
            "{other}"
        );
    }
}

/// Kills "npx's npm may come from another layout than its node".
#[test]
fn npm_is_the_one_in_nodes_own_layout() {
    let nvm_npm = "/Users/u/.nvm/versions/node/v9.8.7/lib/node_modules/npm/bin";
    let cases = [
        (BREW, "/opt/homebrew/lib/node_modules/npm/bin"),
        (NVM, nvm_npm),
        ("/usr/local/bin/node", "/usr/local/lib/node_modules/npm/bin"),
    ];
    for (binary, bin) in cases {
        let found = node(binary).expect(binary);
        let npx = PathBuf::from(bin).join("npx-cli.js");
        let cli = PathBuf::from(bin).join("npm-cli.js");
        assert_eq!(npm_cli(&found, &npx), Ok(cli), "{binary}");
    }
    let brew = node(BREW).expect("brew");
    let elsewhere = Path::new("/usr/local/lib/node_modules/npm/bin/npx-cli.js");
    assert_eq!(npm_cli(&brew, elsewhere), Err(unsupported()));
}
