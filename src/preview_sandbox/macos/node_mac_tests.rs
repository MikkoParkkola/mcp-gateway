// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The node layout rules against macOS itself, with no real node: an
//! nvm-shaped tree in a temporary user home, whose `node` is a shell script.
//! Under the real profile, node's file and npm's package read, a neighbour
//! package and a file beside node do not, a write beside node is refused
//! while the home takes it, and the helper's version call refuses a node
//! that fails and passes one that starts.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use super::super::helper::version;
use super::super::profile::{ProfileInputs, Reach, build};
use super::{Layout, Node, classify};

/// A fake nvm tree whose node script exits with `status`, the user home it
/// lies in, and a separate preview home.
struct Fake {
    _temp: tempfile::TempDir,
    tree: PathBuf,
    home: PathBuf,
    node: Node,
}

fn fake(status: u8) -> Fake {
    let temp = tempfile::tempdir().expect("a temporary base");
    let base = fs::canonicalize(temp.path()).expect("canonical base");
    let user = base.join("user");
    let tree = user.join(".nvm/versions/node/v1.0.0");
    for dir in ["bin", "lib/node_modules/npm/bin", "lib/node_modules/other"] {
        fs::create_dir_all(tree.join(dir)).expect("tree");
    }
    let binary = tree.join("bin/node");
    fs::write(&binary, format!("#!/bin/sh\nexit {status}\n")).expect("node");
    fs::set_permissions(&binary, fs::Permissions::from_mode(0o755)).expect("mode");
    fs::write(tree.join("lib/node_modules/npm/package.json"), "{}\n").expect("npm");
    fs::write(tree.join("lib/node_modules/other/secret"), "secret\n").expect("neighbour");
    fs::write(tree.join("bin/beside"), "beside\n").expect("beside");
    let home = base.join("home");
    fs::create_dir(&home).expect("home");
    let node = classify(&binary, &user).expect("an nvm node");
    assert_eq!(node.layout, Layout::Nvm(tree.clone()));
    Fake {
        _temp: temp,
        tree,
        home,
        node,
    }
}

/// The run profile's text for the fake.
fn profile(fake: &Fake) -> String {
    let protected = [fake.home.join("protected")];
    build(&ProfileInputs {
        home: &fake.home,
        protected: &protected,
        reach: Reach::Nothing,
        node: Some(&fake.node),
    })
    .expect("profile")
    .text
}

/// Whether `/bin/sh -c script` succeeds under `profile`.
fn runs(profile: &str, script: &str) -> bool {
    Command::new("/usr/bin/sandbox-exec")
        .args(["-p", profile, "--", "/bin/sh", "-c", script])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("sandbox-exec")
        .success()
}

fn read(path: &Path) -> String {
    format!("/bin/cat '{}'", path.display())
}

/// Kills m-nvm-tree (the whole version tree readable) and m-no-ancestors
/// on the real profile; the controls read first, so a profile that denies
/// everything cannot pass.
#[test]
fn an_nvm_tree_shows_node_and_npm_and_nothing_else() {
    let fake = fake(0);
    let text = profile(&fake);
    assert!(runs(&text, &read(&fake.node.binary)), "node's file reads");
    let npm = fake.tree.join("lib/node_modules/npm/package.json");
    assert!(runs(&text, &read(&npm)), "npm's package reads");
    let neighbour = fake.tree.join("lib/node_modules/other/secret");
    assert!(!runs(&text, &read(&neighbour)), "a neighbour package");
    assert!(
        !runs(&text, &read(&fake.tree.join("bin/beside"))),
        "a file beside node"
    );
}

/// Kills "an interpreter allow carries write": a write beside node is
/// refused while the same write in the home succeeds.
#[test]
fn a_write_beside_node_is_refused_while_the_home_takes_it() {
    let fake = fake(0);
    let text = profile(&fake);
    let home = fake.home.join("new");
    assert!(
        runs(&text, &format!("echo x > '{}'", home.display())),
        "home"
    );
    let beside = fake.tree.join("bin/new");
    assert!(
        !runs(&text, &format!("echo x > '{}'", beside.display())),
        "beside"
    );
    assert!(!beside.exists());
}

/// Kills m-interp-unchecked (no version call) and "a failing version call
/// passes": a node that exits non-zero is the interpreter step's refusal;
/// one that exits zero passes.
#[test]
fn the_version_call_refuses_a_node_that_does_not_start() {
    let bad = fake(3);
    let refused = version(&profile(&bad), &bad.node, &bad.home).expect_err("exit 3");
    assert!(refused.starts_with("the interpreter"), "{refused}");
    let good = fake(0);
    assert_eq!(version(&profile(&good), &good.node, &good.home), Ok(()));
}
