// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The node layout rules against macOS itself, with no real node: an
//! nvm-shaped tree in a temporary user home, whose `node` is a shell script.
//! Under the real profile, node's file and npm's package read, a neighbour
//! package and a file beside node do not, and a write beside node is refused
//! while the home takes it. The version call runs through the helper's own
//! entry (`tests/preview_sandbox_macos/node.rs`).

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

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
        trust: None,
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

/// Kills "a Homebrew rule the kernel will not load" (a typo in the store,
/// the etc and var denies or the openssl regex): the whole Homebrew-shaped
/// profile loads and runs a system tool, with no node installed.
#[test]
fn a_homebrew_profile_loads() {
    let temp = tempfile::tempdir().expect("a temporary base");
    let home = fs::canonicalize(temp.path())
        .expect("canonical")
        .join("home");
    fs::create_dir(&home).expect("home");
    let node = classify(
        Path::new("/opt/homebrew/Cellar/node/1.0.0/bin/node"),
        Path::new("/Users/u"),
    )
    .expect("a Homebrew node");
    let protected = [home.join("protected")];
    let text = build(&ProfileInputs {
        home: &home,
        protected: &protected,
        reach: Reach::Nothing,
        trust: None,
        node: Some(&node),
    })
    .expect("profile")
    .text;
    assert!(
        text.contains("openssl"),
        "the Homebrew rules are in the text"
    );
    assert!(runs(&text, "exit 0"), "the profile loads and runs /bin/sh");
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

/// Kills "a package reads the token in npm's own configuration": a canary
/// there is unreadable from inside, as a plain file and as a link to another
/// file of npm's package, while that package itself still reads.
#[test]
fn npms_own_npmrc_is_unreadable_as_a_file_and_through_a_link() {
    let fake = fake(0);
    let npm = fake.tree.join("lib/node_modules/npm");
    let npmrc = npm.join("npmrc");
    fs::write(&npmrc, "canary\n").expect("npmrc");
    let text = profile(&fake);
    assert!(
        runs(&text, &read(&npm.join("package.json"))),
        "the rest of npm's package reads"
    );
    assert!(!runs(&text, &read(&npmrc)), "the plain file");
    // The volume may ignore case: another spelling opens the same file.
    assert!(!runs(&text, &read(&npm.join("NPMRC"))), "in capitals");

    let elsewhere = npm.join("kept-elsewhere");
    fs::rename(&npmrc, &elsewhere).expect("move the file");
    std::os::unix::fs::symlink(&elsewhere, &npmrc).expect("link it back");
    let text = profile(&fake);
    assert!(!runs(&text, &read(&npmrc)), "through the link");
    assert!(!runs(&text, &read(&elsewhere)), "the file it leads to");
}

/// Kills "a keg's own npmrc is denied in the text only": a made-up token in
/// the `etc` of a throw-away Homebrew formula cannot be read from inside, by
/// its path in the store or through a link under `opt`, while the file next
/// to it can be read from the store. It writes to the real Homebrew folder,
/// so it runs on CI alone.
#[test]
fn a_kegs_own_npmrc_is_unreadable_in_the_store_and_through_opt() {
    if std::env::var_os("CI").is_none() {
        eprintln!("skipped: it would write to this Mac's Homebrew folder");
        return;
    }
    let formula = tempfile::tempdir_in("/opt/homebrew/Cellar").expect("a formula folder");
    let keg = formula.path().join("1.0.0");
    let etc = keg.join("etc");
    fs::create_dir_all(&etc).expect("the keg's etc");
    fs::write(etc.join("npmrc"), "//registry.example/:_authToken=made-up\n").expect("npmrc");
    fs::write(etc.join("other"), "plain\n").expect("a file beside it");
    let opt = tempfile::tempdir_in("/opt/homebrew/opt").expect("a folder under opt");
    let link = opt.path().join("formula");
    std::os::unix::fs::symlink(&keg, &link).expect("the opt link");
    assert!(
        fs::read(link.join("etc/npmrc")).is_ok(),
        "premise: the link leads to the file"
    );

    let mut fake = fake(0);
    let node = Path::new("/opt/homebrew/Cellar/node/1.0.0/bin/node");
    fake.node = classify(node, Path::new("/Users/u")).expect("a Homebrew node");
    let text = profile(&fake);
    assert!(runs(&text, &read(&etc.join("other"))), "the store reads");
    assert!(!runs(&text, &read(&etc.join("npmrc"))), "in the store");
    assert!(!runs(&text, &read(&etc.join("NPMRC"))), "in capitals");
    assert!(
        !runs(&text, &read(&link.join("etc/npmrc"))),
        "through the opt link"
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
