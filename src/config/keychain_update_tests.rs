// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! An updated gateway and the login keychain. A temporary keychain does not
//! show the defect: macOS attaches the list that names the writing build only
//! in the login keychain. So these rows use the real one, and run on a
//! GitHub-hosted runner alone, which is wiped after the job.
//!
//! They are ignored, and started by name in CI with [`SWITCH`] set to 1.
//! Anywhere else they fail before they touch a keychain.

use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use security_framework::os::macos::keychain::SecKeychain;

use super::keychain::KeychainRead;
use super::keychain_macos::{MacKeychain, keychain_file};
use crate::secret_store::SecretStore;

const SWITCH: &str = "MCP_GW_TEST_LOGIN_KEYCHAIN";
const VALUE: &[u8] = b"kc-sentinel-7f3a";
const SECURITY: &str = "/usr/bin/security";

/// Fails unless this is a hosted runner that was asked for these rows.
fn only_on_a_hosted_runner() {
    for (name, want) in [
        (SWITCH, "1"),
        ("GITHUB_ACTIONS", "true"),
        ("RUNNER_ENVIRONMENT", "github-hosted"),
    ] {
        assert_eq!(
            std::env::var(name).as_deref(),
            Ok(want),
            "{name}: this row uses the login keychain and runs on a hosted runner only"
        );
    }
}

/// Runs `command` to its end, and kills it after 60 s: a window on a runner
/// nobody watches must not hang the job.
fn ended(command: &mut Command) -> Output {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start the child");
    let deadline = Instant::now() + Duration::from_secs(60);
    // The output is a few lines, so a full pipe cannot hold the child.
    while child.try_wait().expect("poll the child").is_none() {
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("{command:?} still ran after 60 s; killed");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    child.wait_with_output().expect("the child's output")
}

/// Deletes the row's own entry, whatever happened to the row.
struct Cleanup(&'static str);

impl Drop for Cleanup {
    fn drop(&mut self) {
        let args = ["delete-generic-password", "-a", "mcp-gateway", "-s", self.0];
        let _ = Command::new(SECURITY)
            .args(args)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

/// Makes this keychain the default one again, whatever happened to the row.
struct DefaultAgain<'a>(&'a str);

impl Drop for DefaultAgain<'_> {
    fn drop(&mut self) {
        let _ = Command::new(SECURITY)
            .args(["default-keychain", "-s", self.0])
            .stdin(Stdio::null())
            .status();
    }
}

/// Deletes the keychain a row made, whatever happened to the row.
struct OwnKeychain<'a>(&'a str);

impl Drop for OwnKeychain<'_> {
    fn drop(&mut self) {
        let _ = Command::new(SECURITY)
            .args(["delete-keychain", self.0])
            .stdin(Stdio::null())
            .status();
    }
}

/// What [`update_child`] does: `write`, `read` or `delete`.
const ROLE: &str = "MCP_GW_TEST_KEYCHAIN_UPDATE_ROLE";
const ENTRY: &str = "mcp-gateway.update.1.00ff";
/// Stands before a child's answer in its output.
const ANSWER: &str = "keychain update child: ";

/// One build of [`an_updated_build_reads_and_deletes_the_old_builds_entry`]:
/// the product's own keychain, as the gateway makes it.
#[test]
#[ignore = "run by an_updated_build_reads_and_deletes_the_old_builds_entry, in a child"]
fn update_child() {
    only_on_a_hosted_runner();
    let store = MacKeychain::default_keychain();
    let answer = match std::env::var(ROLE).expect("a role").as_str() {
        "write" => store.create(ENTRY, VALUE).map(|_| "ok".to_owned()),
        "delete" => store.delete(ENTRY).map(|()| "ok".to_owned()),
        _ => Ok(match store.read(ENTRY) {
            Ok(value) if value.expose_bytes() == VALUE => "ok".to_owned(),
            Ok(_) => "another value".to_owned(),
            Err(error) => format!("{error:?}"),
        }),
    };
    let answer = answer.unwrap_or_else(|error| format!("{error:?}"));
    println!("{ANSWER}{answer}");
}

/// The answer of [`update_child`], run by `program` in `role`.
fn answer(mut program: Command, role: &str) -> String {
    let out = ended(
        program
            .args([
                "--exact",
                "config::keychain_update_tests::update_child",
                "--ignored",
                "--nocapture",
            ])
            .env(ROLE, role),
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    match stdout.split_once(ANSWER) {
        Some((_, rest)) if out.status.success() => {
            rest.lines().next().unwrap_or_default().to_owned()
        }
        _ => panic!("{role} gave no answer: {out:?}"),
    }
}

/// An update is another program at the same job. A copy signed again, without
/// an identity as our builds are, stands for the next release.
#[test]
#[ignore = "uses the login keychain: CI starts it by name on a hosted runner"]
fn an_updated_build_reads_and_deletes_the_old_builds_entry() {
    only_on_a_hosted_runner();
    let _cleanup = Cleanup(ENTRY);
    let this = crate::test_home::test_binary;
    let dir = tempfile::tempdir().expect("tempdir");
    let other = dir.path().join("other-build");
    std::fs::copy(this().get_program(), &other).expect("copy the program");
    let signed = ended(
        Command::new("/usr/bin/codesign")
            .args(["-f", "-s", "-", "-i", "other-build"])
            .arg(&other),
    );
    assert!(signed.status.success(), "codesign failed: {signed:?}");
    let updated = || {
        let mut command = Command::new(&other);
        command.envs(crate::test_home::child_env());
        command
    };
    assert_eq!(answer(this(), "write"), "ok", "write by the old build");
    assert_eq!(answer(this(), "read"), "ok", "read by the old build");
    assert_eq!(answer(updated(), "read"), "ok", "read by the new build");
    assert_eq!(answer(updated(), "delete"), "ok", "delete by the new build");
    assert_eq!(answer(this(), "read"), "Missing", "read after the delete");
}

/// The facts about `security` that the design and the tests rest on and nobody
/// had measured: it prints the default keychain's path, the one the library
/// uses; it deletes an entry from a keychain named by that path; and a new
/// keychain, once deleted, is not on the user's search list, so a test on a
/// developer's machine leaves that list as it was.
#[test]
#[ignore = "uses the login keychain: CI starts it by name on a hosted runner"]
fn security_names_the_default_keychain_and_deletes_from_it() {
    const PINNED: &str = "mcp-gateway.pinned.1.00ff";
    only_on_a_hosted_runner();
    let _cleanup = Cleanup(PINNED);
    let run = |args: &[&str]| ended(Command::new(SECURITY).args(args));

    let named = run(&["default-keychain"]);
    assert!(named.status.success(), "default-keychain: {named:?}");
    let text = String::from_utf8(named.stdout).expect("text");
    println!("default-keychain prints {text:?}");
    let path = text
        .trim()
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .expect("one path in double quotes");
    assert!(
        Path::new(path).is_absolute() && Path::new(path).is_file(),
        "{path}"
    );

    let entry = ["-a", "mcp-gateway", "-s", PINNED];
    let ask = |verb: &str, rest: &[&str]| run(&[&[verb][..], &entry[..], rest].concat());
    let added = ask("add-generic-password", &["-w", "made-up", path]);
    assert!(added.status.success(), "add: {added:?}");
    // The library's default keychain holds what went into the named one.
    let default = SecKeychain::default().expect("the default keychain");
    let mut query = security_framework::item::ItemSearchOptions::new();
    query
        .class(security_framework::item::ItemClass::generic_password())
        .keychains(&[default])
        .service(PINNED)
        .load_attributes(true);
    assert_eq!(query.search().expect("found").len(), 1);

    let deleted = ask("delete-generic-password", &[path]);
    assert!(deleted.status.success(), "delete: {deleted:?}");
    let gone = ask("find-generic-password", &[path]);
    assert_eq!(gone.status.code(), Some(44), "find after the delete");

    let listed = || {
        let out = run(&["list-keychains"]);
        assert!(out.status.success(), "list-keychains: {out:?}");
        String::from_utf8(out.stdout).expect("text")
    };
    let dir = tempfile::tempdir().expect("tempdir");
    let new = dir.path().join("new.keychain-db");
    let new = new.to_str().expect("a UTF-8 path");
    let before = listed();
    let made = run(&["create-keychain", "-p", "temporary", new]);
    assert!(made.status.success(), "create-keychain: {made:?}");
    let with_it = listed();
    let deleted = run(&["delete-keychain", new]);
    assert!(deleted.status.success(), "delete-keychain: {deleted:?}");
    assert_eq!(listed(), before, "the search list is not as it was");
    println!("create-keychain changes the list: {}", with_it != before);
}

/// For a path beyond ASCII `security` is expected to answer in another form.
/// The keychain is the row's own; the runner's default comes back at the end.
#[test]
#[ignore = "changes the default keychain: CI starts it by name on a hosted runner"]
fn a_default_keychain_with_a_non_ascii_path_works() {
    const ODD: &str = "mcp-gateway.odd.1.00ff";
    only_on_a_hosted_runner();
    let run = |args: &[&str]| ended(Command::new(SECURITY).args(args));
    let named = || {
        let out = run(&["default-keychain"]);
        assert!(out.status.success(), "default-keychain: {out:?}");
        String::from_utf8(out.stdout).expect("text")
    };
    let before = keychain_file(&named()).expect("the runner's default keychain");

    let dir = tempfile::tempdir().expect("tempdir");
    let odd = dir.path().join("K\u{e4}ychain.keychain-db");
    let odd = odd.to_str().expect("a UTF-8 path");
    // Dropped in the opposite order: the default first, then the file.
    let _file = OwnKeychain(odd);
    let back = DefaultAgain(&before);
    for args in [
        &["create-keychain", "-p", "temporary", odd][..],
        &["unlock-keychain", "-p", "temporary", odd],
        &["default-keychain", "-s", odd],
    ] {
        let out = run(args);
        assert!(out.status.success(), "{args:?}: {out:?}");
    }
    let text = named();
    println!("default-keychain prints {text:?}");
    let read = keychain_file(&text).expect("a path");
    assert!(read.ends_with("/K\u{e4}ychain.keychain-db"), "{read}");
    let store = MacKeychain::default_keychain();
    let made = store.create(ODD, VALUE);
    assert_eq!(made, Ok(format!("keychain:{ODD}")));
    assert_eq!(store.read(ODD).expect("read").expose_bytes(), VALUE);

    drop(back);
    let after = keychain_file(&named()).expect("a path");
    assert_eq!(after, before, "the runner's default keychain is not back");
}
