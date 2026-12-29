// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The macOS keychain against a temporary keychain each test creates, because
//! a runner's login keychain may be locked, and with prompts off that fails
//! for reasons that are not the code's.
//!
//! macOS adds a created keychain to the user's search list and the framework
//! has no safe call to remove it, so a dangling entry for a deleted temporary
//! directory can remain; macOS skips a search-list path that no longer exists.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use security_framework::os::macos::keychain::{CreateOptions, SecKeychain};

use super::keychain::{KeychainError, KeychainRead};
use super::keychain_macos::{MacKeychain, keychain_file, not_hosted};

const SENTINEL: &str = "kc-sentinel-7f3a";

/// An unlocked temporary keychain holding `entries` under the gateway's
/// account and marker, as a user makes them by hand. The directory must
/// outlive the keychain.
fn temporary_keychain(entries: &[(&str, &str)]) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("gateway-test.keychain-db");
    CreateOptions::new()
        .password("temporary")
        .create(&path)
        .expect("create a temporary keychain");
    for &(name, value) in entries {
        let added = std::process::Command::new("/usr/bin/security")
            .args(["add-generic-password", "-a", "mcp-gateway"])
            .args(["-j", "mcp-gateway", "-s", name, "-w", value])
            .arg(&path)
            .stdin(std::process::Stdio::null())
            .output()
            .expect("run security");
        assert!(added.status.success(), "add {name}: {added:?}");
    }
    (dir, path)
}

fn backend(keychain: &Path, bound: Duration, delay: Duration) -> MacKeychain {
    MacKeychain::with_keychain(keychain, bound, delay)
}

#[test]
fn an_entry_reads_back_byte_exact() {
    let (_dir, keychain) = temporary_keychain(&[("gw-exact", " a ")]);
    let read = backend(&keychain, Duration::from_secs(2), Duration::ZERO)
        .read("gw-exact")
        .expect("read");
    assert_eq!(read.expose_bytes(), b" a ");
}

#[test]
fn a_missing_name_is_missing() {
    let (_dir, keychain) = temporary_keychain(&[("gw-present", "x")]);
    let err = backend(&keychain, Duration::from_secs(2), Duration::ZERO)
        .read("gw-absent")
        .expect_err("absent");
    assert_eq!(err, KeychainError::Missing);
}

/// Set in the child that [`guard_child`] runs in.
const GUARD_CHILD: &str = "MCP_GW_TEST_KEYCHAIN_GUARD_CHILD";

/// The prompt flag is process-wide, so it is checked in a fresh process where
/// no other test can have set it: on before any backend, off after two
/// backends and an overlay are built and dropped.
#[test]
#[ignore = "run by prompts_stay_off_after_every_backend_is_dropped, in a child"]
fn guard_child() {
    if std::env::var_os(GUARD_CHILD).is_none() {
        return;
    }
    let allowed = || SecKeychain::user_interaction_allowed().expect("read the prompt flag");
    assert!(allowed(), "a fresh process already had prompts off");
    let (_dir, keychain) = temporary_keychain(&[]);
    drop(backend(&keychain, Duration::from_secs(2), Duration::ZERO));
    drop(MacKeychain::default_keychain());
    drop(super::EnvOverlay::none());
    assert!(!allowed(), "keychain prompts came back on");
    // Printed only after both checks, so a child that ran nothing fails.
    println!("keychain guard child ok");
}

#[test]
fn prompts_stay_off_after_every_backend_is_dropped() {
    let out = crate::test_home::test_binary()
        .args([
            "--exact",
            "config::keychain_macos_tests::guard_child",
            "--ignored",
            "--nocapture",
        ])
        .env(GUARD_CHILD, "1")
        .output()
        .expect("run the child");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "child failed:\n{stdout}\n{stderr}");
    assert!(
        stdout.contains("keychain guard child ok"),
        "the child ran no check:\n{stdout}\n{stderr}"
    );
}

/// A test build without a stand-in or the hosted runner's switch asks nothing
/// of the default keychain or the search list.
#[test]
fn no_row_reaches_a_persons_keychain() {
    use crate::secret_store::SecretStore;
    let store = MacKeychain::default_keychain();
    let left_alone = "leave a person's keychains alone";
    let read = store.read("gw-absent").expect_err("read").reason();
    assert!(read.contains(left_alone), "{read}");
    let made = store.create("gw-absent", b"x").expect_err("create");
    assert!(made.reason().contains(left_alone), "{made:?}");
    let gone = store.delete("gw-absent").expect_err("delete");
    assert!(gone.reason().contains(left_alone), "{gone:?}");
    let older = super::keychain::lookup_service("gw-absent").expect_err("older reader");
    assert!(older.reason().contains(left_alone), "{older:?}");
}

/// The switch alone, or set to anything but 1, opens nothing.
#[test]
fn only_an_asked_hosted_runner_may_use_its_own_keychain() {
    let named = |switch: &str, actions: &str, runner: &str| {
        not_hosted(|name| {
            let value = match name {
                "GITHUB_ACTIONS" => actions,
                "RUNNER_ENVIRONMENT" => runner,
                _ => switch,
            };
            Some(value.to_owned())
        })
    };
    assert_eq!(named("1", "true", "github-hosted"), None);
    for switch in ["", "0", "true"] {
        let refused = named(switch, "true", "github-hosted");
        assert_eq!(refused, Some("MCP_GW_TEST_LOGIN_KEYCHAIN"), "{switch:?}");
    }
    assert_eq!(named("1", "", "github-hosted"), Some("GITHUB_ACTIONS"));
    let own = named("1", "true", "self-hosted");
    assert_eq!(own, Some("RUNNER_ENVIRONMENT"));
    assert!(not_hosted(|_| None).is_some());
}

/// The form `security default-keychain` answers in; anything else is none,
/// also the hex form that `security` uses in its item lists.
#[test]
fn only_one_quoted_path_names_a_keychain() {
    let hex = "0x2F746D702F4BC3A4792E6462  \"/tmp/K\\303\\244y.db\"\n";
    for (answer, want) in [
        (
            "    \"/a b/login.keychain-db\"\n",
            Some("/a b/login.keychain-db"),
        ),
        ("    \"/tmp/K\u{e4}y.db\"\n", Some("/tmp/K\u{e4}y.db")),
        (hex, None),
        ("", None),
        ("\"\"", None),
        ("/a/login.keychain-db", None),
        ("\"login.keychain-db\"", None),
    ] {
        assert_eq!(keychain_file(answer).as_deref(), want, "{answer:?}");
    }
}

/// What the older readers get when `script` stands in for `security`.
fn older_reader(script: &str) -> Result<Option<String>, KeychainError> {
    let dir = tempfile::tempdir().expect("tempdir");
    let program = dir.path().join("security");
    crate::test_stub::write_executable(&program, &format!("#!/bin/sh\n{script}\n"));
    super::keychain::security_program::with(&program, || {
        super::keychain::lookup_service("gw-absent")
    })
}

/// Only exit 44 says there is no entry. After any other end the entry may well
/// be there, so the hint to create one would be wrong.
#[test]
fn an_older_reader_calls_an_entry_missing_only_after_exit_44() {
    assert_eq!(older_reader("exit 44"), Ok(None));
    for (end, want) in [
        ("exit 51", "exit code 51"),
        ("kill -9 $$", "exit code none"),
    ] {
        match older_reader(end) {
            Err(KeychainError::Unavailable(why)) => assert!(why.contains(want), "{end}: {why}"),
            got => panic!("{end}: {got:?}"),
        }
    }
}

/// Nobody can answer macOS's permission window within the limit, so the
/// refusal says how to give the permission, and that this shows the value.
#[test]
fn an_older_reader_without_an_answer_says_how_to_allow_it() {
    let error = older_reader("exec /bin/sleep 600").expect_err("no answer");
    let error = error.reason();
    for part in [
        "asking for permission",
        "security find-generic-password -s 'gw-absent' -w",
        "\"Always Allow\"",
        "prints the value",
    ] {
        assert!(error.contains(part), "{part} missing: {error}");
    }
}

#[test]
fn a_late_answer_times_out_and_leaks_nothing() {
    let (_dir, keychain) = temporary_keychain(&[("gw-late", SENTINEL)]);
    let started = Instant::now();
    let err = backend(
        &keychain,
        Duration::from_millis(100),
        Duration::from_secs(30),
    )
    .read("gw-late")
    .expect_err("late");
    assert_eq!(err, KeychainError::Timeout);
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "waited for the late answer"
    );
    let shown = format!("{err:?} {}", err.reason());
    assert!(!shown.contains(SENTINEL));
}

#[test]
fn a_read_value_does_not_show_in_debug() {
    let (_dir, keychain) = temporary_keychain(&[("gw-shown", SENTINEL)]);
    let read = backend(&keychain, Duration::from_secs(2), Duration::ZERO)
        .read("gw-shown")
        .expect("read");
    assert_eq!(read.expose_bytes(), SENTINEL.as_bytes());
    assert!(!format!("{read:?}").contains(SENTINEL));
}

/// B18: the writer's create, exists, collision and delete in a temporary
/// keychain, read back through the production reader.
#[test]
fn b18_the_writer_round_trips_and_refuses_a_taken_name() {
    use crate::secret_store::{SecretStore, StoreError};
    let (_dir, keychain) = temporary_keychain(&[]);
    let store = backend(&keychain, Duration::from_secs(2), Duration::ZERO);
    store.probe().expect("an unlocked keychain probes clean");
    let name = "mcp-gateway.b18.1.00ff";
    assert_eq!(store.exists(name), Ok(false));
    assert_eq!(store.create(name, b" a\n"), Ok(format!("keychain:{name}")));
    assert_eq!(store.exists(name), Ok(true));
    assert_eq!(store.read(name).expect("read back").expose_bytes(), b" a\n");
    assert_eq!(store.create(name, b"other"), Err(StoreError::Exists));
    assert_eq!(store.read(name).expect("kept").expose_bytes(), b" a\n");
    store.delete(name).expect("delete");
    assert_eq!(store.exists(name), Ok(false));
    assert_eq!(store.delete(name), Ok(()), "already gone is gone");
}

/// A probe that times out reports the keychain unavailable, not a pending
/// write: a probe writes nothing.
#[test]
fn a_probe_that_times_out_is_unavailable() {
    use crate::secret_store::{SecretStore, StoreError};
    let (_dir, keychain) = temporary_keychain(&[]);
    let store = backend(
        &keychain,
        Duration::from_millis(100),
        Duration::from_secs(30),
    );
    assert!(matches!(store.probe(), Err(StoreError::Unavailable(_))));
}

/// One try of `lock`, no wait.
fn try_lock(
    lock: &std::path::Path,
) -> Result<crate::secret_store::InFlight, crate::config_persistence::lock::NotLocked> {
    crate::config_persistence::lock::lock_file_blocking(lock, "the in-flight lock", Instant::now())
}

/// Whether a try of `lock` from another thread finds it held.
fn held_elsewhere(lock: &std::path::Path) -> bool {
    let lock = lock.to_path_buf();
    std::thread::spawn(move || {
        matches!(
            try_lock(&lock),
            Err(crate::config_persistence::lock::NotLocked::Busy)
        )
    })
    .join()
    .expect("lock try")
}

/// The store's own `delete_holding` (the macro every macOS delete goes
/// through) keeps the name's in-flight lock with a parked native call after
/// the caller gave up at its bound, and frees it only once that call ends.
/// The call is parked on a release signal, so no claim rests on a time window.
#[test]
fn delete_holding_keeps_the_lock_after_the_caller_times_out() {
    const ROW: &str = "macos delete_holding_keeps_the_lock_after_the_caller_times_out (guard)";
    use crate::secret_store::{SecretStore, StoreError};
    /// The caller's wait, which runs out while the call is parked.
    // limit-under-test (fires-only): the row needs this wait to run out while the call stays parked
    const WAIT: Duration = Duration::from_millis(50);
    let (dir, keychain) = temporary_keychain(&[("gw-parked", "x")]);
    let lock = dir.path().join("parked.lock");
    let held = try_lock(&lock).expect("take the lock");
    let store = backend(&keychain, WAIT, Duration::ZERO);
    let (release, gate) = std::sync::mpsc::channel::<()>();
    crate::config::keychain::park::set(gate);
    let got = store.delete_holding("gw-parked", held);
    assert_eq!(got, Err(StoreError::TimedOut), "{ROW}");
    // The call has not been released: the lock must still be its.
    assert!(
        held_elsewhere(&lock),
        "{ROW}: the lock went with the caller"
    );
    drop(release);
    let freed = Instant::now() + Duration::from_secs(30);
    while held_elsewhere(&lock) {
        assert!(Instant::now() < freed, "{ROW}: the lock outlived the call");
        std::thread::sleep(Duration::from_millis(50));
    }
}
