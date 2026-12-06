// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The macOS keychain against a temporary keychain each test creates, because
//! a runner's login keychain may be locked, and with prompts off that fails
//! for reasons that are not the code's.
//!
//! macOS adds a created keychain to the user's search list and the framework
//! has no safe call to remove it, so a dangling entry for a deleted temporary
//! directory can remain; macOS skips a search-list path that no longer exists.

use std::time::{Duration, Instant};

use security_framework::os::macos::keychain::{CreateOptions, SecKeychain};

use super::keychain::{KeychainError, KeychainRead};
use super::keychain_macos::MacKeychain;

const SENTINEL: &[u8] = b"kc-sentinel-7f3a";

/// An unlocked temporary keychain holding `entries` under the gateway's
/// account. The directory must outlive the keychain.
fn temporary_keychain(entries: &[(&str, &[u8])]) -> (tempfile::TempDir, SecKeychain) {
    let dir = tempfile::tempdir().expect("tempdir");
    let keychain = CreateOptions::new()
        .password("temporary")
        .create(dir.path().join("gateway-test.keychain"))
        .expect("create a temporary keychain");
    for (name, bytes) in entries {
        keychain
            .add_generic_password(name, "mcp-gateway", bytes)
            .expect("add an entry");
    }
    (dir, keychain)
}

fn backend(keychain: &SecKeychain, bound: Duration, delay: Duration) -> MacKeychain {
    MacKeychain::with_keychains(vec![keychain.clone()], bound, delay)
}

#[test]
fn an_entry_reads_back_byte_exact() {
    let (_dir, keychain) = temporary_keychain(&[("gw-exact", b" a\n")]);
    let read = backend(&keychain, Duration::from_secs(2), Duration::ZERO)
        .read("gw-exact")
        .expect("read");
    assert_eq!(read.expose_bytes(), b" a\n");
}

#[test]
fn a_missing_name_is_missing() {
    let (_dir, keychain) = temporary_keychain(&[("gw-present", b"x")]);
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
    drop(MacKeychain::search_list());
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
    assert!(
        !shown
            .as_bytes()
            .windows(SENTINEL.len())
            .any(|w| w == SENTINEL)
    );
}

#[test]
fn a_read_value_does_not_show_in_debug() {
    let (_dir, keychain) = temporary_keychain(&[("gw-shown", SENTINEL)]);
    let read = backend(&keychain, Duration::from_secs(2), Duration::ZERO)
        .read("gw-shown")
        .expect("read");
    assert_eq!(read.expose_bytes(), SENTINEL);
    assert!(!format!("{read:?}").contains("kc-sentinel-7f3a"));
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

/// The macOS limit: 65,535 bytes round trip exactly through the reader.
#[test]
fn b18_the_largest_value_round_trips_byte_exact() {
    use crate::secret_store::SecretStore;
    let (_dir, keychain) = temporary_keychain(&[]);
    let store = backend(&keychain, Duration::from_secs(5), Duration::ZERO);
    assert_eq!(store.limit(), 65_535);
    let value: Vec<u8> = b"abcdefghijklmnopqrstuvwxyz"
        .iter()
        .copied()
        .cycle()
        .take(65_535)
        .collect();
    let name = "mcp-gateway.b18-large.1.00ff";
    store.create(name, &value).expect("create");
    assert_eq!(
        store.read(name).expect("read back").expose_bytes(),
        value.as_slice()
    );
    store.delete(name).expect("delete");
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
#[test]
fn delete_holding_keeps_the_lock_after_the_caller_times_out() {
    const ROW: &str = "macos delete_holding_keeps_the_lock_after_the_caller_times_out (guard)";
    use crate::secret_store::{SecretStore, StoreError};
    /// The call parks this long before it starts: far past the caller's bound.
    const PARKED: Duration = Duration::from_millis(1_500);
    /// The caller's wait: far shorter than the parked call.
    // limit-under-test (fires-only): the row needs this wait to run out while the call stays parked
    const WAIT: Duration = Duration::from_millis(50);
    let (dir, keychain) = temporary_keychain(&[("gw-parked", b"x")]);
    let lock = dir.path().join("parked.lock");
    let held = try_lock(&lock).expect("take the lock");
    let store = backend(&keychain, WAIT, PARKED);
    let started = Instant::now();
    let got = store.delete_holding("gw-parked", held);
    assert_eq!(got, Err(StoreError::TimedOut), "{ROW}");
    assert!(
        started.elapsed() < PARKED,
        "{ROW}: the caller waited for the call"
    );
    assert!(held_elsewhere(&lock), "{ROW}: the lock went with the caller");
    let freed = Instant::now() + Duration::from_secs(10);
    while held_elsewhere(&lock) {
        assert!(Instant::now() < freed, "{ROW}: the lock outlived the call");
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        started.elapsed() >= PARKED,
        "{ROW}: freed before the call ended"
    );
}
