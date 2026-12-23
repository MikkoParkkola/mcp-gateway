// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The Windows keychain backend over real Credential Manager entries.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use super::keychain::{CONFIRM_ATTEMPTS, KeychainError, KeychainRead};
use super::keychain_windows::WindowsKeychain;
use crate::win_cred;

const SENTINEL: &[u8] = b"kc-sentinel-7f3a";

fn fresh(tag: &str) -> String {
    format!("mcp-gateway-test.backend-{tag}.{}", std::process::id())
}

/// Delete `name`, trying again while the answer is exactly `TimedOut`, for
/// at most the shared hang bound. A loaded Windows runner let one delete
/// overrun the store's 2 s bound, and that row is not about the bound. A
/// retry is safe because an entry already gone counts as deleted. Any other
/// answer returns at once.
fn delete_past_timeouts(
    store: impl Fn() -> WindowsKeychain,
    name: &str,
) -> Result<(), crate::secret_store::StoreError> {
    use crate::secret_store::{SecretStore, StoreError};
    let bound = Instant::now() + crate::test_wait::HANG_BOUND;
    let mut retries = 0;
    loop {
        match store().delete(name) {
            Err(StoreError::TimedOut) if Instant::now() < bound => {
                // In the log, so a real overrun on a runner is seen, not hidden.
                eprintln!("delete {name}: timed out past the store's bound; trying again");
                retries += 1;
                // A pause between tries, never a window; the bound above is the hang guard.
                std::thread::sleep(Duration::from_millis(100));
            }
            answer => {
                if retries > 0 {
                    eprintln!("delete {name}: {retries} retries after a timeout");
                }
                return answer;
            }
        }
    }
}

/// The forced overrun of the store's bound: the first delete a fixture sees
/// sleeps past it, as on a loaded runner; every later one lands at once.
fn first_delete_overruns(calls: &AtomicUsize) -> Result<(), win_cred::CredError> {
    if calls.fetch_add(1, Ordering::SeqCst) == 0 {
        // The forced overrun of the store's bound, never a window.
        // timing: fixture
        std::thread::sleep(super::keychain::BOUND + Duration::from_secs(1));
    }
    Ok(())
}

fn gone(_: &str) -> Result<bool, win_cred::CredError> {
    Ok(false)
}

/// The old single try on a fixture whose first delete overruns: `TimedOut`.
#[test]
fn a_single_delete_that_overran_its_bound_times_out() {
    use crate::secret_store::{SecretStore, StoreError};
    static CALLS: AtomicUsize = AtomicUsize::new(0);
    fn delete(_: &str) -> Result<(), win_cred::CredError> {
        first_delete_overruns(&CALLS)
    }
    let store = WindowsKeychain::with_cred(delete, gone);
    assert_eq!(
        store.delete("forced-overrun-once"),
        Err(StoreError::TimedOut)
    );
}

/// [`delete_past_timeouts`] on a fresh fixture whose first delete overruns:
/// it tries again, exactly once, and the entry is deleted.
#[test]
fn a_delete_that_overran_its_bound_is_tried_again() {
    static CALLS: AtomicUsize = AtomicUsize::new(0);
    fn delete(_: &str) -> Result<(), win_cred::CredError> {
        first_delete_overruns(&CALLS)
    }
    let store = || WindowsKeychain::with_cred(delete, gone);
    assert_eq!(delete_past_timeouts(store, "forced-overrun"), Ok(()));
    // At least two: if the first worker starts late, a retry can meet the
    // forced overrun too, and a third try is right. Without the retry it is one.
    assert!(
        CALLS.load(Ordering::SeqCst) >= 2,
        "an overrun, then a retry"
    );
}

#[test]
fn an_entry_reads_back_and_a_missing_one_is_missing() {
    let name = fresh("read");
    win_cred::create(&name, SENTINEL).expect("create");
    let read = WindowsKeychain::new().read(&name);
    // The store's delete returns only once the entry is seen gone, so the read
    // below cannot meet a credential Credential Manager still answers for.
    delete_past_timeouts(WindowsKeychain::new, &name).expect("delete");
    let read = read.expect("read");
    assert_eq!(read.expose_bytes(), SENTINEL);
    assert!(!format!("{read:?}").contains("kc-sentinel-7f3a"));
    assert_eq!(
        WindowsKeychain::new().read(&name).expect_err("deleted"),
        KeychainError::Missing
    );
}

#[test]
fn a_late_answer_times_out_and_leaks_nothing() {
    let name = fresh("late");
    win_cred::create(&name, SENTINEL).expect("create");
    let started = Instant::now();
    let err = WindowsKeychain::with_timing(Duration::from_millis(100), Duration::from_secs(30))
        .read(&name)
        .expect_err("late");
    win_cred::delete(&name).expect("delete");
    assert_eq!(err, KeychainError::Timeout);
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "waited for the late answer"
    );
    assert!(!format!("{err:?} {}", err.reason()).contains("kc-sentinel-7f3a"));
}

/// B15/A17: the writer's round trip, collision and existence check over
/// real credentials; an existence check zeroes the blob before its free.
#[test]
fn the_writer_round_trips_refuses_a_taken_name_and_wipes_on_exists() {
    use crate::secret_store::{SecretStore, StoreError};
    let store = WindowsKeychain::new();
    store.probe().expect("Credential Manager answers");
    let name = fresh("writer");
    assert_eq!(store.exists(&name), Ok(false));
    assert_eq!(store.create(&name, b" a\n"), Ok(format!("keychain:{name}")));
    let _ = win_cred::FREED.with(|f| std::mem::take(&mut *f.borrow_mut()));
    assert_eq!(store.exists(&name), Ok(true));
    // `exists` runs on the bounded call's own thread, so its guard records
    // there; read the oracle directly on this one.
    assert_eq!(win_cred::exists(&name), Ok(true));
    assert_eq!(
        win_cred::FREED.with(|f| std::mem::take(&mut *f.borrow_mut())),
        vec![true]
    );
    assert_eq!(store.create(&name, b"other"), Err(StoreError::Exists));
    assert_eq!(store.read(&name).expect("kept").expose_bytes(), b" a\n");
    store.delete(&name).expect("delete");
    assert_eq!(store.exists(&name), Ok(false));
    assert_eq!(store.delete(&name), Ok(()), "already gone is gone");
}

/// A probe that times out reports Credential Manager unavailable, not a
/// pending write: a probe writes nothing.
#[test]
fn a_probe_that_times_out_is_unavailable() {
    use crate::secret_store::{SecretStore, StoreError};
    let store = WindowsKeychain::with_timing(Duration::from_millis(100), Duration::from_secs(30));
    assert!(matches!(store.probe(), Err(StoreError::Unavailable(_))));
}

// The call site, through fake Credential Manager calls: the store's delete
// must carry the confirmation's answer, whatever the real entry does.

#[test]
fn the_store_delete_is_a_timeout_while_the_entry_stays_readable() {
    use crate::secret_store::{SecretStore, StoreError};
    use std::sync::atomic::{AtomicU32, Ordering};
    static ASKS: AtomicU32 = AtomicU32::new(0);
    static DELETES: AtomicU32 = AtomicU32::new(0);
    static EARLY_ASKS: AtomicU32 = AtomicU32::new(0);
    let got = WindowsKeychain::with_cred(
        |_| {
            DELETES.fetch_add(1, Ordering::SeqCst);
            Ok(())
        },
        |_| {
            if DELETES.load(Ordering::SeqCst) == 0 {
                EARLY_ASKS.fetch_add(1, Ordering::SeqCst);
            }
            ASKS.fetch_add(1, Ordering::SeqCst);
            Ok(true)
        },
    )
    .delete("call-site");
    // The removal ran but was never seen to land, so the outcome stays open.
    assert_eq!(got, Err(StoreError::TimedOut));
    // One removal, and no ask before it.
    assert_eq!(DELETES.load(Ordering::SeqCst), 1);
    assert_eq!(EARLY_ASKS.load(Ordering::SeqCst), 0);
    // The whole production budget was asked, not a smaller one.
    assert_eq!(ASKS.load(Ordering::SeqCst), CONFIRM_ATTEMPTS);
}

#[test]
fn the_store_delete_is_a_timeout_when_the_ask_errors() {
    use crate::secret_store::{SecretStore, StoreError};
    use std::sync::atomic::{AtomicU32, Ordering};
    static ASKS: AtomicU32 = AtomicU32::new(0);
    static DELETES: AtomicU32 = AtomicU32::new(0);
    static EARLY_ASKS: AtomicU32 = AtomicU32::new(0);
    let got = WindowsKeychain::with_cred(
        |_| {
            DELETES.fetch_add(1, Ordering::SeqCst);
            Ok(())
        },
        |_| {
            if DELETES.load(Ordering::SeqCst) == 0 {
                EARLY_ASKS.fetch_add(1, Ordering::SeqCst);
            }
            ASKS.fetch_add(1, Ordering::SeqCst);
            Err(win_cred::CredError::Win32(5))
        },
    )
    .delete("call-site");
    // The removal ran; a check that cannot read the entry leaves it open.
    assert_eq!(got, Err(StoreError::TimedOut));
    assert_eq!(DELETES.load(Ordering::SeqCst), 1);
    assert_eq!(EARLY_ASKS.load(Ordering::SeqCst), 0);
    // The first failed read ends the confirmation: it is asked exactly once.
    assert_eq!(ASKS.load(Ordering::SeqCst), 1);
}

#[test]
fn the_store_delete_fails_when_the_os_delete_fails() {
    use crate::secret_store::{SecretStore, StoreError};
    let err = WindowsKeychain::with_cred(|_| Err(win_cred::CredError::Win32(5)), |_| Ok(false))
        .delete("call-site")
        .expect_err("a failed OS delete is not removed");
    assert!(
        matches!(&err, StoreError::Unavailable(why) if why.contains("Win32(5)")),
        "{err:?}"
    );
}

#[test]
fn the_store_delete_succeeds_once_the_entry_is_gone() {
    use crate::secret_store::SecretStore;
    // Each fake also checks it was handed the entry being deleted: a fake that
    // panics fails the delete, so wrong-name wiring fails this row.
    let delete = |name: &str| {
        assert_eq!(name, "call-site");
        Ok(())
    };
    let gone = |name: &str| {
        assert_eq!(name, "call-site");
        Ok(false)
    };
    WindowsKeychain::with_cred(delete, gone)
        .delete("call-site")
        .expect("a deleted entry seen gone");
    let absent = |name: &str| {
        assert_eq!(name, "call-site");
        Err(win_cred::CredError::NotFound)
    };
    WindowsKeychain::with_cred(absent, gone)
        .delete("call-site")
        .expect("an entry already absent");
}

/// Whether a try of `lock` from another thread finds it held.
fn held_elsewhere(lock: &std::path::Path) -> bool {
    let lock = lock.to_path_buf();
    std::thread::spawn(move || {
        matches!(
            crate::config_persistence::lock::lock_file_blocking(
                &lock,
                "the in-flight lock",
                Instant::now()
            ),
            Err(crate::config_persistence::lock::NotLocked::Busy)
        )
    })
    .join()
    .expect("lock try")
}

/// The store's own `delete_holding` (the macro every Windows delete goes
/// through) keeps the name's in-flight lock with a parked native call after
/// the caller gave up at its bound, and frees it only once that call ends.
/// The call is parked on a release signal, so no claim rests on a time window.
#[test]
fn delete_holding_keeps_the_lock_after_the_caller_times_out() {
    const ROW: &str = "windows delete_holding_keeps_the_lock_after_the_caller_times_out (guard)";
    use crate::secret_store::{SecretStore, StoreError};
    /// The caller's wait, which runs out while the call is parked.
    // limit-under-test (fires-only): the row needs this wait to run out while the call stays parked
    const WAIT: Duration = Duration::from_millis(50);
    let dir = tempfile::tempdir().expect("tempdir");
    let lock = dir.path().join("parked.lock");
    let held = crate::config_persistence::lock::lock_file_blocking(
        &lock,
        "the in-flight lock",
        Instant::now(),
    )
    .expect("take the lock");
    let store = WindowsKeychain::with_timing(WAIT, Duration::ZERO);
    let (release, gate) = std::sync::mpsc::channel::<()>();
    crate::config::keychain::park::set(gate);
    let got = store.delete_holding(&fresh("parked"), held);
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
