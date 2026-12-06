// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A delete whose store call outlives its caller keeps the in-flight lock with
//! the call, not the caller: the rows L15b, L15c and L19.

#[cfg(unix)]
use super::super::DeleteRefused;
use super::super::tests::rig as bare_dir;
use super::{held_elsewhere, lock_of, take_here};
use crate::secret_store::fresh_name;
#[cfg(unix)]
use crate::secret_store::{SecretStore, StoreError, StoreKind};
#[cfg(unix)]
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// How long a row waits for a step that should come at once. Its own copy:
/// the wall-clock check cannot see a window imported from the parent module.
const HUNG: Duration = Duration::from_secs(10);

#[test]
fn l15b_bounded_holding_keeps_the_lock_after_the_caller_times_out() {
    const ROW: &str = "L15b bounded_holding_keeps_the_lock_after_the_caller_times_out";
    /// The caller's wait: far shorter than the parked call.
    // limit-under-test (fires-only): the row needs this wait to run out while the call stays parked
    const WAIT: Duration = Duration::from_millis(50);
    use crate::config::keychain::{KeychainError, bounded_holding};
    let (dir, _vault) = bare_dir();
    let lock = lock_of(dir.path(), &fresh_name("bounded", 15, 0xb));
    // The call says when it has started, and what it saw of the lock just
    // before it returns, so a lock dropped early cannot hide behind timing.
    let (entered, started) = std::sync::mpsc::channel::<()>();
    let (seen_inside, held_inside) = std::sync::mpsc::channel::<bool>();
    let inside = lock.clone();
    let (release, parked) = std::sync::mpsc::channel::<()>();
    let got = bounded_holding(WAIT, Duration::ZERO, take_here(&lock), move || {
        entered.send(()).expect("the call starts");
        let _ = parked.recv_timeout(HUNG);
        seen_inside
            .send(held_elsewhere(&inside))
            .expect("the call reports");
        Ok(())
    });
    assert!(matches!(got, Err(KeychainError::Timeout)), "{ROW}: {got:?}");
    started.recv_timeout(HUNG).expect("the call never started");
    assert!(
        held_elsewhere(&lock),
        "{ROW}: freed when the caller stopped waiting"
    );
    release.send(()).expect("let the call go");
    assert!(
        held_inside.recv_timeout(HUNG).expect("the call reported"),
        "{ROW}: freed before the call returned"
    );
    let freed = crate::config_persistence::lock::lock_file_blocking(
        &lock,
        "the in-flight lock",
        std::time::Instant::now() + HUNG,
    );
    assert!(
        freed.is_ok(),
        "{ROW}: hung: the call ended, the lock stayed held"
    );
}

/// A held call that panics may already have reached the store, so its outcome
/// is open: a timeout, never a definite failure, and the lock is freed.
#[test]
fn l15c_bounded_holding_a_call_that_panics_is_a_timeout() {
    const ROW: &str = "L15c bounded_holding_a_call_that_panics_is_a_timeout";
    use crate::config::keychain::{KeychainError, bounded_holding};
    let (dir, _vault) = bare_dir();
    let lock = lock_of(dir.path(), &fresh_name("bounded", 16, 0xc));
    let got: Result<(), KeychainError> =
        bounded_holding(HUNG, Duration::ZERO, take_here(&lock), || {
            panic!("the native call died")
        });
    assert!(matches!(got, Err(KeychainError::Timeout)), "{ROW}: {got:?}");
    assert!(!held_elsewhere(&lock), "{ROW}: the lock outlived the call");
}

/// A files store whose deletes stall past the caller's wait, as a keychain
/// call can: `delete` keeps no lock, `delete_holding` keeps the one it is
/// given, until the row opens `gate`.
#[cfg(unix)]
struct Stalling {
    files: crate::secret_store::FilesStore,
    gate: Arc<Mutex<std::sync::mpsc::Receiver<()>>>,
}

/// The caller's wait on a stalled delete.
// limit-under-test (fires-only): the gated call never answers before the row opens it
#[cfg(unix)]
const STALL: Duration = Duration::from_millis(50);

#[cfg(unix)]
impl Stalling {
    /// The stalled call itself: owns its gate, so it outlives the caller.
    fn parked(
        &self,
    ) -> Box<dyn FnOnce() -> Result<(), crate::config::keychain::KeychainError> + Send> {
        let gate = Arc::clone(&self.gate);
        Box::new(move || {
            let _ = gate.lock().expect("gate").recv_timeout(HUNG);
            Ok(())
        })
    }
}

#[cfg(unix)]
impl SecretStore for Stalling {
    fn kind(&self) -> StoreKind {
        self.files.kind()
    }
    fn limit(&self) -> usize {
        self.files.limit()
    }
    fn probe(&self) -> Result<(), StoreError> {
        self.files.probe()
    }
    fn exists(&self, name: &str) -> Result<bool, StoreError> {
        self.files.exists(name)
    }
    fn create(&self, name: &str, value: &[u8]) -> Result<String, StoreError> {
        self.files.create(name, value)
    }
    fn delete(&self, _name: &str) -> Result<(), StoreError> {
        crate::config::keychain::bounded(STALL, Duration::ZERO, self.parked())
            .map_err(|_| StoreError::TimedOut)
    }
    fn delete_holding(
        &self,
        _name: &str,
        held: crate::secret_store::InFlight,
    ) -> Result<(), StoreError> {
        crate::config::keychain::bounded_holding(STALL, Duration::ZERO, held, self.parked())
            .map_err(|_| StoreError::TimedOut)
    }
}

/// A save's rollback deletes under the name's in-flight lock: when that
/// delete times out, a later delete of the same entry is refused as busy
/// while the late call can still reach the store, never run beside it. Unix
/// only: elsewhere a files-kind store is refused before the lock is reached.
#[cfg(unix)]
#[test]
fn l19_a_rollback_delete_that_times_out_keeps_its_lock() {
    const ROW: &str = "L19 a_rollback_delete_that_times_out_keeps_its_lock";
    use super::super::delete_unused;
    use super::super::tests::{quiet, soon};
    use crate::secret_store::{NewSecret, save_secrets};
    let (dir, vault) = bare_dir();
    let (release, gate) = std::sync::mpsc::channel::<()>();
    let store = Stalling {
        files: crate::secret_store::FilesStore::new(dir.path()),
        gate: Arc::new(Mutex::new(gate)),
    };
    let secret = [NewSecret {
        field: "f",
        value: b"v",
    }];
    let saved = save_secrets(&vault, &store, &secret, |_| {
        Err::<(), _>("the commit is refused")
    });
    assert!(saved.is_err(), "{ROW}: the save went through");
    let name = std::fs::read_dir(store.files.entries_dir())
        .expect("the secrets folder")
        .find_map(|entry| entry.ok()?.file_name().into_string().ok())
        .expect("the rolled-back entry is still in the store");
    let got = delete_unused(&vault, &store, &name, &quiet(dir.path()), soon());
    // Let every parked call finish before the folder goes.
    for _ in 0..2 {
        let _ = release.send(());
    }
    assert_eq!(got, Err(DeleteRefused::Busy), "{ROW}: {got:?}");
}
