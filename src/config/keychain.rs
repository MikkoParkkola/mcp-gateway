// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The OS keychain behind `keychain:NAME` references (ADR-028).
//!
//! The readers, and the platform writer the store core chooses. Values cross
//! this module as [`WipedBytes`], and no error carries one: an error names a
//! reason, and the caller names the entry.

use std::sync::Arc;

pub(crate) use crate::wiped_bytes::WipedBytes;

/// Why a keychain read did not return a value. Never holds the value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum KeychainError {
    /// No entry has that name.
    Missing,
    /// The store holding the entry is locked, and the gateway never prompts.
    #[cfg_attr(
        all(not(test), windows),
        expect(dead_code, reason = "Credential Manager has no locked state")
    )]
    Locked,
    /// The store cannot be reached: no tool, no session bus, or a refusal.
    Unavailable(String),
    /// No conclusive answer: the store did not answer within the bound
    /// (ADR-028 rule 7), or a removal ran but could not be confirmed.
    Timeout,
}

impl KeychainError {
    /// A short reason for an operator-facing message.
    pub(crate) fn reason(&self) -> String {
        match self {
            Self::Missing => "it does not exist".to_owned(),
            Self::Locked => "the keychain is locked".to_owned(),
            Self::Unavailable(why) => format!("the keychain is unavailable: {why}"),
            Self::Timeout => "the keychain timed out".to_owned(),
        }
    }
}

/// Reads keychain entries by name.
pub(crate) trait KeychainRead: Send + Sync {
    /// The entry's exact bytes.
    fn read(&self, name: &str) -> Result<WipedBytes, KeychainError>;
}

/// How long one keychain call may take (ADR-028 rule 7).
#[cfg(any(target_os = "macos", windows))]
pub(crate) const BOUND: std::time::Duration = std::time::Duration::from_secs(2);

/// Runs a native keychain `call` on its own thread, after `delay` (a test
/// seam), and waits at most `bound`. A late answer is dropped unread, and a
/// value in it wiped; the thread itself is left to finish. A write that
/// times out may still land, which the store core plans for.
#[cfg(any(target_os = "macos", windows, test))]
pub(crate) fn bounded<T: Send + 'static>(
    bound: std::time::Duration,
    delay: std::time::Duration,
    call: impl FnOnce() -> Result<T, KeychainError> + Send + 'static,
) -> Result<T, KeychainError> {
    use std::sync::mpsc;
    let (send, receive) = mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name("keychain-call".into())
        .spawn(move || {
            std::thread::sleep(delay);
            // A receiver that timed out is gone; the value is wiped on drop.
            let _ = send.send(call());
        })
        .map_err(|_| KeychainError::Unavailable("no thread for the keychain call".into()))?;
    match receive.recv_timeout(bound) {
        Ok(found) => found,
        Err(mpsc::RecvTimeoutError::Timeout) => Err(KeychainError::Timeout),
        Err(mpsc::RecvTimeoutError::Disconnected) => Err(KeychainError::Unavailable(
            "the keychain call ended without an answer".into(),
        )),
    }
}

/// A row's release signal for the next [`bounded_holding`] call on its own
/// thread: that call's native work waits, with the lock bound, until the row
/// drops the sender, so a "still running" claim needs no time window.
#[cfg(test)]
pub(crate) mod park {
    use std::cell::RefCell;
    use std::sync::mpsc::Receiver;
    thread_local! {
        static GATE: RefCell<Option<Receiver<()>>> = const { RefCell::new(None) };
    }
    /// Parks the next keychain call made on this thread until `gate`'s sender is dropped.
    // Only the macOS and Windows delete_holding rows park a call.
    #[cfg(any(target_os = "macos", windows))]
    pub(crate) fn set(gate: Receiver<()>) {
        GATE.with(|slot| *slot.borrow_mut() = Some(gate));
    }
    pub(super) fn take() -> Option<Receiver<()>> {
        GATE.with(|slot| slot.borrow_mut().take())
    }
}

/// The program a row puts in the place of `/usr/bin/security`, for the
/// keychain calls it makes on its own thread.
#[cfg(all(test, target_os = "macos"))]
pub(crate) mod security_program {
    use std::cell::RefCell;
    use std::path::{Path, PathBuf};
    thread_local! {
        static PROGRAM: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
    }
    /// Runs `body` with `program` standing in on this thread.
    pub(crate) fn with<T>(program: &Path, body: impl FnOnce() -> T) -> T {
        struct Restore(Option<PathBuf>);
        impl Drop for Restore {
            fn drop(&mut self) {
                let previous = self.0.take();
                PROGRAM.with(|slot| *slot.borrow_mut() = previous);
            }
        }
        let previous = PROGRAM.with(|slot| slot.borrow_mut().replace(program.to_owned()));
        let _restore = Restore(previous);
        body()
    }
    /// The stand-in, if this thread has one. Read it before a call moves to
    /// another thread.
    #[expect(dead_code, reason = "the `security` runner reads it once it exists")]
    pub(crate) fn current() -> Option<PathBuf> {
        PROGRAM.with(|slot| slot.borrow().clone())
    }
}

/// [`bounded`] for a delete: `held`, the name's in-flight lock, goes into the
/// call itself, so it is freed when the native call ends (or its process dies),
/// never just because the caller stopped waiting at `bound`.
#[cfg(any(target_os = "macos", windows, test))]
pub(crate) fn bounded_holding<T: Send + 'static>(
    bound: std::time::Duration,
    delay: std::time::Duration,
    held: crate::secret_store::InFlight,
    call: impl FnOnce() -> Result<T, KeychainError> + Send + 'static,
) -> Result<T, KeychainError> {
    #[cfg(test)]
    let gate = park::take();
    bounded(bound, delay, move || {
        let _held = held;
        // Parked with the lock already bound here, so a row sees it held for
        // as long as the native call runs.
        #[cfg(test)]
        if let Some(gate) = gate {
            let _ = gate.recv();
        }
        // A call that panics may already have reached the store, so its
        // outcome is open: a timeout, never a definite failure.
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(call))
            .unwrap_or(Err(KeychainError::Timeout))
    })
}

/// A keychain's native removal of one entry, run on the bounded thread.
#[cfg(any(target_os = "macos", windows))]
pub(crate) type Removal = Box<dyn FnOnce() -> Result<(), KeychainError> + Send>;

/// The `delete` and `delete_holding` of a bounded keychain, written once for
/// macOS and Windows. The store supplies `bound`, `delay` and a `removal(name)`
/// method; `$to_store` maps its errors, and `$first`, when given, runs before
/// either delete (macOS refuses prompts there).
#[cfg(any(target_os = "macos", windows))]
macro_rules! bounded_deletes {
    ($to_store:path $(, $first:path)?) => {
        fn delete(&self, name: &str) -> Result<(), $crate::secret_store::StoreError> {
            $( $first().map_err($to_store)?; )?
            $crate::config::keychain::bounded(self.bound, self.delay, self.removal(name))
                .map_err($to_store)
        }

        fn delete_holding(
            &self,
            name: &str,
            held: $crate::secret_store::InFlight,
        ) -> Result<(), $crate::secret_store::StoreError> {
            $( $first().map_err($to_store)?; )?
            $crate::config::keychain::bounded_holding(
                self.bound,
                self.delay,
                held,
                self.removal(name),
            )
            .map_err($to_store)
        }
    };
}
#[cfg(any(target_os = "macos", windows))]
pub(crate) use bounded_deletes;

/// How many times a delete asks whether the entry is gone, and the wait
/// between asks. The whole wait stays well inside [`BOUND`].
#[cfg(any(windows, test))]
pub(crate) const CONFIRM_ATTEMPTS: u32 = 8;
#[cfg(any(windows, test))]
pub(crate) const CONFIRM_GAP: std::time::Duration = std::time::Duration::from_millis(100);

/// A delete is done only when the entry is seen gone. Credential Manager can
/// keep answering for an entry whose delete already succeeded, so
/// `still_there` is asked up to `attempts` times, with `sleep(gap)` between
/// asks. An entry that is still there at the end, or a question that fails, is
/// an error: a state that could not be read is never reported as removed.
#[cfg(any(windows, test))]
pub(crate) fn confirm_absent(
    attempts: u32,
    gap: std::time::Duration,
    mut sleep: impl FnMut(std::time::Duration),
    mut still_there: impl FnMut() -> Result<bool, KeychainError>,
) -> Result<(), KeychainError> {
    for attempt in 0..attempts {
        if attempt > 0 {
            sleep(gap);
        }
        if !still_there()? {
            return Ok(());
        }
    }
    let why = if attempts == 0 {
        "could not confirm removal: no check was allowed".to_owned()
    } else {
        format!("could not confirm removal: the entry is still readable after {attempts} checks")
    };
    Err(KeychainError::Unavailable(why))
}

/// The whole delete: `remove` runs the OS delete (an entry already absent
/// counts as removed), then absence is confirmed. A failed `remove` asks
/// nothing; a confirmation that fails or still sees the entry is a `Timeout`.
#[cfg(any(windows, test))]
pub(crate) fn delete_confirmed(
    attempts: u32,
    gap: std::time::Duration,
    sleep: impl FnMut(std::time::Duration),
    remove: impl FnOnce() -> Result<(), KeychainError>,
    still_there: impl FnMut() -> Result<bool, KeychainError>,
) -> Result<(), KeychainError> {
    remove()?;
    // The removal has run: an entry still seen after the checks, or a check
    // that fails, leaves the outcome open (a timeout keeps the mark for the
    // listing's probe), never a definite failure.
    confirm_absent(attempts, gap, sleep, still_there).map_err(|_| KeychainError::Timeout)
}

/// The reader an [`EnvOverlay`](super::EnvOverlay) resolves through. The
/// default is the OS keychain.
#[derive(Clone)]
pub(crate) struct KeychainReader(Arc<dyn KeychainRead>);

impl KeychainReader {
    pub(crate) fn new(reader: Arc<dyn KeychainRead>) -> Self {
        Self(reader)
    }

    pub(crate) fn get(&self) -> &dyn KeychainRead {
        self.0.as_ref()
    }
}

impl Default for KeychainReader {
    fn default() -> Self {
        #[cfg(test)]
        if let Some(reader) = TEST_READER.with(|slot| slot.borrow().clone()) {
            return Self(reader);
        }
        Self::new(os_keychain())
    }
}

/// The platform keychain, once per process. A test build reads none: a row
/// that needs answers installs its own reader.
fn os_keychain() -> Arc<dyn KeychainRead> {
    static OS: std::sync::OnceLock<Arc<dyn KeychainRead>> = std::sync::OnceLock::new();
    OS.get_or_init(|| {
        #[cfg(all(not(test), target_os = "linux"))]
        let os: Arc<dyn KeychainRead> = Arc::new(super::keychain_linux::LinuxKeychain::from_path());
        #[cfg(all(not(test), target_os = "macos"))]
        let os: Arc<dyn KeychainRead> = Arc::new(super::keychain_macos::MacKeychain::search_list());
        #[cfg(all(not(test), windows))]
        let os: Arc<dyn KeychainRead> = Arc::new(super::keychain_windows::WindowsKeychain::new());
        #[cfg(all(not(test), not(any(target_os = "linux", target_os = "macos", windows))))]
        let os: Arc<dyn KeychainRead> = Arc::new(Unsupported);
        #[cfg(test)]
        let os: Arc<dyn KeychainRead> = Arc::new(NoKeychainInTests);
        os
    })
    .clone()
}

/// The platform keychain as a store new secrets are written to, `None` on
/// a target without one. Never one in a test build, so no lib test writes to
/// the keychain of whoever runs it. Each call builds a fresh client: `auto` probes it
/// once per choice.
pub(crate) fn os_secret_store() -> Option<Arc<dyn crate::secret_store::SecretStore + Send + Sync>> {
    #[cfg(all(not(test), target_os = "linux"))]
    let os: Option<Arc<dyn crate::secret_store::SecretStore + Send + Sync>> =
        Some(Arc::new(super::keychain_linux::LinuxKeychain::from_path()));
    #[cfg(all(not(test), target_os = "macos"))]
    let os: Option<Arc<dyn crate::secret_store::SecretStore + Send + Sync>> =
        Some(Arc::new(super::keychain_macos::MacKeychain::search_list()));
    #[cfg(all(not(test), windows))]
    let os: Option<Arc<dyn crate::secret_store::SecretStore + Send + Sync>> =
        Some(Arc::new(super::keychain_windows::WindowsKeychain::new()));
    #[cfg(any(test, not(any(target_os = "linux", target_os = "macos", windows))))]
    let os = None;
    os
}

#[cfg(test)]
thread_local! {
    /// The reader every overlay built on this thread gets, so a test can load
    /// a whole config against a fake (`Config::load` builds its own overlay).
    static TEST_READER: std::cell::RefCell<Option<Arc<dyn KeychainRead>>> =
        const { std::cell::RefCell::new(None) };
}

/// The reader this thread's [`with_test_keychain`] installed, if any, for a task that
/// runs the evaluation on another thread.
#[cfg(test)]
pub(crate) fn current_test_keychain() -> Option<Arc<dyn KeychainRead>> {
    TEST_READER.with(|slot| slot.borrow().clone())
}

/// Runs `body` with every overlay built on this thread reading from `reader`.
#[cfg(test)]
pub(crate) fn with_test_keychain<T>(reader: Arc<dyn KeychainRead>, body: impl FnOnce() -> T) -> T {
    struct Restore(Option<Arc<dyn KeychainRead>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            let previous = self.0.take();
            TEST_READER.with(|slot| *slot.borrow_mut() = previous);
        }
    }
    let previous = TEST_READER.with(|slot| slot.borrow_mut().replace(reader));
    let _restore = Restore(previous);
    body()
}

/// A target with no keychain reader yet: every read is refused by name.
#[cfg(all(not(test), not(any(target_os = "linux", target_os = "macos", windows))))]
struct Unsupported;

#[cfg(all(not(test), not(any(target_os = "linux", target_os = "macos", windows))))]
impl KeychainRead for Unsupported {
    fn read(&self, _name: &str) -> Result<WipedBytes, KeychainError> {
        Err(KeychainError::Unavailable(
            "no keychain reader on this platform yet".to_owned(),
        ))
    }
}

/// The reader a test build gets when its row installed none: it refuses every
/// name, so no lib test reads the keychain of whoever runs it.
#[cfg(test)]
struct NoKeychainInTests;

#[cfg(test)]
impl KeychainRead for NoKeychainInTests {
    fn read(&self, _name: &str) -> Result<WipedBytes, KeychainError> {
        Err(KeychainError::Unavailable(
            "no OS keychain in a test build".to_owned(),
        ))
    }
}

/// An in-memory keychain for tests: entries, forced failures, and every name
/// asked for.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct FakeKeychain {
    entries: std::sync::Mutex<std::collections::BTreeMap<String, Result<Vec<u8>, KeychainError>>>,
    asked: std::sync::Mutex<Vec<String>>,
}

#[cfg(test)]
impl FakeKeychain {
    pub(crate) fn insert(&self, name: &str, bytes: &[u8]) {
        self.entries
            .lock()
            .unwrap()
            .insert(name.to_owned(), Ok(bytes.to_vec()));
    }

    pub(crate) fn fail(&self, name: &str, error: KeychainError) {
        self.entries
            .lock()
            .unwrap()
            .insert(name.to_owned(), Err(error));
    }

    pub(crate) fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }

    fn lookup(&self, name: &str) -> Option<Result<Vec<u8>, KeychainError>> {
        self.asked.lock().unwrap().push(name.to_owned());
        self.entries.lock().unwrap().get(name).cloned()
    }
}

#[cfg(test)]
impl KeychainRead for FakeKeychain {
    fn read(&self, name: &str) -> Result<WipedBytes, KeychainError> {
        match self.lookup(name) {
            None => Err(KeychainError::Missing),
            Some(entry) => entry.map(WipedBytes::new),
        }
    }
}
