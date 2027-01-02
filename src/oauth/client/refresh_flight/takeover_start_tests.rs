// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The sweep a gateway runs after its start: it waits for the key, says once
//! that there is none, and comes back to a sign-in that was busy. No assertion
//! prints a token or a log.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use super::{sweep, sweep_when_ready};
use crate::fs_lock::ExclusiveFileLock;
use crate::oauth::storage::{KeyWatch, MemoryKeys, SignInKeys, Step, Stored, TokenStorage};
use crate::oauth::{KeyAnswer, TokenInfo};

const URL: &str = "https://mcp.example.com/mcp";
const NOT_ENCRYPTED: &str = "Saved sign-ins are not encrypted";

/// A sign-in folder as a running gateway has it.
struct Running {
    _dir: tempfile::TempDir,
    keys: Arc<MemoryKeys>,
    watch: Arc<KeyWatch>,
    storage: Arc<TokenStorage>,
}

impl Running {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("a folder");
        let keys = MemoryKeys::ready();
        let watch = Arc::new(KeyWatch::new(keys.clone()));
        let storage = TokenStorage::with_keys(dir.path().to_path_buf(), watch.clone());
        Self {
            storage: Arc::new(storage.expect("a storage")),
            _dir: dir,
            keys,
            watch,
        }
    }

    /// An unencrypted sign-in as beta 4 leaves it, with its lock file.
    fn plain(&self, name: &str) -> PathBuf {
        let path = self.storage.token_path(name, URL);
        let token = TokenInfo::from_response(name.to_owned(), None, None, Some(3600), None);
        let text = serde_json::to_vec(&token).expect("a token");
        crate::gateway::test_helpers::write_owner_only(&path, text).expect("it is written");
        std::fs::write(path.with_extension("refresh.lock"), "").expect("a lock file");
        path
    }

    fn is_sealed(&self, name: &str) -> bool {
        matches!(self.storage.stored(name, URL), Stored::Sealed(token) if token.access_token == name)
    }

    fn start(&self) -> tokio::task::JoinHandle<()> {
        tokio::spawn(sweep_when_ready(
            Arc::clone(&self.storage),
            Arc::clone(&self.watch),
        ))
    }
}

const LIMIT: Duration = Duration::from_secs(10);

/// The sweep has looked for the key in vain.
async fn looked_in_vain(running: &Running) {
    let looked = tokio::time::timeout(LIMIT, running.keys.refusal()).await;
    looked.expect("no look for the key was refused");
}

async fn ends(task: tokio::task::JoinHandle<()>) {
    let ended = tokio::time::timeout(LIMIT, task).await;
    ended.expect("the sweep did not end").expect("no panic");
}

/// Nobody uses the backend of this file, so only the sweep can encrypt it.
#[tokio::test]
async fn a_key_locked_at_start_is_waited_for_and_the_sweep_runs_then() {
    let running = Running::new();
    let plain = running.plain("unused");
    running.keys.lock();
    let task = running.start();
    looked_in_vain(&running).await;
    assert!(plain.exists(), "the file went without a key");

    running.keys.unlock();
    // The use of any other sign-in finds the key. A sweep that gave up after
    // its look ends too, but leaves the file.
    assert!(running.storage.ready_key().is_some());
    ends(task).await;

    assert!(!plain.exists(), "the unencrypted file is still there");
    assert!(running.is_sealed("unused"));
}

/// A key that is gone stays gone until a person signs in: no sweep makes one.
/// It waits, and goes on when the key is back.
#[tokio::test]
async fn a_lost_key_is_not_replaced_by_the_sweep() {
    let running = Running::new();
    let plain = running.plain("unused");
    running.keys.lose();
    let task = running.start();
    looked_in_vain(&running).await;
    assert!(matches!(running.watch.active(), KeyAnswer::Lost));
    assert!(plain.exists(), "the file went without a key");

    running.keys.unlock();
    assert!(running.storage.ready_key().is_some());
    ends(task).await;
    assert!(running.is_sealed("unused"), "it gave up without a key");
}

/// The first file is held for longer than its first turn. It is let go while
/// the second one is written, so only a second turn can take it.
#[tokio::test]
async fn a_sign_in_that_is_busy_at_first_is_taken_at_the_end() {
    let running = Running::new();
    let mut files = [running.plain("one"), running.plain("two")];
    files.sort();
    let lock = files[0].with_extension("refresh.lock");
    let now = tokio::time::Instant::now();
    let held = ExclusiveFileLock::lease(&lock, Duration::from_secs(5), now).await;
    let held = parking_lot::Mutex::new(Some(held.expect("the lock is free")));
    running.storage.on_step(move |step| {
        if step == Step::SealedWrite {
            drop(held.lock().take());
        }
        Ok(())
    });

    let swept = sweep(&running.storage).await;

    assert_eq!((swept.sealed, swept.failed), (2, 0));
    assert!(running.is_sealed("one") && running.is_sealed("two"));
}

/// The log of a sweep from its start to its end, with `during` beside it.
fn log_of(running: &Running, during: impl Future<Output = ()>) -> String {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let ((), log) = crate::test_log_capture::capture_at(tracing::Level::TRACE, || {
        runtime.block_on(async {
            let task = running.start();
            during.await;
            ends(task).await;
        });
    });
    log
}

/// The key comes and goes again before the sweep can use it. That is no news.
/// Then it comes for good, so that the log holds the whole sweep.
#[test]
fn a_start_without_a_key_says_so_once_and_names_the_way_out() {
    let running = Running::new();
    let plain = running.plain("unused");
    running.keys.lock();
    let log = log_of(&running, async {
        looked_in_vain(&running).await;
        running.keys.unlock();
        assert!(running.storage.ready_key().is_some());
        running.keys.lock();

        looked_in_vain(&running).await;
        assert!(plain.exists(), "it was encrypted without a key");
        running.keys.unlock();
        assert!(running.storage.ready_key().is_some());
    });
    let lines: Vec<_> = log.lines().filter(|l| l.contains(NOT_ENCRYPTED)).collect();
    assert_eq!(lines.len(), 1, "not said, or said again");
    for part in [
        "the keychain is locked",
        "openssl rand",
        "secrets.sign_in_key",
    ] {
        assert!(lines[0].contains(part), "the line lacks {part:?}");
    }
}

#[test]
fn a_start_with_a_key_has_nothing_to_say_about_it() {
    use base64::Engine as _;

    let running = Running::new();
    running.plain("unused");
    let log = log_of(&running, async {});
    assert!(running.is_sealed("unused"));
    assert!(!log.contains(NOT_ENCRYPTED), "a warning with a key there");
    let KeyAnswer::Ready(key) = running.watch.active() else {
        panic!("no key");
    };
    let text = base64::engine::general_purpose::STANDARD.encode(key.bytes.expose_bytes());
    assert!(!log.contains(&text), "the key is in the log");
}

/// The only file is one of 3.x, which stays. The store is not asked, so no key
/// is made either.
#[tokio::test]
async fn a_start_with_nothing_to_encrypt_asks_for_no_key() {
    let running = Running::new();
    let old = running.plain("of 3.x");
    std::fs::remove_file(old.with_extension("refresh.lock")).expect("3.x has none");
    running.keys.lock();
    // One that asked for the locked key would wait for it.
    ends(running.start()).await;
    assert!(old.exists(), "the file of 3.x went");
}
