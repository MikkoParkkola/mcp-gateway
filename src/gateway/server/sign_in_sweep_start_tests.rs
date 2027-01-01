// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Both serve modes encrypt the sign-ins of earlier versions after their start,
//! and neither the start nor the stop waits for the password store. The files
//! lie in the default folder, in the test process's private home, so these
//! tests run one at a time.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use super::super::Gateway;
use crate::config::{Config, LiveEnv};
use crate::demo::run::{Loaded, PACK, Pack};
use crate::oauth::{KeyAnswer, MemoryKeys, SignInKeys, TokenInfo, TokenStorage};

static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
const LIMIT: Duration = Duration::from_secs(60);

/// A password store that answers only once it is opened.
struct SlowKeys {
    keys: Arc<MemoryKeys>,
    open: parking_lot::Mutex<bool>,
    opened: parking_lot::Condvar,
    /// The thread of the test, which also serves the gateway's requests.
    server: std::thread::ThreadId,
    asked: AtomicBool,
    held_the_server: AtomicBool,
}

impl SlowKeys {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            keys: MemoryKeys::ready(),
            open: parking_lot::Mutex::new(false),
            opened: parking_lot::Condvar::new(),
            server: std::thread::current().id(),
            asked: AtomicBool::new(false),
            held_the_server: AtomicBool::new(false),
        })
    }

    fn open(&self) {
        *self.open.lock() = true;
        self.opened.notify_all();
    }

    fn answer(&self) -> KeyAnswer {
        self.asked.store(true, Ordering::SeqCst);
        let mut open = self.open.lock();
        if !*open && std::thread::current().id() == self.server {
            // Waiting here would stop the test too.
            self.held_the_server.store(true, Ordering::SeqCst);
            return KeyAnswer::Unavailable("asked on the server's thread".to_owned());
        }
        while !*open {
            if self.opened.wait_for(&mut open, LIMIT).timed_out() {
                return KeyAnswer::Unavailable("the test never opened it".to_owned());
            }
        }
        self.keys.active()
    }
}

impl SignInKeys for SlowKeys {
    fn active(&self) -> KeyAnswer {
        self.answer()
    }

    fn named(&self, id: &str) -> KeyAnswer {
        self.keys.named(id)
    }
}

/// Opens the store at the end of a test, also of a failed one: the runtime
/// waits for the thread that asks it.
struct OpenAtEnd(Arc<SlowKeys>);

impl Drop for OpenAtEnd {
    fn drop(&mut self) {
        self.0.open();
    }
}

fn config(dir: &Path) -> Config {
    let mut config = Config::default();
    config.server.host = "127.0.0.1".to_owned();
    config.server.port = 0;
    config.tasks.store_dir = dir.join("tasks").to_string_lossy().into_owned();
    config.security.transparency_log.path = dir.join("audit.jsonl").to_string_lossy().into_owned();
    config
}

/// An unencrypted sign-in of a backend that no config names.
fn plain_sign_in(name: &str) -> PathBuf {
    let storage = TokenStorage::default_location(MemoryKeys::ready()).expect("a storage");
    let path = storage.token_path(name, "url");
    let _ = std::fs::remove_file(storage.sealed_sign_in_path(name, "url"));
    let token = TokenInfo::from_response(name.to_owned(), None, None, None, None);
    let text = serde_json::to_vec(&token).expect("a token");
    crate::gateway::test_helpers::write_owner_only(&path, text).expect("it is written");
    std::fs::write(path.with_extension("refresh.lock"), "").expect("a lock file");
    path
}

async fn gateway(dir: &Path, keys: &Arc<SlowKeys>) -> Gateway {
    let env = Arc::new(LiveEnv::default());
    env.set_sign_in_keys(keys.clone());
    Gateway::new_evaluated(config(dir), env, None)
        .await
        .expect("the gateway is built")
        .with_data_dir(dir.join("data"))
}

async fn until(what: &str, done: impl Fn() -> bool) {
    let wait = async {
        while !done() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    let ended = tokio::time::timeout(LIMIT, wait).await;
    assert!(ended.is_ok(), "{what} did not happen");
}

#[tokio::test]
async fn the_gateway_answers_while_the_password_store_is_slow_and_encrypts_afterwards() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let dir = crate::test_dir_keep::kept_tempdir();
    let plain = plain_sign_in("sweep-at-start-http");
    let keys = SlowKeys::new();
    let _end = OpenAtEnd(Arc::clone(&keys));
    let mut gateway = Box::pin(gateway(dir.path(), &keys)).await;
    let bound = gateway.bound_port_for_test();
    let trigger = gateway.shutdown_trigger_for_test();
    let server = tokio::spawn(async move { Box::pin(gateway.run()).await });
    let port = tokio::time::timeout(LIMIT, bound).await;
    let port = port.expect("the start waits").expect("a port");

    until("the look at the store", || {
        keys.asked.load(Ordering::SeqCst)
    })
    .await;
    let answer = reqwest::get(format!("http://127.0.0.1:{port}/health"));
    let answer = tokio::time::timeout(LIMIT, answer).await;
    assert!(answer.expect("the gateway hangs").is_ok(), "no answer");
    let held = keys.held_the_server.load(Ordering::SeqCst);
    assert!(!held, "the store was asked on the server's thread");
    assert!(plain.exists(), "the file went without a key");

    keys.open();
    until("the takeover", || !plain.exists()).await;

    trigger.send(()).expect("it runs");
    let ended = tokio::time::timeout(LIMIT, server).await;
    assert!(ended.expect("it does not stop").expect("no panic").is_ok());
}

#[tokio::test]
async fn a_stop_does_not_wait_for_a_slow_password_store() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let dir = crate::test_dir_keep::kept_tempdir();
    let plain = plain_sign_in("sweep-at-stop");
    let keys = SlowKeys::new();
    let _end = OpenAtEnd(Arc::clone(&keys));
    let mut gateway = Box::pin(gateway(dir.path(), &keys)).await;
    let trigger = gateway.shutdown_trigger_for_test();
    let server = tokio::spawn(async move { Box::pin(gateway.run()).await });
    until("the look at the store", || {
        keys.asked.load(Ordering::SeqCst)
    })
    .await;

    trigger.send(()).expect("it runs");
    let ended = tokio::time::timeout(LIMIT / 2, server).await;
    assert!(ended.expect("the stop waits").expect("no panic").is_ok());

    // The key comes after the stop: nothing goes on with it. A sweep holds the
    // store until it ends, so then only this test does.
    keys.open();
    until("the end of the sweep", || Arc::strong_count(&keys) == 2).await;
    assert!(plain.exists(), "the sweep outlived the gateway");
    std::fs::remove_file(plain).expect("the file goes");
}

#[tokio::test]
async fn a_gateway_on_stdio_encrypts_after_its_start_too() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let dir = crate::test_dir_keep::kept_tempdir();
    let plain = plain_sign_in("sweep-at-start-stdio");
    let keys = SlowKeys::new();
    keys.open();
    let gateway = Box::pin(gateway(dir.path(), &keys)).await;
    let (client, input) = tokio::io::duplex(1024);
    let output = tokio::io::sink();
    let served =
        tokio::spawn(
            async move { drop(Box::pin(gateway.run_stdio_on(input, output, None)).await) },
        );

    until("the takeover", || !plain.exists()).await;

    drop(client);
    let ended = tokio::time::timeout(LIMIT, served).await;
    ended.expect("it does not stop").expect("no panic");
}

/// The demo opens nothing of its user's: not the saved sign-ins, and not the
/// password store. The control is the same gateway without the demo.
#[tokio::test]
async fn the_demo_leaves_saved_sign_ins_and_the_password_store_alone() {
    let _alone = ONE_AT_A_TIME.lock().await;
    for demo in [true, false] {
        let dir = crate::test_dir_keep::kept_tempdir();
        let plain = plain_sign_in("sweep-in-the-demo");
        let before = std::fs::read(&plain).expect("the sign-in");
        let keys = SlowKeys::new();
        keys.open();
        let mut gateway = Box::pin(gateway(dir.path(), &keys)).await;
        if demo {
            let pack = Pack::read(PACK).expect("the demo's pack");
            gateway = gateway.with_demo(Loaded::open(pack).expect("its tools"));
        }

        let sweep = gateway.encrypt_saved_sign_ins(None);
        let ended = tokio::time::timeout(LIMIT, sweep).await;
        ended.expect("the sweep does not end").expect("no panic");

        let asked = keys.asked.load(Ordering::SeqCst);
        assert_eq!(asked, !demo, "the password store, demo: {demo}");
        let after = std::fs::read(&plain).ok();
        assert_eq!(after == Some(before), demo, "the sign-in, demo: {demo}");
    }
}
