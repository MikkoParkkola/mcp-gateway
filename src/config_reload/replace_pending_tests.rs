// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The writer's pending check, through the real writer and the real probe:
//! a candidate naming an entry whose delete has not ended is refused, after
//! the probe has had its chance to end the mark (rows W1 to W10).

use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
#[cfg(unix)]
use std::time::{Duration, Instant};

use super::super::{Expected, Replace, ReplaceError, Replaced, StatusChange, replace_detached};
#[cfg(unix)]
use super::super::{Intent, IntentId, IntentSink};
use super::seam;
use crate::config_persistence::keyedit::Template;
use crate::config_reload::ReloadContext;
#[cfg(unix)]
use crate::config_reload::replace_audit_tests::audited_save;
use crate::config_reload::replace_test_support::{NEXT, START, WAIT, read, setup};
use crate::secret_store::{SecretStore, StoreError, StoreKind, Vault, fresh_name};

/// How long a row waits on another thread before calling it hung.
#[cfg(unix)]
const HUNG: Duration = Duration::from_secs(10);

/// A keychain-kind store whose `exists` answer is set by the row; it records
/// every call and can run a hook inside the next `exists`.
#[derive(Default)]
struct Keyed {
    calls: Mutex<Vec<String>>,
    exists: Mutex<Option<StoreError>>,
    gone: Mutex<bool>,
    on_exists: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl Keyed {
    fn saw(&self, what: &str) -> bool {
        self.calls
            .lock()
            .expect("calls")
            .iter()
            .any(|c| c.starts_with(what))
    }
}

impl SecretStore for Keyed {
    crate::secret_store::sync_delete_holding!();
    fn kind(&self) -> StoreKind {
        StoreKind::Keychain
    }
    fn limit(&self) -> usize {
        4096
    }
    fn probe(&self) -> Result<(), StoreError> {
        Ok(())
    }
    fn exists(&self, name: &str) -> Result<bool, StoreError> {
        self.calls
            .lock()
            .expect("calls")
            .push(format!("exists {name}"));
        if let Some(hook) = self.on_exists.lock().expect("hook").take() {
            hook();
        }
        match self.exists.lock().expect("exists").clone() {
            Some(error) => Err(error),
            None => Ok(!*self.gone.lock().expect("gone")),
        }
    }
    fn create(&self, name: &str, _: &[u8]) -> Result<String, StoreError> {
        self.calls
            .lock()
            .expect("calls")
            .push(format!("create {name}"));
        Ok(format!("keychain:{name}"))
    }
    fn delete(&self, name: &str) -> Result<(), StoreError> {
        self.calls
            .lock()
            .expect("calls")
            .push(format!("delete {name}"));
        Ok(())
    }
}

/// A config in a temp dir, a pending mark on `name` in its index, and the
/// writer's check pointed at `store`.
struct Fixture {
    dir: tempfile::TempDir,
    path: PathBuf,
    ctx: Arc<ReloadContext>,
    name: String,
    store: Arc<Keyed>,
}

impl Fixture {
    fn new() -> Self {
        let (dir, path, ctx) = setup();
        let name = fresh_name("k", 1_700_000_000_000, 0xabc);
        let store = Arc::new(Keyed::default());
        let vault = Vault::with_lock(dir.path(), dir.path().join("vault.lock"));
        let as_store: Arc<dyn SecretStore + Send + Sync> = store.clone();
        seam::set(dir.path(), vault, vec![as_store]);
        let fixture = Self {
            dir,
            path,
            ctx,
            name,
            store,
        };
        fixture.plant_mark(&fixture.name.clone());
        fixture
    }

    fn index(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("secrets-index.jsonl")).unwrap_or_default()
    }

    /// A raw mark line, as a delete writes one, checked from the raw text.
    fn plant_mark(&self, name: &str) {
        use std::io::Write as _;
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.dir.path().join("secrets-index.jsonl"))
            .expect("the index");
        writeln!(
            file,
            r#"{{"name":"{name}","store":"keychain","op":"deleting","at":1}}"#
        )
        .expect("the mark");
        assert!(
            self.index().contains(name),
            "fixture: the mark is not in the index"
        );
    }

    /// Whether the index holds a `delete_ended` line for `name` in the keychain.
    fn ended(&self, name: &str) -> bool {
        self.index().lines().any(|line| {
            line.contains(name)
                && line.contains(r#""store":"keychain""#)
                && line.contains(r#""op":"delete_ended""#)
        })
    }

    async fn write(&self, bytes: String) -> Result<(), ReplaceError> {
        replace_detached(Arc::clone(&self.ctx), writes(bytes), WAIT)
            .await
            .map(|_| ())
    }

    /// The four things every refusal row asserts: the new kind, nothing
    /// written to the config, no store create (and no intent: an unaudited
    /// write records none, so the route row W11 holds that one).
    fn refused(&self, got: &Result<(), ReplaceError>, row: &str) -> Option<String> {
        let Err(ReplaceError::SecretBeingDeleted { class }) = got else {
            panic!("{row}: not the being-deleted refusal: {got:?}");
        };
        assert_eq!(read(&self.path), START, "{row}: the config changed");
        assert!(!self.store.saw("create"), "{row}: the store saw a create");
        class.clone()
    }
}

/// Replace gateway.yaml with `bytes`.
fn writes(bytes: String) -> Replace {
    Replace {
        expected: Expected::Any,
        compute: Box::new(move |_| Ok(Template::plain(bytes.into_bytes()))),
        replaced: Replaced::Discard,
        secrets: None,
        status_change: StatusChange::Refuse,
    }
}

/// `NEXT` with backend `b` naming `name` in a plain env value: text the
/// naming rule reads, with no keychain lookup in the loader.
fn naming(name: &str) -> String {
    format!("{NEXT}    env:\n      NOTE: \"{name}\"\n")
}

/// The in-flight lock of `name`, held on another thread until released.
#[cfg(unix)]
struct Holder {
    release: mpsc::Sender<()>,
    done: std::thread::JoinHandle<()>,
}

#[cfg(unix)]
impl Holder {
    fn hold(dir: &Path, name: &str) -> Self {
        let lock = owner_only_lock_dir(dir, name);
        let (held, is_held) = mpsc::channel();
        let (release, released) = mpsc::channel::<()>();
        let done = std::thread::spawn(move || {
            let _guard = crate::config_persistence::lock::lock_file_blocking(
                &lock,
                "the in-flight lock",
                Instant::now() + HUNG,
            )
            .expect("the row holds the lock");
            held.send(()).expect("held");
            let _ = released.recv_timeout(HUNG);
        });
        is_held.recv_timeout(HUNG).expect("the lock was not taken");
        Self { release, done }
    }

    fn release(self) {
        let _ = self.release.send(());
        self.done.join().expect("the holder thread");
    }
}

/// The lock path of `name`, its folder made owner-only as the probe expects.
#[cfg(unix)]
fn owner_only_lock_dir(dir: &Path, name: &str) -> PathBuf {
    use std::os::unix::fs::DirBuilderExt as _;
    let lock = crate::secret_store::inflight_lock_path(dir, name).expect("a lock path");
    let folder = lock.parent().expect("a lock folder");
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(folder)
        .expect("the lock folder");
    lock
}

#[tokio::test]
async fn w1_the_writer_probes_before_refusing() {
    const ROW: &str = "W1 the_writer_probes_before_refusing";
    let f = Fixture::new();
    let path = f.path.clone();
    let config_at_probe = Arc::new(Mutex::new(None));
    let seen = Arc::clone(&config_at_probe);
    *f.store.on_exists.lock().expect("hook") = Some(Box::new(move || {
        *seen.lock().expect("seen") = Some(read(&path))
    }));
    let got = f.write(naming(&f.name)).await;
    assert_eq!(
        config_at_probe.lock().expect("seen").as_deref(),
        Some(START),
        "{ROW}: the probe did not run before the config changed"
    );
    assert!(
        got.is_ok(),
        "{ROW}: refused although the probe ended the mark: {got:?}"
    );
    assert!(
        f.ended(&f.name),
        "{ROW}: no delete_ended line:\n{}",
        f.index()
    );
    assert_ne!(read(&f.path), START, "{ROW}: the config was not written");
}

#[cfg(unix)]
#[tokio::test]
async fn w2_the_writer_stays_refused_while_the_call_holds_its_lock() {
    const ROW: &str = "W2 the_writer_stays_refused_while_the_call_holds_its_lock";
    let f = Fixture::new();
    let holder = Holder::hold(f.dir.path(), &f.name);
    let before = f.index();
    let got = f.write(naming(&f.name)).await;
    holder.release();
    assert_eq!(
        f.refused(&got, ROW),
        None,
        "{ROW}: a held lock carries no class"
    );
    assert!(
        !f.store.saw("exists"),
        "{ROW}: the store was asked while the call held its lock"
    );
    assert_eq!(f.index(), before, "{ROW}: the index changed");
}

#[cfg(unix)]
#[tokio::test]
async fn w3_the_writer_accepts_once_the_probe_ends_the_mark() {
    const ROW: &str = "W3 the_writer_accepts_once_the_probe_ends_the_mark (control)";
    let f = Fixture::new();
    let holder = Holder::hold(f.dir.path(), &f.name);
    let first = f.write(naming(&f.name)).await;
    f.refused(&first, ROW);
    holder.release();
    let second = f.write(naming(&f.name)).await;
    assert!(
        second.is_ok(),
        "{ROW}: the same candidate, lock released: {second:?}"
    );
    assert!(
        f.ended(&f.name),
        "{ROW}: no delete_ended line:\n{}",
        f.index()
    );
}

#[cfg(unix)]
#[tokio::test]
async fn w4_a_lock_error_other_than_busy_keeps_the_writer_refused() {
    const ROW: &str = "W4 a_lock_error_other_than_busy_keeps_the_writer_refused";
    let f = Fixture::new();
    // The lock path is a directory, so taking the lock fails, and not as busy.
    std::fs::create_dir(owner_only_lock_dir(f.dir.path(), &f.name)).expect("a directory");
    let got = f.write(naming(&f.name)).await;
    let class = f.refused(&got, ROW);
    assert!(
        class.is_some(),
        "{ROW}: the lock error's class was not carried"
    );
    assert!(!f.store.saw("exists"), "{ROW}: the store was asked");
}

#[tokio::test]
async fn w5_the_landed_delete() {
    const ROW: &str = "W5 the_landed_delete (guard)";
    let f = Fixture::new();
    *f.store.gone.lock().expect("gone") = true;
    let before = f.index();
    // A keychain reference to the gone entry: the loader refuses it first.
    let candidate = format!("{NEXT}    env:\n      K: \"keychain:{}\"\n", f.name);
    let got = f.write(candidate).await;
    assert!(
        matches!(got, Err(ReplaceError::ReloadRefused { .. })),
        "{ROW}: not the loader's refusal: {got:?}"
    );
    assert_eq!(read(&f.path), START, "{ROW}: the config changed");
    assert_eq!(
        f.index(),
        before,
        "{ROW}: the pending check ran ahead of the loader"
    );
}

#[tokio::test]
async fn w6_an_exists_error_keeps_the_writer_refused() {
    const ROW: &str = "W6 an_exists_error_keeps_the_writer_refused";
    for error in [
        StoreError::Failed("injected".to_owned()),
        StoreError::TimedOut,
    ] {
        let f = Fixture::new();
        *f.store.exists.lock().expect("exists") = Some(error.clone());
        let before = f.index();
        let got = f.write(naming(&f.name)).await;
        let class = f.refused(&got, ROW);
        assert_eq!(class, Some(error.reason()), "{ROW} {error:?}: the class");
        assert_eq!(f.index(), before, "{ROW} {error:?}: the mark was not kept");
    }
}

#[tokio::test]
async fn w7_a_candidate_that_names_no_pending_entry_is_written() {
    const ROW: &str = "W7 a_candidate_that_names_no_pending_entry_is_written (control)";
    let f = Fixture::new();
    let other = fresh_name("k", 1_700_000_000_000, 0xdef);
    let got = f.write(naming(&other)).await;
    assert!(got.is_ok(), "{ROW}: refused: {got:?}");
    assert!(!f.store.saw("exists"), "{ROW}: an unnamed mark was probed");
    assert!(!f.ended(&f.name), "{ROW}: the other mark was ended");
}

#[tokio::test]
async fn w8_the_naming_rule_is_the_listings() {
    const ROW: &str = "W8 the_naming_rule_is_the_listings";
    let probe = Fixture::new();
    let (head, last) = probe.name.split_at(probe.name.len() - 1);
    let escaped = format!("{head}\\x{:02x}", last.as_bytes()[0]);
    let cases = [
        (
            "escaped",
            format!("{NEXT}    env:\n      NOTE: \"{escaped}\"\n"),
        ),
        ("upper-case", naming(&probe.name.to_uppercase())),
        ("comment", format!("{NEXT}# {}\n", probe.name)),
    ];
    for (case, candidate) in cases {
        let f = Fixture::new();
        *f.store.exists.lock().expect("exists") = Some(StoreError::Failed("kept".to_owned()));
        let got = f.write(candidate.clone()).await;
        f.refused(&got, &format!("{ROW} {case}"));
        assert_eq!(
            listing_names(f.dir.path(), &candidate, &f.name),
            Ok(crate::secret_store::Naming::Named),
            "{ROW} {case}: the unused-entry check reads this config differently"
        );
    }
}

/// The unused-entry check's answer for `name`, with `config` as gateway.yaml.
fn listing_names(
    dir: &Path,
    config: &str,
    name: &str,
) -> Result<crate::secret_store::Naming, String> {
    let file = dir.join("listing-gateway.yaml");
    crate::gateway::test_helpers::write_owner_only(&file, config).expect("the config");
    let sources = crate::secret_store::NamingSources {
        config: file,
        env_files: Vec::new(),
        env_values: Vec::new(),
        process_env: Vec::new(),
        capability_dirs: Vec::new(),
        entries_dir: dir.to_path_buf(),
    };
    crate::secret_store::naming(&sources, name)
}

#[tokio::test]
async fn w10_no_store_on_this_platform() {
    const ROW: &str = "W10 no_store_on_this_platform";
    let f = Fixture::new();
    // Only a files store: the keychain mark has no store to probe it.
    let files: Arc<dyn SecretStore + Send + Sync> =
        Arc::new(crate::secret_store::FilesStore::new(f.dir.path()));
    let vault = Vault::with_lock(f.dir.path(), f.dir.path().join("vault.lock"));
    seam::set(f.dir.path(), vault, vec![files]);
    let before = f.index();
    let got = f.write(naming(&f.name)).await;
    f.refused(&got, ROW);
    assert_eq!(f.index(), before, "{ROW}: the mark was not kept");
}

/// Whether another thread finds `lock` free right now; it never waits, and
/// drops at once a lock its try took.
#[cfg(unix)]
fn vault_free(lock: &Path) -> bool {
    let lock = lock.to_path_buf();
    std::thread::spawn(move || {
        crate::config_persistence::lock::lock_file_blocking(&lock, "the vault", Instant::now())
            .is_ok()
    })
    .join()
    .expect("the oracle thread")
}

/// A files store that, inside `create` (staging, under the vault lock), asks
/// the oracle whether the vault lock is free.
#[cfg(unix)]
struct Staged {
    files: crate::secret_store::FilesStore,
    lock: PathBuf,
    free_while_staging: Arc<Mutex<Option<bool>>>,
}

#[cfg(unix)]
impl SecretStore for Staged {
    crate::secret_store::sync_delete_holding!();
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
        *self.free_while_staging.lock().expect("seen") = Some(vault_free(&self.lock));
        self.files.create(name, value)
    }
    fn delete(&self, name: &str) -> Result<(), StoreError> {
        self.files.delete(name)
    }
}

#[cfg(unix)]
#[tokio::test]
async fn w9_the_vault_guard_is_dropped_before_staging() {
    use crate::config_persistence::keyedit::{Segment, SlotId};
    const ROW: &str = "W9 the_vault_guard_is_dropped_before_staging (guard)";
    let f = Fixture::new();
    let lock = f.dir.path().join("vault.lock");
    // The check holds the vault lock while it probes the named mark.
    let (probe_lock, free_at_probe) = (lock.clone(), Arc::new(Mutex::new(None)));
    let seen = Arc::clone(&free_at_probe);
    *f.store.on_exists.lock().expect("hook") = Some(Box::new(move || {
        *seen.lock().expect("seen") = Some(vault_free(&probe_lock))
    }));
    // Just before staging takes the lock, the check's guard must be gone.
    let free_before_staging = Arc::new(Mutex::new(None));
    let seen = Arc::clone(&free_before_staging);
    let hook_lock = lock.clone();
    crate::secret_store::staging_seam::before_lock(&lock, move || {
        *seen.lock().expect("seen") = Some(vault_free(&hook_lock));
    });
    let free_while_staging = Arc::new(Mutex::new(None));
    let store = Arc::new(Staged {
        files: crate::secret_store::FilesStore::new(f.dir.path()),
        lock: lock.clone(),
        free_while_staging: Arc::clone(&free_while_staging),
    });
    let slot = SlotId(
        ["backends", "b", "env", "K"]
            .map(|k| Segment::Key(k.to_owned()))
            .to_vec(),
    );
    let text = format!(
        "{}      K: {}\n",
        naming(&f.name),
        Template::placeholder_for(&slot)
    );
    let template = Template::from_placeholders(text.into_bytes(), &[slot]).expect("one slot");
    let save = Replace {
        expected: Expected::Any,
        compute: Box::new(move |_| Ok(template)),
        replaced: Replaced::Discard,
        secrets: Some(super::super::SecretStep {
            vault: Vault::with_lock(f.dir.path(), lock),
            store,
            values: vec![crate::secret_store::NewSecretOwned {
                field: "backends.b.env.K".to_owned(),
                value: crate::wiped_bytes::WipedBytes::new(b"w9-value".to_vec()),
            }],
        }),
        status_change: StatusChange::Refuse,
    };
    let got = tokio::time::timeout(HUNG, replace_detached(Arc::clone(&f.ctx), save, WAIT))
        .await
        .unwrap_or_else(|_| panic!("{ROW}: the save hung"));
    assert_eq!(
        *free_at_probe.lock().expect("seen"),
        Some(false),
        "{ROW}: the check probed without the vault lock"
    );
    assert_eq!(
        *free_before_staging.lock().expect("seen"),
        Some(true),
        "{ROW}: the check's vault guard was still held when staging took the lock"
    );
    assert_eq!(
        *free_while_staging.lock().expect("seen"),
        Some(false),
        "{ROW}: the oracle does not see staging's lock"
    );
    assert!(got.is_ok(), "{ROW}: the save did not complete: {got:?}");
}

/// Counts the intents appended; takes every one.
#[cfg(unix)]
#[derive(Clone, Default)]
struct Intents(Arc<Mutex<usize>>);

#[cfg(unix)]
impl IntentSink for Intents {
    fn append(&mut self, _: &Intent) -> Result<IntentId, String> {
        let mut count = self.0.lock().expect("count");
        *count += 1;
        Ok(IntentId(format!("intent-{count}")))
    }
}

/// W2's refusal through the audited writer: the check refuses before the
/// operation's intent, so the audit log gains none. The unaudited rows
/// cannot hold the spec's "no intent" assertion; this row does.
#[cfg(unix)]
#[tokio::test]
async fn w2a_an_audited_refusal_records_no_intent() {
    const ROW: &str = "W2a an_audited_refusal_records_no_intent";
    let f = Fixture::new();
    let holder = Holder::hold(f.dir.path(), &f.name);
    let intents = Intents::default();
    let got = audited_save(&f.ctx, writes(naming(&f.name)), intents.clone())
        .await
        .map(|_| ());
    holder.release();
    f.refused(&got, ROW);
    let recorded = *intents.0.lock().expect("count");
    assert_eq!(recorded, 0, "{ROW}: an intent was recorded");
}
