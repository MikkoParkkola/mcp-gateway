// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Sealed sign-in files and the takeover of unencrypted ones. A
//! [`TokenStorage::new`] without keys stands for an earlier version here: it
//! writes the unencrypted file. No assertion prints what a file holds.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::super::{RefreshCaller, RefreshRequest, StoredCredential, refresh_stored};
use super::{Swept, sweep, use_stored};
use crate::Error;
use crate::oauth::TokenInfo;
use crate::oauth::storage::{
    KeyAnswer, MemoryKeys, SignInKeys, Step, Stored, TokenStorage, Took, Unreadable,
};

const NAME: &str = "calendar";
const URL: &str = "https://mcp.example.com/mcp";

fn token(access: &str) -> TokenInfo {
    TokenInfo::from_response(
        access.to_owned(),
        None,
        Some(format!("{access}-refresh")),
        Some(3600),
        None,
    )
}

/// The access token of a sealed sign-in; `None` for every other answer.
fn sealed(found: Stored) -> Option<String> {
    match found {
        Stored::Sealed(token) => Some(token.access_token),
        _ => None,
    }
}

/// One sign-in folder, where earlier versions left files too.
struct Folder {
    dir: tempfile::TempDir,
    storage: Arc<TokenStorage>,
}

impl Folder {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("a folder");
        let path = dir.path().to_path_buf();
        Self {
            storage: Arc::new(
                TokenStorage::with_keys(path, MemoryKeys::ready()).expect("a storage"),
            ),
            dir,
        }
    }

    /// Save an unencrypted sign-in as beta 4 does: its lock file stays beside it.
    fn plain(&self, name: &str, access: &str) -> PathBuf {
        let path = self.plain_without_lock(name, access);
        std::fs::write(path.with_extension("refresh.lock"), "").expect("a lock file");
        path
    }

    /// The same as 3.x and the betas before 4 leave it.
    fn plain_without_lock(&self, name: &str, access: &str) -> PathBuf {
        self.write_plain(name, &token(access))
    }

    /// Past the storage, which puts no unencrypted file beside a sealed one.
    fn write_plain(&self, name: &str, token: &TokenInfo) -> PathBuf {
        let path = self.storage.token_path(name, URL);
        let text = serde_json::to_vec(token).expect("a token");
        crate::gateway::test_helpers::write_owner_only(&path, text).expect("the file is written");
        path
    }

    /// A sealed sign-in, and an unencrypted file beside it.
    fn both(&self, in_sealed: &str, in_plain: &str) -> PathBuf {
        self.storage
            .save(NAME, URL, &token(in_sealed))
            .expect("the token is saved");
        let plain = self.plain(NAME, in_plain);
        // The two saves date their tokens a moment apart: a leftover is a copy.
        if in_sealed == in_plain {
            let Stored::Sealed(held) = self.storage.stored(NAME, URL) else {
                panic!("the sign-in is not sealed");
            };
            self.write_plain(NAME, &held);
        }
        plain
    }

    fn stored(&self, name: &str) -> Stored {
        self.storage.stored(name, URL)
    }
}

fn scratch_beside(plain: &Path) -> PathBuf {
    let scratch = PathBuf::from(format!("{}.tmp.1", plain.display()));
    std::fs::write(&scratch, "half a token").expect("a scratch file");
    scratch
}

fn bytes(path: &Path) -> Vec<u8> {
    std::fs::read(path).expect("the file is there")
}

#[test]
fn a_saved_file_holds_no_secret_and_loads_back() {
    let folder = Folder::new();
    let saved = TokenInfo {
        client_secret: Some("client-marker".to_owned()),
        ..token("access-marker")
    };
    folder
        .storage
        .save(NAME, URL, &saved)
        .expect("the token is saved");
    let mut files = 0;
    for entry in std::fs::read_dir(folder.dir.path()).expect("the folder") {
        let text = bytes(&entry.expect("an entry").path());
        files += 1;
        for marker in ["access-marker", "access-marker-refresh", "client-marker"] {
            let found = text
                .windows(marker.len())
                .any(|part| part == marker.as_bytes());
            assert!(!found, "a file in the folder holds {marker}");
        }
    }
    assert!(files > 0, "nothing was saved");
    let Stored::Sealed(back) = folder.stored(NAME) else {
        panic!("the sign-in is not sealed");
    };
    assert_eq!(back.access_token, saved.access_token);
    assert_eq!(back.refresh_token, saved.refresh_token);
    assert_eq!(back.client_secret, saved.client_secret);
    assert_eq!(back.expires_at, saved.expires_at);
}

#[test]
fn a_file_copied_to_another_backends_name_is_refused() {
    let folder = Folder::new();
    folder
        .storage
        .save(NAME, URL, &token("mine"))
        .expect("the token is saved");
    std::fs::copy(
        folder.storage.sealed_sign_in_path(NAME, URL),
        folder.storage.sealed_sign_in_path("other", URL),
    )
    .expect("the sealed file is there");
    assert!(matches!(
        folder.stored("other"),
        Stored::Unreadable(Unreadable::Damaged)
    ));
    assert_eq!(sealed(folder.stored(NAME)).as_deref(), Some("mine"));
}

/// The file is there and only cannot be read now, so a new sign-in is only for
/// one that is gone for good. A folder in its place fails on every system.
#[test]
fn a_file_that_cannot_be_read_for_now_is_not_called_damaged() {
    let folder = Folder::new();
    let path = folder.storage.sealed_sign_in_path(NAME, URL);
    std::fs::create_dir(&path).expect("a folder in the file's place");
    let Stored::Unreadable(why) = folder.stored(NAME) else {
        panic!("it counts as missing or as a sign-in");
    };
    assert_ne!(why, Unreadable::Damaged);
    let told = why.to_string();
    assert!(told.contains("cannot be read for now"));
    assert!(told.contains("the next use tries again"));
    let (now, for_good) = told.split_once("gone for good").expect("a way out");
    assert!(!now.contains("sign in again"), "a needless sign-in");
    for part in ["restore", "sign in again", "mcp-gateway doctor"] {
        assert!(for_good.contains(part), "the way out lacks {part:?}");
    }
    let within = folder.dir.path().display().to_string();
    assert!(!told.contains(&within), "a caller learns the folder");

    std::fs::remove_dir(&path).expect("the folder goes");
    folder
        .storage
        .save(NAME, URL, &token("back"))
        .expect("the token is saved");
    assert_eq!(sealed(folder.stored(NAME)).as_deref(), Some("back"));
}

/// Nothing goes out for a result that could not be saved, and nothing about the
/// failure is remembered.
#[tokio::test]
async fn a_locked_key_stops_the_renewal_and_the_next_use_works() {
    let dir = tempfile::tempdir().expect("a folder");
    let keys = MemoryKeys::ready();
    let storage = Arc::new(
        TokenStorage::with_keys(dir.path().to_path_buf(), keys.clone()).expect("a storage"),
    );
    storage
        .save(NAME, URL, &token("kept"))
        .expect("the token is saved");
    let file = storage.sealed_sign_in_path(NAME, URL);
    let before = bytes(&file);
    keys.lock();

    let caller = Counting(AtomicUsize::new(0));
    let at = StoredCredential {
        storage: &storage,
        key: NAME,
        resource_url: URL,
        label: NAME,
    };
    let Err(refused) = refresh_stored(&caller, at).await else {
        panic!("the renewal went on");
    };
    assert!(refused.to_string().contains("the keychain is locked"));
    assert_eq!(caller.0.load(Ordering::SeqCst), 0, "a renewal went out");
    assert!(bytes(&file) == before, "the file was changed");

    keys.unlock();
    let used = use_stored(&storage, NAME, URL).await;
    assert_eq!(sealed(used).as_deref(), Some("kept"));
}

/// Sealed: this version's files, of backends nobody configures or uses. Left:
/// 3.x files, which have no lock file. A broken file stops nothing.
#[tokio::test]
async fn the_sweep_seals_this_versions_files_and_leaves_the_others() {
    let folder = Folder::new();
    let removed = folder.plain("removed", "one");
    let unused = folder.plain("unused", "two");
    let ours = scratch_beside(&unused);
    let old = folder.plain_without_lock("from 3.x", "three");
    let old_scratch = scratch_beside(&old);
    let old_bytes = bytes(&old);
    let broken = folder.plain("broken", "four");
    std::fs::write(&broken, "{").expect("a broken file");

    let swept = sweep(&folder.storage).await;

    assert_eq!(
        swept,
        Swept {
            sealed: 2,
            cleared: 1,
            failed: 1
        }
    );
    assert_eq!(sealed(folder.stored("removed")).as_deref(), Some("one"));
    assert_eq!(sealed(folder.stored("unused")).as_deref(), Some("two"));
    for gone in [&removed, &unused, &ours] {
        assert!(!gone.exists(), "a file that was taken over is still there");
    }
    assert!(bytes(&old) == old_bytes, "the 3.x file was changed");
    assert!(!folder.storage.sealed_sign_in_path("from 3.x", URL).exists());
    assert!(bytes(&broken) == b"{", "the broken file was changed");
    let mut left = vec![old, old_scratch, broken];
    left.sort();
    assert_eq!(folder.storage.not_taken_over(), left);
}

/// A file of a beta before 4 looks like a 3.x one, so the sweep leaves it.
#[tokio::test]
async fn a_file_without_a_lock_file_is_sealed_at_its_first_use() {
    let folder = Folder::new();
    let plain = folder.plain_without_lock(NAME, "early beta");
    sweep(&folder.storage).await;
    assert!(plain.exists(), "the sweep took a file without a lock file");
    let found = use_stored(&folder.storage, NAME, URL).await;
    assert_eq!(sealed(found).as_deref(), Some("early beta"));
    assert!(!plain.exists(), "the unencrypted file is still there");
}

#[tokio::test]
async fn a_renewal_that_lands_before_the_lock_is_the_one_that_is_sealed() {
    let folder = Folder::new();
    let plain = folder.plain(NAME, "before");
    let other = TokenStorage::new(folder.dir.path().to_path_buf()).expect("a storage");
    folder.storage.on_step(move |at| {
        if at == Step::BeforeLock {
            other
                .save(NAME, URL, &token("renewed"))
                .expect("the token is saved");
        }
        Ok(())
    });
    let found = use_stored(&folder.storage, NAME, URL).await;
    assert_eq!(sealed(found).as_deref(), Some("renewed"));
    assert_eq!(sealed(folder.stored(NAME)).as_deref(), Some("renewed"));
    assert!(!plain.exists(), "the unencrypted file is still there");
}

/// Another gateway renews the sign-in in place, and then the takeover fails:
/// the token read before that is used up.
#[tokio::test]
async fn a_failed_takeover_gives_what_was_renewed_meanwhile() {
    let folder = Folder::new();
    let plain = folder.plain(NAME, "before");
    let renewed = serde_json::to_vec(&token("renewed")).expect("a token");
    let writes = Arc::new(AtomicUsize::new(0));
    let failed = Arc::clone(&writes);
    folder.storage.on_step(move |at| match at {
        Step::BeforeLock => crate::gateway::test_helpers::write_owner_only(&plain, &renewed),
        Step::SealedWrite => {
            failed.fetch_add(1, Ordering::SeqCst);
            Err(std::io::Error::other("stopped by the test"))
        }
        _ => Ok(()),
    });
    let found = use_stored(&folder.storage, NAME, URL).await;
    assert_eq!(writes.load(Ordering::SeqCst), 1, "premise: a write failed");
    assert!(
        matches!(found, Stored::Plain(token) if token.access_token == "renewed"),
        "the token from before the renewal was used"
    );
}

/// No key, and `.0` happens while the store is asked for it.
struct SlowNo(Box<dyn Fn() + Send + Sync>);

impl SignInKeys for SlowNo {
    fn active(&self) -> KeyAnswer {
        (self.0)();
        self.named("")
    }

    fn named(&self, _id: &str) -> KeyAnswer {
        KeyAnswer::Unavailable("the keychain is locked".to_owned())
    }
}

/// The store may take seconds to say that there is no key. What another
/// gateway renewed in that time is what counts.
#[tokio::test]
async fn a_look_for_a_key_that_finds_none_gives_what_was_renewed_meanwhile() {
    let folder = Folder::new();
    let plain = folder.plain(NAME, "before");
    let renewed = serde_json::to_vec(&token("renewed")).expect("a token");
    let keys = Arc::new(SlowNo(Box::new(move || {
        crate::gateway::test_helpers::write_owner_only(&plain, &renewed).expect("it is renewed");
    })));
    let storage = TokenStorage::with_keys(folder.dir.path().to_path_buf(), keys).expect("one");
    let found = use_stored(&storage, NAME, URL).await;
    assert!(
        matches!(found, Stored::Plain(token) if token.access_token == "renewed"),
        "the token from before the renewal was used"
    );
}

/// The encrypted file may live on a disk that is not mounted now. What it
/// replaced long ago must not come back into use.
#[cfg(unix)]
#[tokio::test]
async fn a_link_that_leads_nowhere_is_not_a_missing_file() {
    let folder = Folder::new();
    let plain = folder.plain(NAME, "outdated");
    let link = folder.storage.sealed_sign_in_path(NAME, URL);
    let target = folder.dir.path().join("unmounted/file");
    std::os::unix::fs::symlink(target, &link).expect("a link");

    let used = use_stored(&folder.storage, NAME, URL).await;

    assert!(
        matches!(used, Stored::Unreadable(Unreadable::FileUnavailable(_))),
        "it counts as missing"
    );
    assert!(plain.exists(), "the unencrypted file was taken over");
    assert!(link.is_symlink(), "the link was replaced");

    // The way out when it is gone for good: a person's new sign-in.
    let storage = &folder.storage;
    let new = crate::oauth::storage::SaveFor::NewSignIn;
    let settled = storage.settle(NAME, URL, new).expect("so");
    storage
        .save_settled(NAME, URL, &token("again"), &settled)
        .expect("the token is saved");
    assert_eq!(sealed(folder.stored(NAME)).as_deref(), Some("again"));
}

/// Counts how often a refresh got as far as building its request.
struct Counting(AtomicUsize);

impl RefreshCaller for Counting {
    fn adopt(&self, _stored: Option<&TokenInfo>) -> Option<String> {
        None
    }

    fn request(&self, _stored: &TokenInfo, _sent: &str) -> crate::Result<RefreshRequest> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Err(Error::OAuth("the test sends nothing".to_owned()))
    }
}

#[tokio::test]
async fn a_failed_takeover_keeps_the_old_file_and_sends_no_renewal() {
    let folder = Folder::new();
    let plain = folder.plain(NAME, "still valid");
    let before = bytes(&plain);
    folder.storage.fail_at(Step::SealedWrite);

    let found = use_stored(&folder.storage, NAME, URL).await;
    assert!(
        matches!(found, Stored::Plain(token) if token.access_token == "still valid"),
        "the valid token was not used"
    );
    let caller = Counting(AtomicUsize::new(0));
    let at = StoredCredential {
        storage: &folder.storage,
        key: NAME,
        resource_url: URL,
        label: NAME,
    };
    let refreshed = refresh_stored(&caller, at).await;

    assert!(refreshed.is_err(), "the renewal did not report the failure");
    assert_eq!(caller.0.load(Ordering::SeqCst), 0, "a renewal went out");
    assert!(bytes(&plain) == before, "the old file was changed");
    assert!(!folder.storage.sealed_sign_in_path(NAME, URL).exists());
}

/// A takeover that stopped after the write leaves both files.
#[tokio::test]
async fn a_leftover_goes_with_the_sweep() {
    let folder = Folder::new();
    let plain = folder.both("same", "same");
    assert_eq!(sealed(folder.stored(NAME)).as_deref(), Some("same"));
    let swept = sweep(&folder.storage).await;
    assert_eq!(swept.cleared, 1);
    assert!(!plain.exists(), "the leftover is still there");
    assert_eq!(sealed(folder.stored(NAME)).as_deref(), Some("same"));
}

/// After the save the leftover would no longer match, and would stay for good.
#[test]
fn a_leftover_goes_with_a_save_that_comes_before_the_sweep() {
    let folder = Folder::new();
    let plain = folder.both("same", "same");
    folder
        .storage
        .save(NAME, URL, &token("renewed"))
        .expect("the token is saved");
    assert!(!plain.exists(), "the leftover is still there");
    assert_eq!(sealed(folder.stored(NAME)).as_deref(), Some("renewed"));
}

/// Going back to an earlier beta writes a new unencrypted file.
#[tokio::test]
async fn an_unencrypted_file_with_another_sign_in_is_ignored_and_named() {
    let folder = Folder::new();
    let plain = folder.both("current", "from the older beta");
    let before = bytes(&plain);
    let used = use_stored(&folder.storage, NAME, URL).await;
    assert_eq!(sealed(used).as_deref(), Some("current"));
    sweep(&folder.storage).await;
    folder
        .storage
        .save(NAME, URL, &token("renewed"))
        .expect("the token is saved");
    assert_eq!(sealed(folder.stored(NAME)).as_deref(), Some("renewed"));
    assert!(bytes(&plain) == before, "the other file was changed");
    assert_eq!(folder.storage.not_taken_over(), [plain]);
}

/// Another gateway took it over before this one had the lock.
#[test]
fn nothing_is_sealed_where_the_unencrypted_file_is_gone() {
    let folder = Folder::new();
    let gone = folder.plain(NAME, "gone");
    std::fs::remove_file(&gone).expect("the file goes");
    let took = folder.storage.take_over(&gone).expect("no error");
    assert!(matches!(took, Took::Nothing));
    assert!(!folder.storage.sealed_sign_in_path(NAME, URL).exists());
}

/// A scratch file that cannot be removed is counted and named; the sign-in
/// beside it is encrypted all the same.
#[tokio::test]
async fn a_scratch_file_that_stays_does_not_stop_the_sweep() {
    let folder = Folder::new();
    let plain = folder.plain(NAME, "one");
    // A folder by that name: no system removes it as a file.
    let stuck = PathBuf::from(format!("{}.tmp.1", plain.display()));
    std::fs::create_dir(&stuck).expect("a folder in its place");

    let swept = sweep(&folder.storage).await;

    assert_eq!((swept.sealed, swept.cleared, swept.failed), (1, 0, 1));
    assert_eq!(sealed(folder.stored(NAME)).as_deref(), Some("one"));
    assert_eq!(folder.storage.not_taken_over(), [stuck]);
}

/// Some disks cannot flush a folder. The sealed file counts all the same, but
/// nothing proves that it survives a power cut, so the old one stays.
#[tokio::test]
async fn the_unencrypted_file_stays_when_the_folder_cannot_be_flushed() {
    let folder = Folder::new();
    let plain = folder.plain(NAME, "first");
    folder.storage.fail_at(Step::FolderFlush);
    let found = use_stored(&folder.storage, NAME, URL).await;
    assert_eq!(sealed(found).as_deref(), Some("first"));
    assert!(plain.exists(), "removed without a flushed folder");
    folder
        .storage
        .save(NAME, URL, &token("renewed"))
        .expect("a failed flush does not stop a save");
    assert!(plain.exists(), "removed without a flushed folder");
    assert_eq!(sealed(folder.stored(NAME)).as_deref(), Some("renewed"));
}
