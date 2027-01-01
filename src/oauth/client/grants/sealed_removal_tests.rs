// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Ending and replacing a sealed sign-in, with an unencrypted file of an
//! earlier version beside it. No assertion prints what a file holds.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tokio_util::sync::CancellationToken;

use super::super::Saved;
use super::{Rig, token};
use crate::oauth::TokenStorage;
use crate::oauth::client::refresh_flight::takeover::sweep;
use crate::oauth::client::sign_in::{SignInEnd, UiSink};
use crate::oauth::storage::{MemoryKeys, RefreshState, SaveFor, Step, Stored};
use crate::personal_accounts::{GoogleElsewhere, ProviderOutcome};

fn sealing(dir: PathBuf) -> TokenStorage {
    TokenStorage::with_keys(dir, MemoryKeys::ready()).expect("a token folder")
}

impl Rig {
    /// A client that seals its sign-ins, and its credential key.
    fn sealed() -> (Self, String) {
        let rig = Self::over("http://{at}/revoke", sealing);
        let key = rig.client.credential_key().expect("a known issuer");
        (rig, key)
    }

    fn folder(&self) -> PathBuf {
        self.dir.path().to_path_buf()
    }

    /// The access token, if the sign-in under `key` is sealed.
    fn in_sealed(&self, key: &str) -> Option<String> {
        match self.client.storage.stored(key, &self.client.resource_url) {
            Stored::Sealed(token) => Some(token.access_token),
            _ => None,
        }
    }

    /// Leave an unencrypted sign-in as an earlier version does. Written past
    /// the storage, which puts none beside a sealed one.
    fn plain(&self, key: &str, access: &str) -> PathBuf {
        let path = (self.client.storage).token_path(key, &self.client.resource_url);
        let text = serde_json::to_vec(&token(access)).expect("a token");
        crate::gateway::test_helpers::write_owner_only(&path, text).expect("the file is written");
        path
    }
}

/// Between the two looks another process finishes a takeover: the sealed file
/// was not there yet, the unencrypted one is gone. That is not "no sign-in".
#[tokio::test]
async fn a_sign_in_taken_over_between_two_looks_is_found() {
    let (rig, key) = Rig::sealed();
    let plain = rig.plain(&key, "stored");
    let other = sealing(rig.folder());
    let (at_key, at_url) = (key.clone(), rig.client.resource_url.clone());
    let done = AtomicBool::new(false);
    rig.client.storage.on_step(move |at| {
        if at == Step::BetweenLooks && !done.swap(true, Ordering::SeqCst) {
            other
                .save(&at_key, &at_url, &token("stored"))
                .expect("the token is saved");
            // The save may have cleared it already.
            let _ = std::fs::remove_file(&plain);
        }
        Ok(())
    });

    let ended = rig
        .client
        .end_unsaved(token("fresh"), GoogleElsewhere::None)
        .await;

    assert_eq!(ended, None, "a stored sign-in was taken for a missing one");
    rig.assert_not_contacted();
    assert_eq!(rig.in_sealed(&key).as_deref(), Some("stored"));
}

/// Another process encrypts a newer sign-in after the first look, and the old
/// unencrypted file is still there. The encrypted one counts.
#[test]
fn a_sealed_file_that_appears_beside_the_unencrypted_one_counts() {
    let (rig, key) = Rig::sealed();
    let plain = rig.plain(&key, "old");
    let old = std::fs::read(&plain).expect("the old file");
    let other = sealing(rig.folder());
    let (at_key, at_url) = (key.clone(), rig.client.resource_url.clone());
    let done = AtomicBool::new(false);
    let left = plain.clone();
    rig.client.storage.on_step(move |at| {
        if at == Step::BetweenLooks && !done.swap(true, Ordering::SeqCst) {
            other
                .save(&at_key, &at_url, &token("new"))
                .expect("the token is saved");
            crate::gateway::test_helpers::write_owner_only(&left, &old).expect("it stays");
        }
        Ok(())
    });

    assert!(rig.in_sealed(&key).as_deref() == Some("new"), "the old one");
    assert!(plain.exists(), "premise: both are there");
}

/// The folder is flushed after the unencrypted file is gone, before the
/// encrypted one goes, and once more after that.
#[test]
fn a_removal_flushes_the_folder_after_each_of_its_two_deletes() {
    let (rig, key) = Rig::sealed();
    let url = rig.client.resource_url.clone();
    rig.client
        .storage
        .save(&key, &url, &token("current"))
        .expect("the token is saved");
    let plain = rig.plain(&key, "old account");
    let sealed = rig.client.storage.sealed_sign_in_path(&key, &url);
    let seen = std::sync::Arc::new(parking_lot::Mutex::new(Vec::new()));
    let log = std::sync::Arc::clone(&seen);
    let (old, current) = (plain.clone(), sealed.clone());
    rig.client.storage.on_step(move |at| {
        log.lock().push((at, old.exists(), current.exists()));
        Ok(())
    });

    rig.client
        .storage
        .delete(&key, &url)
        .expect("it is deleted");

    let steps = [
        (Step::PlainDelete, true, true),
        (Step::FolderFlush, false, true),
        (Step::SealedDelete, false, true),
        (Step::FolderFlush, false, false),
    ];
    assert_eq!(*seen.lock(), steps);
    assert!(!sealed.exists(), "the current one stayed");
}

/// The flush fails: both files go all the same, and nobody reads that the
/// deletion is certain.
#[tokio::test]
async fn a_removal_that_cannot_be_flushed_is_not_called_certain() {
    // At another address than the token endpoint, so the provider is not asked.
    let rig = Rig::over("http://127.0.0.1:1/revoke", sealing);
    let key = rig.client.credential_key().expect("a known issuer");
    let url = rig.client.resource_url.clone();
    rig.client
        .storage
        .save(&key, &url, &token("current"))
        .expect("the token is saved");
    let plain = rig.plain(&key, "old account");
    let sealed = rig.client.storage.sealed_sign_in_path(&key, &url);
    rig.client.storage.fail_at(Step::FolderFlush);

    let ended = rig.client.end_sign_in(GoogleElsewhere::None).await;

    let uncertain = SignInEnd::Uncertain(ProviderOutcome::Unsupported);
    assert_eq!(ended.as_ref(), Some(&uncertain));
    assert!(!plain.exists() && !sealed.exists(), "a file stayed");
    let note = uncertain.user_note();
    let sure = SignInEnd::Deleted(ProviderOutcome::Unsupported).user_note();
    assert!(note.contains("power cut"), "the doubt is not named");
    assert_ne!(note, sure);
}

/// Only an encrypted file was there, and the flush after its delete fails: a
/// power cut could bring it back, so the deletion is not certain either.
#[tokio::test]
async fn a_last_flush_that_fails_is_not_called_certain() {
    let rig = Rig::over("http://127.0.0.1:1/revoke", sealing);
    let key = rig.client.credential_key().expect("a known issuer");
    let url = rig.client.resource_url.clone();
    rig.client
        .storage
        .save(&key, &url, &token("current"))
        .expect("the token is saved");
    let sealed = rig.client.storage.sealed_sign_in_path(&key, &url);
    let gone = sealed.clone();
    rig.client.storage.on_step(move |at| {
        if at == Step::FolderFlush && !gone.exists() {
            return Err(std::io::Error::other("stopped by the test"));
        }
        Ok(())
    });

    let ended = rig.client.end_sign_in(GoogleElsewhere::None).await;

    let uncertain = SignInEnd::Uncertain(ProviderOutcome::Unsupported);
    assert_eq!(ended, Some(uncertain));
    assert!(!sealed.exists(), "the file stayed");
}

/// The unencrypted file goes first: after a stop in between, the account that
/// is still there is the current one, never the old one.
#[tokio::test]
async fn a_removal_that_stops_between_its_deletes_never_brings_the_old_account_back() {
    let (rig, key) = Rig::sealed();
    rig.client
        .storage
        .save(&key, &rig.client.resource_url, &token("current"))
        .expect("the token is saved");
    let plain = rig.plain(&key, "old account");
    rig.client.storage.fail_at(Step::SealedDelete);

    let ended = rig.client.end_sign_in(GoogleElsewhere::None).await;

    assert_eq!(ended, Some(SignInEnd::StillThere));
    rig.assert_not_contacted();
    assert!(!plain.exists(), "the old account is still there");
    assert_eq!(rig.in_sealed(&key).as_deref(), Some("current"));

    rig.client.storage.on_step(|_| Ok(()));
    rig.client
        .storage
        .delete(&key, &rig.client.resource_url)
        .expect("the sign-in is deleted");
    let left = rig.client.storage.stored(&key, &rig.client.resource_url);
    assert!(matches!(left, Stored::Missing));
}

#[tokio::test]
async fn a_removal_whose_first_delete_fails_removes_nothing() {
    let (rig, key) = Rig::sealed();
    rig.client
        .storage
        .save(&key, &rig.client.resource_url, &token("current"))
        .expect("the token is saved");
    let plain = rig.plain(&key, "old account");
    rig.client.storage.fail_at(Step::PlainDelete);

    let ended = rig.client.end_sign_in(GoogleElsewhere::None).await;

    assert_eq!(ended, Some(SignInEnd::StillThere));
    rig.assert_not_contacted();
    assert!(plain.exists(), "deleted although the step failed");
    assert_eq!(rig.in_sealed(&key).as_deref(), Some("current"));
}

/// Its token cannot be read, so the provider cannot be asked. The files go, and
/// the answer is not "nothing was stored" and not "the access ended".
#[tokio::test]
async fn a_sign_in_that_cannot_be_opened_is_deleted_and_not_called_ended() {
    let (rig, key) = Rig::sealed();
    let sealed = rig
        .client
        .storage
        .sealed_sign_in_path(&key, &rig.client.resource_url);
    std::fs::write(&sealed, "damaged").expect("the file is written");

    let ended = rig.client.end_sign_in(GoogleElsewhere::None).await;

    assert_eq!(ended, Some(SignInEnd::Deleted(ProviderOutcome::Failed)));
    rig.assert_not_contacted();
    assert!(!sealed.exists(), "the file is still there");
}

/// A sign-in that could not be saved is refused before a link exists, and the
/// saved file stays as it is.
#[tokio::test]
async fn without_a_usable_key_no_sign_in_begins() {
    let keys = MemoryKeys::ready();
    let rig = Rig::over("http://{at}/revoke", |dir| {
        TokenStorage::with_keys(dir, keys.clone()).expect("a token folder")
    });
    let key = rig.signed_in();
    let file = rig
        .client
        .storage
        .sealed_sign_in_path(&key, &rig.client.resource_url);
    let before = std::fs::read(&file).expect("the sealed file");
    keys.lock();

    let (link, mut linked) = tokio::sync::oneshot::channel();
    let (callback, _called) = tokio::sync::oneshot::channel();
    let ui = UiSink {
        link,
        callback,
        confirm_window: Duration::from_secs(5),
    };
    let cancel = CancellationToken::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let ended = tokio::select! {
        biased;
        ended = rig.client.authorize_for_ui(&cancel, None, deadline, ui) => ended,
        Ok(_) = &mut linked => panic!("a link went out"),
    };

    let Err(refused) = ended else {
        panic!("the sign-in went on");
    };
    assert!(refused.to_string().contains("the keychain is locked"));
    rig.assert_not_contacted();
    let after = std::fs::read(&file).expect("the sealed file");
    assert!(after == before, "the file was changed");
    assert_eq!(keys.made(), 0, "a locked keychain counts as a lost key");
}

/// Everything else leaves the lost key alone, and the person learns how many
/// other sign-ins went with it.
#[test]
fn only_a_persons_sign_in_replaces_a_lost_key() {
    let runtime = tokio::runtime::Runtime::new().expect("a runtime");
    let ((), log) = crate::test_log_capture::capture_warnings(|| {
        runtime.block_on(sign_in_after_the_key_is_lost());
    });
    assert!(
        log.contains("need a new sign-in too: 2"),
        "the count is not told, or it is wrong"
    );
}

async fn sign_in_after_the_key_is_lost() {
    let keys = MemoryKeys::ready();
    let rig = Rig::over("http://{at}/revoke", |dir| {
        TokenStorage::with_keys(dir, keys.clone()).expect("a token folder")
    });
    let key = rig.signed_in();
    let (storage, url) = (&rig.client.storage, &rig.client.resource_url);
    let others = ["one", "two"].map(|name| {
        storage
            .save(name, url, &token(name))
            .expect("the token is saved");
        let file = storage.sealed_sign_in_path(name, url);
        (std::fs::read(&file).expect("a sealed file"), file)
    });
    let plain = rig.plain("unencrypted", "earlier");
    std::fs::write(plain.with_extension("refresh.lock"), "").expect("its lock file");

    keys.lose();
    assert!(matches!(storage.stored(&key, url), Stored::Unreadable(_)));
    let settled = storage.settle(&key, url, SaveFor::Renewal);
    assert!(settled.is_err(), "a renewal goes on");
    assert!(
        rig.client.issuer_current().is_err(),
        "a start nobody asked for goes on"
    );
    sweep(storage).await;
    assert!(plain.exists(), "the sweep has a key");
    assert_eq!(keys.made(), 0, "a key was made that nobody asked for");

    assert_eq!(rig.client.replace_lost_key(), Some(2), "a web sign-in");

    let (link, linked) = tokio::sync::oneshot::channel();
    let (callback, _called) = tokio::sync::oneshot::channel();
    let ui = UiSink {
        link,
        callback,
        confirm_window: Duration::from_secs(5),
    };
    let cancel = CancellationToken::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    tokio::select! {
        _ = rig.client.authorize_for_ui(&cancel, None, deadline, ui) => {
            panic!("the person cannot sign in");
        }
        sent = linked => assert!(sent.is_ok(), "no link went out"),
    }
    assert_eq!(keys.made(), 1);
    let saved = rig
        .client
        .store_unless_removed(&key, &token("signed in"), None)
        .expect("the sign-in is stored");
    assert_eq!(saved, Saved::Stored);
    assert_eq!(rig.in_sealed(&key).as_deref(), Some("signed in"));
    for (before, file) in others {
        let after = std::fs::read(file).expect("a sealed file");
        assert!(after == before, "another sign-in's file was changed");
    }
}

/// A key that is there is not replaced.
#[test]
fn a_key_that_is_there_stays() {
    let keys = MemoryKeys::ready();
    let dir = tempfile::tempdir().expect("a folder");
    let folder = dir.path().to_path_buf();
    let storage = TokenStorage::with_keys(folder.clone(), keys.clone()).expect("a token folder");
    assert_eq!(storage.replace_lost_key(&folder.join("own")), None);
    assert_eq!(keys.made(), 0, "the key was replaced");
}

/// A newer sign-in stood in the way of the save and is gone by now. The token
/// that was not stored is given to nobody.
#[tokio::test]
async fn a_newer_sign_in_that_is_gone_again_gives_no_token() {
    let (rig, key) = Rig::sealed();
    let answer = rig
        .client
        .after_unsaved_grant(Saved::Newer, token("not stored"))
        .await;
    assert!(answer.is_err(), "a token was given");
    assert!(rig.in_sealed(&key).is_none(), "it was stored");
    rig.assert_not_contacted();
}

/// The new key is in the log even if the others cannot be counted.
#[test]
fn a_replaced_key_is_told_when_the_folder_cannot_be_read() {
    let keys = MemoryKeys::ready();
    let dir = tempfile::tempdir().expect("a folder");
    let folder = dir.path().join("tokens");
    let storage = TokenStorage::with_keys(folder.clone(), keys.clone()).expect("a token folder");
    std::fs::remove_dir_all(&folder).expect("the folder goes");
    keys.lose();

    let (others, log) =
        crate::test_log_capture::capture_warnings(|| storage.replace_lost_key(&folder.join("own")));

    assert_eq!(others, None);
    assert_eq!(keys.made(), 1, "premise: the key was replaced");
    assert!(log.contains("a new one was made"), "nobody is told");
}

/// A start nobody asked for gets no proof, without which no login and no other
/// grant runs: a saved sign-in is there, and only a person may replace it.
#[tokio::test]
async fn only_a_person_replaces_a_sign_in_that_cannot_be_opened() {
    let keys = MemoryKeys::ready();
    let rig = Rig::over("http://{at}/revoke", |dir| {
        TokenStorage::with_keys(dir, keys.clone()).expect("a token folder")
    });
    let key = rig.signed_in();
    let file = rig
        .client
        .storage
        .sealed_sign_in_path(&key, &rig.client.resource_url);
    assert!(rig.client.issuer_current().is_ok(), "premise: it opens");

    let refused = |reason: &str| {
        let Err(error) = rig.client.issuer_current() else {
            panic!("a start nobody asked for goes on: {reason}");
        };
        assert!(error.to_string().contains(reason), "not told: {reason}");
    };
    keys.lock();
    refused("the keychain is locked");
    keys.lose();
    refused("encrypted with another key");
    keys.unlock();
    std::fs::remove_file(&file).expect("the file goes");
    std::fs::create_dir(&file).expect("a folder in its place");
    refused("cannot be read for now");
    std::fs::remove_dir(&file).expect("the folder goes");
    std::fs::write(&file, "damaged").expect("the file is written");
    refused("is damaged");

    let (link, linked) = tokio::sync::oneshot::channel();
    let (callback, _called) = tokio::sync::oneshot::channel();
    let ui = UiSink {
        link,
        callback,
        confirm_window: Duration::from_secs(5),
    };
    let cancel = CancellationToken::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    tokio::select! {
        _ = rig.client.authorize_for_ui(&cancel, None, deadline, ui) => {
            panic!("a person cannot sign in again");
        }
        sent = linked => assert!(sent.is_ok(), "no link went out"),
    }
}

/// Without the web page a person signs in at the terminal, and that link only
/// comes once the damaged file is gone. The log says which file it is; a file
/// that a locked keychain keeps shut is not to be deleted.
#[test]
fn the_log_names_the_file_to_delete_for_a_sign_in_at_the_terminal() {
    let keys = MemoryKeys::ready();
    let rig = Rig::over("http://{at}/revoke", |dir| {
        TokenStorage::with_keys(dir, keys.clone()).expect("a token folder")
    });
    let key = rig.signed_in();
    let file = rig
        .client
        .storage
        .sealed_sign_in_path(&key, &rig.client.resource_url);
    let log_of_a_start = || {
        let (refused, log) =
            crate::test_log_capture::capture_warnings(|| rig.client.issuer_current().is_err());
        assert!(refused, "a start nobody asked for goes on");
        log
    };
    keys.lock();
    assert!(!log_of_a_start().contains("delete"), "a good file goes");
    keys.unlock();
    std::fs::write(&file, "damaged").expect("the file is written");
    let log = log_of_a_start();
    assert!(log.contains("delete"), "no way out is told");
    let name = file.file_name().expect("a name").to_string_lossy();
    assert!(log.contains(&*name), "the file is not named");
    std::fs::remove_file(&file).expect("the file goes");
    assert!(rig.client.issuer_current().is_ok(), "the way out is shut");
}

/// A sign-in a person has just finished is the newer one, even if the token it
/// replaces was renewed meanwhile. One begun before a removal is not stored.
#[test]
fn a_finished_sign_in_wins_over_a_renewal_and_loses_to_a_removal() {
    let (rig, key) = Rig::sealed();
    let storage = &rig.client.storage;
    let url = &rig.client.resource_url;
    storage
        .save(&key, url, &token("renewed"))
        .expect("the token is saved");
    let saved = rig
        .client
        .store_unless_removed(&key, &token("signed in"), None)
        .expect("the sign-in is stored");
    assert_eq!(saved, Saved::Stored);
    assert_eq!(rig.in_sealed(&key).as_deref(), Some("signed in"));

    storage.delete(&key, url).expect("the sign-in is deleted");
    let state = RefreshState {
        removed: Some("a removal".to_owned()),
        ..RefreshState::default()
    };
    storage
        .save_refresh_state(&key, url, &state)
        .expect("the marker is saved");
    let saved = rig
        .client
        .store_unless_removed(&key, &token("begun before"), None)
        .expect("an answer");
    assert_eq!(saved, Saved::Removed);
    assert!(matches!(storage.stored(&key, url), Stored::Missing));
}
