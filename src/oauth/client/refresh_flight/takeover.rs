// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Taking over the unencrypted sign-in files of earlier versions, under the
//! same two locks a refresh and a save take.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tracing::warn;

use super::{
    Flight, SHORT_CONTENTION_WAIT, hold_across_processes, is_credential_lock_busy,
    lock_flight_until,
};
use crate::oauth::client::OAuthClient;
use crate::oauth::storage::{
    KeyAnswer, KeyWatch, SaveFor, SignInKeys as _, Stored, TokenInfo, TokenStorage, Took,
    Unreadable, WAYS_TO_A_KEY, plain_of, there,
};

/// What one pass over the folder did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Swept {
    /// Unencrypted sign-ins that are sealed now.
    pub(crate) sealed: usize,
    /// Leftovers and scratch files that were removed.
    pub(crate) cleared: usize,
    /// Files that could not be handled and stay as they were.
    pub(crate) failed: usize,
}

/// The stored sign-in for a use, an unencrypted one sealed first. One that
/// cannot be sealed now is returned as it is.
pub(crate) async fn use_stored(
    storage: &TokenStorage,
    backend_name: &str,
    resource_url: &str,
) -> Stored {
    let found = storage.stored(backend_name, resource_url);
    if !matches!(found, Stored::Plain(_)) {
        return found;
    }
    // The look for a key may take seconds: what was read before it is old.
    if storage.ready_key().is_none() {
        return storage.stored(backend_name, resource_url);
    }
    #[cfg(test)]
    let _ = storage.at_step(crate::oauth::storage::Step::BeforeLock);
    let plain = storage.token_path(backend_name, resource_url);
    let taken = under_lock(&plain, SHORT_CONTENTION_WAIT, || storage.take_over(&plain)).await;
    if let Err(error) = taken {
        warn!(backend = %backend_name, %error, "A saved sign-in could not be encrypted yet");
    }
    // Read again either way: another gateway may have renewed it meanwhile.
    storage.stored(backend_name, resource_url)
}

impl OAuthClient {
    /// The sign-in saved under `key`. The log says why one cannot be opened.
    pub(in crate::oauth::client) fn saved_sign_in(&self, key: &str) -> Option<TokenInfo> {
        let found = self.storage.stored(key, &self.resource_url);
        if let Stored::Unreadable(why) = &found {
            warn!(backend = %self.backend_name, %why, "A saved sign-in cannot be used");
        }
        found.token()
    }

    /// Refuse with the reason when an encrypted sign-in is there and cannot be
    /// opened.
    pub(in crate::oauth::client) fn saved_one_opens(&self) -> crate::Result<()> {
        let Ok(key) = self.credential_key() else {
            return Ok(());
        };
        let file = self.storage.sealed_sign_in_path(&key, &self.resource_url);
        if !there(&file) {
            return Ok(());
        }
        let Stored::Unreadable(why) = self.storage.stored(&key, &self.resource_url) else {
            return Ok(());
        };
        // A person at the terminal has no other way to start over than these.
        // With its key back, a file under another key opens: it is not to go.
        let way_out = match why {
            Unreadable::OtherKey(_) => {
                "If the key is really gone and there is no web page to sign in again on, first set \
                 `secrets.sign_in_key`, unless it is set, and restart the gateway. Then remove \
                 this server with `mcp-gateway remove` and add it again"
            }
            Unreadable::Damaged => "To sign in again without the web page, delete this file",
            Unreadable::FileUnavailable(_) => {
                "If it is gone for good and there is no web page to sign in again on, delete this \
                 file or link"
            }
            // With the key back it opens: nothing is to be deleted.
            Unreadable::KeyUnavailable(_) => return Err(crate::Error::OAuth(why.to_string())),
        };
        let (backend, file) = (&self.backend_name, file.display());
        warn!(%backend, %file, %why, "{way_out}");
        Err(crate::Error::OAuth(why.to_string()))
    }

    /// Replace a lost key, for a sign-in that a person has started. No other
    /// use does: each lost key costs every sign-in it had encrypted. The answer
    /// is how many others cannot be opened, if a key was replaced and they can
    /// be counted.
    #[cfg(feature = "webui")]
    pub(crate) fn replace_lost_key(&self) -> Option<usize> {
        let key = self.credential_key().ok()?;
        let own = self.storage.sealed_sign_in_path(&key, &self.resource_url);
        let others = self.storage.replace_lost_key(&own)?;
        warn!(
            backend = %self.backend_name,
            "The key that encrypts saved sign-ins was gone, and a new one was made. Other saved \
             sign-ins that cannot be opened and need a new sign-in too: {others}"
        );
        Some(others)
    }

    /// Refuse a sign-in whose result could not be saved, before the browser
    /// opens.
    pub(in crate::oauth::client) fn result_can_be_saved(&self) -> crate::Result<()> {
        let key = self.credential_key()?;
        self.folder_can_be_used(&key)?;
        self.storage
            .settle(&key, &self.resource_url, SaveFor::NewSignIn)
            .map(drop)
    }

    /// Refuse what would end in a save while Everyone may change the sign-in
    /// folder: no lock is taken there.
    pub(in crate::oauth::client) fn folder_can_be_used(&self, key: &str) -> crate::Result<()> {
        let sign_in = self.storage.token_path(key, &self.resource_url);
        crate::fs_lock::directory_open_to_everyone(&sign_in).map_or(Ok(()), |refusal| {
            Err(crate::Error::SignInMoved(refusal.to_string()))
        })
    }

    /// Seal this client's saved sign-in if an earlier version left it
    /// unencrypted.
    pub(in crate::oauth::client) async fn seal_saved_sign_in(&self) {
        if let Ok(key) = self.credential_key() {
            use_stored(&self.storage, &key, &self.resource_url).await;
        }
    }
}

/// The unencrypted sign-ins of this version in the folder. Every save of it
/// leaves a lock file; 3.x has none, and its files have to stay for a way back.
fn to_take_over(storage: &TokenStorage) -> BTreeSet<PathBuf> {
    storage
        .not_taken_over()
        .iter()
        .filter_map(|path| plain_of(path))
        .filter(|plain| plain.with_extension("refresh.lock").exists())
        .collect()
}

/// Run [`sweep`] once the key can be had. The first look may take the store
/// seconds, so it has a thread of its own. Without a key the log says so once,
/// and the next look comes when a use of a sign-in has found one.
pub(crate) async fn sweep_when_ready(storage: Arc<TokenStorage>, watch: Arc<KeyWatch>) {
    // Nothing to encrypt: no key is made, and no store is asked.
    if to_take_over(&storage).is_empty() {
        return;
    }
    let mut said = false;
    loop {
        // Listens before it looks, so that no answer falls in between.
        let found = watch.next_found();
        tokio::pin!(found);
        found.as_mut().enable();
        let keys = Arc::clone(&watch);
        let why = match tokio::task::spawn_blocking(move || keys.active()).await {
            Ok(KeyAnswer::Ready(_)) => break,
            Ok(KeyAnswer::Lost) => "the key that encrypts sign-ins is gone".to_owned(),
            Ok(KeyAnswer::Unavailable(why)) => why,
            Err(_) => "the look at the password store failed".to_owned(),
        };
        if !said {
            said = true;
            warn!(
                "Saved sign-ins are not encrypted, because their key cannot be had: {why}. \
                 {WAYS_TO_A_KEY}"
            );
        }
        found.await;
    }
    sweep(&storage).await;
}

/// Take over every unencrypted sign-in of this version in the folder, also of
/// backends that are gone or never used.
pub(crate) async fn sweep(storage: &TokenStorage) -> Swept {
    let mut swept = Swept::default();
    if storage.ready_key().is_none() {
        return swept;
    }
    let files = to_take_over(storage);
    let mut busy = Vec::new();
    for plain in &files {
        // A stop of the gateway ends the sweep here, between two files.
        tokio::task::yield_now().await;
        if !sweep_one(storage, plain, Duration::from_millis(50), &mut swept).await {
            busy.push(plain);
        }
    }
    for plain in busy {
        tokio::task::yield_now().await;
        if !sweep_one(storage, plain, SHORT_CONTENTION_WAIT, &mut swept).await {
            swept.failed += 1;
        }
    }
    tracing::info!(
        sealed = swept.sealed,
        cleared = swept.cleared,
        failed = swept.failed,
        "Saved sign-ins of earlier versions were encrypted"
    );
    swept
}

/// Take over one sign-in and remove its scratch files; `false` when its lock
/// is busy.
async fn sweep_one(
    storage: &TokenStorage,
    plain: &Path,
    wait: Duration,
    swept: &mut Swept,
) -> bool {
    let done = under_lock(plain, wait, || {
        for scratch in storage.not_taken_over() {
            if scratch != plain && plain_of(&scratch).as_deref() == Some(plain) {
                match std::fs::remove_file(&scratch) {
                    Ok(()) => swept.cleared += 1,
                    Err(_) => swept.failed += 1,
                }
            }
        }
        storage.take_over(plain)
    })
    .await;
    match done {
        Ok(Took::Sealed) => swept.sealed += 1,
        Ok(Took::Cleared) => swept.cleared += 1,
        Ok(Took::Nothing) => {}
        Err(error) if is_credential_lock_busy(&error) => return false,
        Err(error) => {
            let path = plain.display();
            warn!(%path, %error, "A saved sign-in could not be encrypted");
            swept.failed += 1;
        }
    }
    true
}

/// Run `step` holding both locks of the sign-in at `plain`.
async fn under_lock<T>(
    plain: &Path,
    wait: Duration,
    step: impl FnOnce() -> crate::Result<T>,
) -> crate::Result<T> {
    let deadline = tokio::time::Instant::now() + wait;
    let flight = Flight::of(plain);
    let _guard = lock_flight_until(&flight, deadline).await?;
    let _across = hold_across_processes(plain, deadline).await?;
    step()
}

#[cfg(tp3)]
#[cfg(test)]
#[path = "takeover_tests.rs"]
mod takeover_tests;

#[cfg(tp3)]
#[cfg(test)]
#[path = "takeover_start_tests.rs"]
mod takeover_start_tests;
