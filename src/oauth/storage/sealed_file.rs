// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The sealed form of a stored sign-in, and what the disk can hold for one.

use std::path::{Path, PathBuf};

use tracing::{info, warn};

use super::{TokenInfo, TokenStorage};
use crate::config_persistence::{FileMode, Symlink, sync_dir_of, write_atomic};
use crate::oauth::token_file;
use crate::sealed::{SealedError, TokenEnvelope, open_bytes, seal_bytes};
use crate::wiped_bytes::WipedBytes;
use crate::{Error, Result};

/// What the disk holds for one sign-in.
#[derive(Debug)]
pub(crate) enum Stored {
    /// No file at all.
    Missing,
    /// The sealed file, opened. Once it exists it alone counts.
    Sealed(TokenInfo),
    /// Only the unencrypted file of an earlier version.
    Plain(TokenInfo),
    /// A sealed file that cannot be opened. Never the same as [`Self::Missing`].
    Unreadable(Unreadable),
}

/// Why a sealed file cannot be opened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Unreadable {
    /// The key cannot be read for now; the next use asks again.
    KeyUnavailable(String),
    /// The file is there and cannot be read for now; the next use tries again.
    FileUnavailable(std::io::ErrorKind),
    /// The file names a key that is gone.
    OtherKey(String),
    /// The file is damaged, or it is another sign-in's file.
    Damaged,
}

/// A key that seals sign-ins, and the short fingerprint files name it by.
pub(crate) struct SignInKey {
    pub(crate) id: String,
    pub(crate) bytes: WipedBytes,
}

impl SignInKey {
    pub(crate) fn new(bytes: [u8; 32]) -> Self {
        Self::of(WipedBytes::new(bytes.to_vec()))
    }

    /// The key that `bytes` holds, kept in that same buffer; `None` unless it
    /// has 32 bytes.
    pub(super) fn from_wiped(bytes: WipedBytes) -> Option<Self> {
        (bytes.expose_bytes().len() == 32).then(|| Self::of(bytes))
    }

    fn of(bytes: WipedBytes) -> Self {
        let mut id = crate::hashing::sha256_hex(bytes.expose_bytes());
        id.truncate(16);
        Self { id, bytes }
    }

    /// Whether `text` has the form of an id. One read from a file may be
    /// anything, and it gets into names, messages and the log.
    pub(super) fn is_id(text: &str) -> bool {
        text.len() == 16 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    }
}

/// What a key source answers.
pub(crate) enum KeyAnswer {
    Ready(std::sync::Arc<SignInKey>),
    /// There was a key, and it is proven gone.
    Lost,
    /// It cannot be had now, for whatever reason; this is the one for the user.
    Unavailable(String),
}

/// What a save is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SaveFor {
    /// The answer to a request the gateway sent for a saved sign-in.
    Renewal,
    /// A sign-in that a person makes.
    NewSignIn,
}

/// The form of a save, settled before the request whose answer it stores.
pub(crate) enum Settled {
    Sealed(std::sync::Arc<SignInKey>),
    /// Back into the unencrypted file that is there.
    Plain,
}

/// Where the keys come from: the system's keychain, the operator, or a test.
pub(crate) trait SignInKeys: Send + Sync {
    /// The key new files are sealed with.
    fn active(&self) -> KeyAnswer;
    /// The key a sealed file names.
    fn named(&self, id: &str) -> KeyAnswer;
    /// The key to seal a file again with that names `id` now. Where nothing
    /// says which key is active, that one goes on, and none is made.
    fn for_file_of(&self, _id: &str) -> KeyAnswer {
        self.active()
    }
    /// A new key in place of a lost one. The operator's own key is never
    /// replaced, so by default this answers as [`Self::active`] does.
    #[cfg(feature = "webui")]
    fn replace_lost(&self) -> KeyAnswer {
        self.active()
    }
}

impl std::fmt::Debug for dyn SignInKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SignInKeys")
    }
}

/// The places where a test can stop a load, a save, a takeover or a removal.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    /// `stored` found no sealed file and has not looked for the unencrypted one.
    BetweenLooks,
    /// A takeover has read the unencrypted file and does not hold the lock yet.
    BeforeLock,
    /// The sealed file is about to be written.
    SealedWrite,
    /// The folder is about to be flushed.
    FolderFlush,
    /// A removal is about to delete the unencrypted file.
    PlainDelete,
    /// A removal is about to delete the sealed file.
    SealedDelete,
    /// The record of a sign-in server or token host is about to be read back.
    RecordSaved,
}

#[cfg(test)]
pub(super) type Hook = std::sync::Arc<dyn Fn(Step) -> std::io::Result<()> + Send + Sync>;

#[cfg(test)]
impl TokenStorage {
    /// Run `hook` at every [`Step`]; its error is the step's failure.
    pub(crate) fn on_step(
        &self,
        hook: impl Fn(Step) -> std::io::Result<()> + Send + Sync + 'static,
    ) {
        *self.hook.lock() = Some(std::sync::Arc::new(hook));
    }

    /// What the test wants to happen at `step`.
    pub(crate) fn at_step(&self, step: Step) -> std::io::Result<()> {
        // Released before it runs: a hook may use this storage.
        let hook = self.hook.lock().clone();
        hook.map_or(Ok(()), |hook| hook(step))
    }

    /// Make every `step` fail.
    pub(crate) fn fail_at(&self, step: Step) {
        self.on_step(move |at| {
            if at == step {
                Err(std::io::Error::other("stopped by the test"))
            } else {
                Ok(())
            }
        });
    }
}

impl Stored {
    /// The sign-in, if there is one that can be read.
    pub(crate) fn token(self) -> Option<TokenInfo> {
        match self {
            Self::Sealed(token) | Self::Plain(token) => Some(token),
            Self::Missing | Self::Unreadable(_) => None,
        }
    }
}

impl std::fmt::Display for Unreadable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::KeyUnavailable(why) => {
                write!(f, "the saved sign-in cannot be opened for now: {why}")
            }
            Self::FileUnavailable(kind) => write!(
                f,
                "the saved sign-in cannot be read for now ({kind}); the next use tries again. If \
                 its file is gone for good, restore it from a backup, or sign in again, which \
                 replaces it; `mcp-gateway doctor` names it"
            ),
            Self::OtherKey(id) => write!(
                f,
                "the saved sign-in was encrypted with another key (id {id}). Put that key back or \
                 unlock the password store, and try again. If the key is really gone, sign in \
                 again, which replaces the file"
            ),
            Self::Damaged => f.write_str(
                "the saved sign-in is damaged; restore its file from a backup, or sign in again",
            ),
        }
    }
}

/// What a takeover did with one sign-in's files.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Took {
    /// The unencrypted sign-in is sealed now.
    Sealed,
    /// An unencrypted copy of the sealed sign-in was removed.
    Cleared,
    Nothing,
}

const SCHEMA: &str = "backend_sign_in.v1";
const PLAIN_END: &str = "_tokens.json";
const SEALED_END: &str = "_sign_in.sealed.json";
/// Far more than any token answer the gateway accepts.
const SIZE_LIMIT: usize = 1024 * 1024;

/// What a sealed file is bound to, so that no other file can stand in for it.
fn bound_to(sealed: &Path, key_id: &str) -> Vec<u8> {
    let name = sealed.file_name().unwrap_or_default().to_string_lossy();
    format!("{SCHEMA}\0{key_id}\0{name}").into_bytes()
}

/// `token` as the text of the file at `sealed`, opened again to prove it.
fn seal(sealed: &Path, token: &TokenInfo, key: &SignInKey) -> Result<Vec<u8>> {
    let failed = |_| Error::OAuth("Failed to encrypt the sign-in".to_owned());
    let text = WipedBytes::new(
        serde_json::to_vec(token)
            .map_err(|e| Error::OAuth(format!("Failed to serialize token: {e}")))?,
    );
    let (secret, bound) = (key.bytes.expose_bytes(), bound_to(sealed, &key.id));
    let plain = text.expose_bytes().to_vec();
    let envelope = seal_bytes(SCHEMA, &key.id, secret, &bound, plain).map_err(failed)?;
    let opened = open_bytes(SCHEMA, secret, &bound, &envelope, SIZE_LIMIT).map_err(failed)?;
    opens_to(&WipedBytes::new(opened), &text).map_err(failed)?;
    serde_json::to_vec(&envelope)
        .map_err(|e| Error::OAuth(format!("Failed to serialize the encrypted sign-in: {e}")))
}

/// Refuse what was `opened` from a fresh envelope unless it is the `text` that
/// went in.
pub(super) fn opens_to(
    opened: &WipedBytes,
    text: &WipedBytes,
) -> std::result::Result<(), SealedError> {
    if opened.expose_bytes() == text.expose_bytes() {
        Ok(())
    } else {
        Err(SealedError::NotAuthentic)
    }
}

fn same_sign_in(one: &TokenInfo, other: &TokenInfo) -> bool {
    one.access_token == other.access_token
        && one.refresh_token == other.refresh_token
        && one.client_secret == other.client_secret
        && one.expires_at == other.expires_at
}

fn failed_write(e: &std::io::Error) -> Error {
    Error::OAuth(format!("Failed to write token file: {e}"))
}

impl TokenStorage {
    /// The sealed file of a sign-in.
    pub(crate) fn sealed_sign_in_path(&self, backend_name: &str, resource_url: &str) -> PathBuf {
        sealed_beside(&self.token_path(backend_name, resource_url))
    }

    /// What is stored for a backend.
    pub(crate) fn stored(&self, backend_name: &str, resource_url: &str) -> Stored {
        #[cfg(test)]
        self.io_counts[0].fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let plain = self.token_path(backend_name, resource_url);
        let sealed = sealed_beside(&plain);
        if let Some(found) = self.open_sealed(&sealed) {
            return found;
        }
        #[cfg(test)]
        let _ = self.at_step(Step::BetweenLooks);
        let found = read_plain(&plain, backend_name);
        // A takeover may have sealed it since the first look; not every caller
        // holds the lock.
        self.open_sealed(&sealed)
            .unwrap_or_else(|| found.map_or(Stored::Missing, Stored::Plain))
    }

    /// The sealed file, opened; `None` when there is none.
    fn open_sealed(&self, sealed: &Path) -> Option<Stored> {
        let text = match std::fs::read(sealed) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && !there(sealed) => return None,
            Err(e) => {
                let path = sealed.display();
                warn!(%path, error = %e, "Failed to read a saved sign-in");
                return Some(Stored::Unreadable(Unreadable::FileUnavailable(e.kind())));
            }
        };
        let opened = self.open_text(sealed, &text);
        Some(opened.map_or_else(Stored::Unreadable, Stored::Sealed))
    }

    fn open_text(&self, sealed: &Path, text: &[u8]) -> std::result::Result<TokenInfo, Unreadable> {
        let envelope: TokenEnvelope =
            serde_json::from_slice(text).map_err(|_| Unreadable::Damaged)?;
        let id = &envelope.key_id;
        if !SignInKey::is_id(id) {
            return Err(Unreadable::Damaged);
        }
        let key = match self.keys.named(id) {
            KeyAnswer::Ready(key) => key,
            KeyAnswer::Unavailable(why) => return Err(Unreadable::KeyUnavailable(why)),
            KeyAnswer::Lost => return Err(Unreadable::OtherKey(id.clone())),
        };
        let secret = key.bytes.expose_bytes();
        let opened = open_bytes(SCHEMA, secret, &bound_to(sealed, id), &envelope, SIZE_LIMIT)
            .map_err(|_| Unreadable::Damaged)?;
        serde_json::from_slice(WipedBytes::new(opened).expose_bytes())
            .map_err(|_| Unreadable::Damaged)
    }

    /// The key of new files, if it can be had now.
    pub(crate) fn ready_key(&self) -> Option<std::sync::Arc<SignInKey>> {
        #[cfg(test)]
        if self.unencrypted {
            return None;
        }
        match self.keys.active() {
            KeyAnswer::Ready(key) => Some(key),
            KeyAnswer::Lost | KeyAnswer::Unavailable(_) => None,
        }
    }

    /// Settle how a sign-in will be saved, key included, before anything is
    /// sent for it. Without a key a renewal goes back into the unencrypted file
    /// that is there, and only there; a new sign-in is refused.
    ///
    /// # Errors
    ///
    /// The result could not be saved, so nothing may be sent.
    pub(crate) fn settle(
        &self,
        backend_name: &str,
        resource_url: &str,
        what: SaveFor,
    ) -> Result<Settled> {
        let plain = self.token_path(backend_name, resource_url);
        let sealed = sealed_beside(&plain);
        let replaces_sealed = there(&sealed);
        #[cfg(test)]
        if self.unencrypted && !replaces_sealed {
            return Ok(Settled::Plain);
        }
        let names = match what {
            SaveFor::Renewal => key_id_in(&sealed),
            SaveFor::NewSignIn => None,
        };
        let answer = names.map_or_else(|| self.keys.active(), |id| self.keys.for_file_of(&id));
        let why = match answer {
            KeyAnswer::Ready(key) => return Ok(Settled::Sealed(key)),
            KeyAnswer::Lost => "the key that encrypts sign-ins is gone".to_owned(),
            KeyAnswer::Unavailable(why) => why,
        };
        match what {
            SaveFor::NewSignIn => Err(Error::SignInKeyNeeded(how_to_get_a_key(&why))),
            SaveFor::Renewal if !replaces_sealed && plain.exists() => {
                static WARNED: std::sync::Once = std::sync::Once::new();
                WARNED.call_once(|| {
                    warn!(
                        %why,
                        "A renewed sign-in is saved without encryption, as before, because its \
                         key cannot be had. It is encrypted once the key is there"
                    );
                });
                Ok(Settled::Plain)
            }
            SaveFor::Renewal => Err(Error::OAuth(format!(
                "the sign-in cannot be saved: {why}; the saved file stays as it is"
            ))),
        }
    }

    /// Settle and save in one, for tests that send nothing in between.
    #[cfg(test)]
    pub fn save(&self, backend_name: &str, resource_url: &str, token: &TokenInfo) -> Result<()> {
        let settled = self.settle(backend_name, resource_url, SaveFor::Renewal)?;
        self.save_settled(backend_name, resource_url, token, &settled)
    }

    /// Save `token` in the form settled before; no key is asked for again.
    ///
    /// # Errors
    ///
    /// Returns an error if the token cannot be encrypted, or not written to disk.
    pub(crate) fn save_settled(
        &self,
        backend_name: &str,
        resource_url: &str,
        token: &TokenInfo,
        settled: &Settled,
    ) -> Result<()> {
        let plain = self.token_path(backend_name, resource_url);
        let sealed = sealed_beside(&plain);
        let replaces_sealed = there(&sealed);
        let Settled::Sealed(key) = settled else {
            if replaces_sealed {
                return Err(Error::OAuth(
                    "the sign-in cannot be saved: an encrypted one is there by now".to_owned(),
                ));
            }
            self.write_plain(&plain, token)?;
            info!(backend = %backend_name, "Saved OAuth token");
            return Ok(());
        };
        if replaces_sealed {
            // Afterwards the copy would no longer match, and stay for good.
            self.clear_leftover(&plain);
        }
        let flushed = self.write_sealed(&sealed, token, key)?;
        if flushed && !replaces_sealed && plain.exists() {
            // What this save replaces; left there it would be named for ever.
            remove(&plain)?;
        }
        info!(backend = %backend_name, "Saved OAuth token");
        Ok(())
    }

    /// Put `token` at `sealed`. The answer is whether the folder was flushed
    /// too: until then the file may not survive a power cut.
    fn write_sealed(&self, sealed: &Path, token: &TokenInfo, key: &SignInKey) -> Result<bool> {
        let text = seal(sealed, token, key)?;
        #[cfg(test)]
        self.at_step(Step::SealedWrite)
            .map_err(|e| failed_write(&e))?;
        write_atomic(sealed, &text, FileMode::Private, Symlink::Replace)
            .map_err(|e| failed_write(&e))?;
        Ok(self.flushed(sealed))
    }

    /// Without a key: the unencrypted file, as before.
    #[allow(clippy::unused_self, reason = "one of the two forms of a save")]
    fn write_plain(&self, plain: &Path, token: &TokenInfo) -> Result<()> {
        let text = serde_json::to_string_pretty(token)
            .map_err(|e| Error::OAuth(format!("Failed to serialize token: {e}")))?;
        // Through a scratch file made 0600, so no moment exists at which
        // another user can read the token.
        write_atomic(plain, text.as_bytes(), FileMode::Private, Symlink::Replace)
            .map_err(|e| failed_write(&e))?;
        token_file::forget(plain);
        Ok(())
    }

    /// Flush the folder of `path`; `false` when the disk cannot.
    #[allow(clippy::unused_self, reason = "a test stops it here")]
    fn flushed(&self, path: &Path) -> bool {
        let done = sync_dir_of(path);
        #[cfg(test)]
        let done = done.and_then(|()| self.at_step(Step::FolderFlush));
        if let Err(e) = &done {
            let path = path.display();
            warn!(%path, error = %e, "Could not flush the directory of a saved file");
        }
        done.is_ok()
    }

    /// Remove `plain` when it is a copy of the sealed sign-in beside it, which
    /// an interrupted takeover leaves.
    fn clear_leftover(&self, plain: &Path) -> bool {
        let sealed = sealed_beside(plain);
        let Some(Stored::Sealed(counts)) = self.open_sealed(&sealed) else {
            return false;
        };
        plain.exists()
            && read_plain(plain, "leftover").is_some_and(|old| same_sign_in(&old, &counts))
            && self.flushed(&sealed)
            && remove(plain).is_ok()
    }

    /// Seal the unencrypted sign-in at `plain`, or remove it as a leftover.
    /// The caller holds both locks of the sign-in.
    ///
    /// # Errors
    ///
    /// It cannot be read, sealed or written; it stays as it was.
    pub(crate) fn take_over(&self, plain: &Path) -> Result<Took> {
        self.take_over_with(plain, self.ready_key().as_deref())
    }

    /// [`Self::take_over`] with a key asked for already; without one nothing
    /// is sealed.
    ///
    /// # Errors
    ///
    /// As [`Self::take_over`].
    pub(crate) fn take_over_with(&self, plain: &Path, key: Option<&SignInKey>) -> Result<Took> {
        let sealed = sealed_beside(plain);
        if there(&sealed) {
            return Ok(if self.clear_leftover(plain) {
                Took::Cleared
            } else {
                Took::Nothing
            });
        }
        if !plain.exists() {
            return Ok(Took::Nothing);
        }
        let Some(key) = key else {
            return Ok(Took::Nothing);
        };
        // Read under the lock: another gateway may have renewed it.
        let token = read_plain(plain, "takeover")
            .ok_or_else(|| Error::OAuth("the unencrypted sign-in cannot be read".to_owned()))?;
        if self.write_sealed(&sealed, &token, key)? {
            remove(plain)?;
        }
        Ok(Took::Sealed)
    }

    /// Delete tokens for a backend
    ///
    /// The sealed file goes last: a crash in between must not bring an older
    /// unencrypted sign-in back. The folder is flushed after each, for the
    /// same reason. The answer is whether both flushes worked: if not, a power
    /// cut may bring a file back.
    ///
    /// # Errors
    ///
    /// Returns an error if a file exists but cannot be deleted.
    pub fn delete(&self, backend_name: &str, resource_url: &str) -> Result<bool> {
        let plain = self.token_path(backend_name, resource_url);
        let sealed = sealed_beside(&plain);
        let mut certain = true;
        if there(&plain) {
            #[cfg(test)]
            self.at_step(Step::PlainDelete)
                .map_err(|e| failed_delete(&e))?;
            remove(&plain)?;
            certain = self.flushed(&plain);
            info!(backend = %backend_name, "Deleted OAuth token");
        }
        if there(&sealed) {
            #[cfg(test)]
            self.at_step(Step::SealedDelete)
                .map_err(|e| failed_delete(&e))?;
            remove(&sealed)?;
            certain &= self.flushed(&sealed);
            info!(backend = %backend_name, "Deleted encrypted OAuth token");
        }
        Ok(certain)
    }

    /// Make a new key if the active one is gone. The answer is then how many
    /// saved sign-ins besides the one at `own` cannot be opened; `None` if no
    /// key was made, or, with a warning, if they cannot be counted.
    #[cfg(feature = "webui")]
    pub(crate) fn replace_lost_key(&self, own: &Path) -> Option<usize> {
        if !matches!(self.keys.active(), KeyAnswer::Lost)
            || !matches!(self.keys.replace_lost(), KeyAnswer::Ready(_))
        {
            return None;
        }
        let files = self
            .files()
            .map_err(|e| {
                warn!(
                    error = %e,
                    "The key that encrypts saved sign-ins was gone, and a new one was made. \
                     How many others need a new sign-in too is not known"
                );
            })
            .ok()?;
        let others = files.iter().filter(|path| *path != own && is_sealed(path));
        Some(others.filter(|path| self.is_closed(path)).count())
    }

    /// Every file in the folder, sorted by name, or why it cannot be listed.
    pub(super) fn files(&self) -> std::io::Result<Vec<PathBuf>> {
        let mut files = std::fs::read_dir(&self.base_dir)?
            .map(|entry| Ok(entry?.path()))
            .collect::<std::io::Result<Vec<_>>>()?;
        files.sort();
        Ok(files)
    }

    /// Whether the encrypted file at `sealed` is there and cannot be opened.
    pub(super) fn is_closed(&self, sealed: &Path) -> bool {
        matches!(self.open_sealed(sealed), Some(Stored::Unreadable(_)))
    }

    /// The unencrypted sign-in files still in the folder, scratch files
    /// included, sorted by name.
    pub(crate) fn not_taken_over(&self) -> Vec<PathBuf> {
        let Ok(folder) = std::fs::read_dir(&self.base_dir) else {
            return Vec::new();
        };
        let mut left: Vec<PathBuf> = folder
            .filter_map(|entry| Some(entry.ok()?.path()))
            .filter(|path| plain_of(path).is_some())
            .collect();
        left.sort();
        left
    }
}

/// Whether `path` is named as an encrypted sign-in.
pub(super) fn is_sealed(path: &Path) -> bool {
    path.to_string_lossy().ends_with(SEALED_END)
}

/// The sign-in file that `path` is, or is a scratch file of.
pub(crate) fn plain_of(path: &Path) -> Option<PathBuf> {
    let name = path.file_name()?.to_str()?;
    let (key, rest) = name.split_once(PLAIN_END)?;
    (rest.is_empty() || rest.starts_with(".tmp."))
        .then(|| path.with_file_name(format!("{key}{PLAIN_END}")))
}

fn sealed_beside(plain: &Path) -> PathBuf {
    let name = plain.file_name().unwrap_or_default().to_string_lossy();
    let key = name.strip_suffix(PLAIN_END).unwrap_or(&name);
    plain.with_file_name(format!("{key}{SEALED_END}"))
}

/// Whether a file is at `path`. One that cannot be checked counts as there, and
/// so does a link that leads nowhere: a token put beside it would not count
/// once it can be seen again.
pub(crate) fn there(path: &Path) -> bool {
    !matches!(
        std::fs::symlink_metadata(path),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound
    )
}

/// The id of the key that the sealed file names, if it can be read.
fn key_id_in(sealed: &Path) -> Option<String> {
    let text = std::fs::read(sealed).ok()?;
    let envelope: TokenEnvelope = serde_json::from_slice(&text).ok()?;
    Some(envelope.key_id).filter(|id| SignInKey::is_id(id))
}

/// What a person reads whose sign-in is refused: the reason and both ways out.
fn how_to_get_a_key(why: &str) -> String {
    format!(
        "the sign-in would have to be saved encrypted, and its key cannot be had: {why}. \
         {WAYS_TO_A_KEY}"
    )
}

/// Both ways out for whoever has no key, in one wording.
pub(crate) const WAYS_TO_A_KEY: &str = "Either make the system's password store available, for \
     example unlock it, and try again. Or make a key with `openssl rand -base64 32`, set \
     `secrets.sign_in_key` in the gateway's config to where it is, for example \
     `file:/run/secrets/sign_in_key` or `env:SIGN_IN_KEY`, and restart the gateway. Keep the key \
     outside the sign-in folder";

/// The unencrypted sign-in at `plain`; one that cannot be read is logged and
/// counts as missing.
fn read_plain(plain: &Path, backend_name: &str) -> Option<TokenInfo> {
    if !plain.exists() {
        return None;
    }
    let text = WipedBytes::new(token_file::read(plain, backend_name)?.into_bytes());
    serde_json::from_slice(text.expose_bytes())
        .map_err(|e| warn!(backend = %backend_name, error = %e, "Failed to parse stored token"))
        .ok()
}

fn failed_delete(e: &std::io::Error) -> Error {
    Error::OAuth(format!("Failed to delete token file: {e}"))
}

fn remove(path: &Path) -> Result<()> {
    std::fs::remove_file(path).map_err(|e| failed_delete(&e))
}
