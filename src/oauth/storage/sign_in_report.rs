// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What `doctor` says about the saved sign-ins: where their key is, how many
//! are encrypted, and which files need a look. It reads only.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::sealed_file::is_sealed;
use super::system_keys::{
    KeyFrom, KeySeen, NO_HOME, OsStore, Places, key_source, look_at_key, places_for,
};
use super::{ConfiguredKey, SignInKeys, TokenStorage, WAYS_TO_A_KEY, plain_of};
use crate::config::{Config, EnvOverlay, SecretStoreChoice};

/// The key and the files in the sign-in folder, by file name.
pub(super) struct SavedSignIns {
    pub(super) key: KeySeen,
    encrypted: usize,
    /// Encrypted, and cannot be opened now.
    closed: Vec<String>,
    /// Unencrypted files of 3.x and of earlier 4.0 versions.
    pub(super) not_taken_over: Vec<String>,
}

/// The row of a gateway that runs with `config`: its text, and what to do if
/// anything is wrong.
pub(crate) fn saved_sign_ins_row(
    config: &Config,
    env: Arc<EnvOverlay>,
) -> (String, Option<String>) {
    let Some(at) = places_for(config, env) else {
        return (NO_HOME.to_owned(), Some("set `HOME`".to_owned()));
    };
    let Places {
        configured,
        os,
        folder,
        vault_lock,
    } = at;
    match try_saved_sign_ins(configured, config.secrets.store, os, &folder, vault_lock) {
        Ok(found) => {
            let (detail, hint) = found.shown();
            // The folder first: with a key alone there is still no sign-in.
            let finding = crate::fs_lock::lock_directory_finding(&folder);
            let finding = finding.map(|finding| format!("{finding}."));
            let hints: Vec<_> = finding.into_iter().chain(hint).collect();
            (detail, (!hints.is_empty()).then(|| hints.join(" ")))
        }
        // Never a row of zeros for a folder nobody has seen.
        Err(e) => (
            format!("{} cannot be read: {e}", folder.display()),
            Some("run doctor as the user the gateway runs as".to_owned()),
        ),
    }
}

/// Look at the key and at the files in `folder`; the error is why the folder
/// cannot be read.
fn try_saved_sign_ins(
    configured: Option<ConfiguredKey>,
    choice: SecretStoreChoice,
    os: Option<OsStore>,
    folder: &Path,
    vault_lock: PathBuf,
) -> std::io::Result<SavedSignIns> {
    let seen = look_at_key(configured.as_ref(), choice, os.as_ref(), folder);
    let keys = key_source(configured, choice, os, folder.to_path_buf(), vault_lock);
    try_report_on(seen, keys, folder)
}

/// Test-only: [`try_saved_sign_ins`] in a folder that can be read.
#[cfg(test)]
pub(super) fn saved_sign_ins(
    configured: Option<ConfiguredKey>,
    choice: SecretStoreChoice,
    os: Option<OsStore>,
    folder: &Path,
    vault_lock: PathBuf,
) -> SavedSignIns {
    try_saved_sign_ins(configured, choice, os, folder, vault_lock).expect("it can be read")
}

/// Test-only: [`try_report_on`] in a folder that can be read.
#[cfg(test)]
fn report_on(key: KeySeen, keys: Arc<dyn SignInKeys>, folder: &Path) -> SavedSignIns {
    try_report_on(key, keys, folder).expect("it can be read")
}

fn try_report_on(
    key: KeySeen,
    keys: Arc<dyn SignInKeys>,
    folder: &Path,
) -> std::io::Result<SavedSignIns> {
    let mut found = SavedSignIns {
        key,
        encrypted: 0,
        closed: Vec::new(),
        not_taken_over: Vec::new(),
    };
    // A storage makes a folder that is not there.
    if !folder.try_exists()? {
        return Ok(found);
    }
    let storage =
        TokenStorage::with_keys(folder.to_path_buf(), keys).map_err(std::io::Error::other)?;
    for path in storage.files()? {
        if is_sealed(&path) {
            found.encrypted += 1;
            // Opening it asks for the key it names, and never makes one.
            if storage.is_closed(&path) {
                found.closed.push(name_of(&path));
            }
        } else if plain_of(&path).is_some() {
            found.not_taken_over.push(name_of(&path));
        }
    }
    Ok(found)
}

fn name_of(path: &Path) -> String {
    let name = path.file_name().unwrap_or_default();
    name.to_string_lossy().into_owned()
}

impl SavedSignIns {
    /// The text of the row, and what to do if anything is wrong.
    fn shown(&self) -> (String, Option<String>) {
        (self.detail(), self.hint())
    }

    fn detail(&self) -> String {
        let from = match self.key.from {
            KeyFrom::Config => "secrets.sign_in_key",
            KeyFrom::PasswordStore => "password store",
            KeyFrom::Nowhere => "none",
        };
        let mut text = format!("key={from}");
        if let Some(id) = &self.key.id {
            let _ = write!(text, " id={id}");
        }
        match &self.key.problem {
            Some(problem) => {
                let _ = write!(text, " ({problem})");
            }
            None if self.key.id.is_none() => text.push_str(" (made when it is first needed)"),
            None => {}
        }
        let (encrypted, closed) = (self.encrypted, self.closed.len());
        let _ = write!(text, "; encrypted={encrypted}, cannot be opened={closed}");
        if !self.closed.is_empty() {
            let _ = write!(text, ": {}", self.closed.join(", "));
        }
        if !self.not_taken_over.is_empty() {
            let names = self.not_taken_over.join(", ");
            let _ = write!(text, "; not taken over: {names}");
        }
        text
    }

    /// Everything that is wrong, not only the first thing. Nobody is told to
    /// delete an encrypted file: with its key back it opens again.
    fn hint(&self) -> Option<String> {
        let mut hints = Vec::new();
        if self.key.problem.is_some() {
            hints.push(match self.key.from {
                KeyFrom::Nowhere => format!("{WAYS_TO_A_KEY}."),
                KeyFrom::Config | KeyFrom::PasswordStore => {
                    "The key cannot be read; the reason is in brackets.".to_owned()
                }
            });
        }
        if !self.closed.is_empty() {
            hints.push(
                "Keep the files that cannot be opened: with their key back they open again. If \
                 the key is really gone, or a file is damaged, sign in again."
                    .to_owned(),
            );
        }
        if !self.not_taken_over.is_empty() {
            hints.push(
                "The files not taken over are not encrypted. The gateway encrypts one of 4.0 \
                 once it has a key; those of 3.5 stay, so that you can go back to it."
                    .to_owned(),
            );
        }
        (!hints.is_empty()).then(|| hints.join(" "))
    }
}

#[cfg(tp5)]
#[cfg(test)]
#[path = "sign_in_report_tests.rs"]
mod tests;
