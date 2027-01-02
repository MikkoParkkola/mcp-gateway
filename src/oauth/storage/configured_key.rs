// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The key an operator names in `secrets.sign_in_key`.

use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use tracing::warn;

use super::{KeyAnswer, SignInKey, SignInKeys};
use crate::config::keychain::KeychainError;
use crate::config::secret_ref::{SecretRef, read_file_ref};
use crate::config::{EnvOverlay, canonical_or_parent, is_keychain_name};
use crate::wiped_bytes::WipedBytes;
use crate::{Error, Result};

const FIELD: &str = "secrets.sign_in_key";

/// The operator's key. It is read at its first use, kept from then on, and
/// asked for again as long as it cannot be read.
pub(crate) struct ConfiguredKey {
    reference: String,
    env: Arc<EnvOverlay>,
    /// The sign-in folder, where the key may not be.
    folder: PathBuf,
    ready: OnceLock<Arc<SignInKey>>,
    /// Held during a lookup; whoever waits for it takes its answer. In it: why
    /// the last one failed, in full.
    lookup: parking_lot::Mutex<Option<String>>,
}

// By hand: the reference may be a key written there by mistake.
impl std::fmt::Debug for ConfiguredKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfiguredKey").finish_non_exhaustive()
    }
}

/// Why a reference gives no key. Never holds a value.
enum NoKey {
    /// It can never work as it is.
    Refused(Reason),
    /// Not there yet, or locked; the next use asks again.
    NotNow(Reason),
}

struct Reason {
    /// For any caller of a tool: no path and no name of a keychain entry.
    told: String,
    /// For the start, the log and `doctor`.
    full: String,
}

impl Reason {
    /// One that holds nothing to keep from a caller.
    fn open(why: &str) -> Self {
        let told = format!("{FIELD} {why}");
        Self {
            full: told.clone(),
            told,
        }
    }

    fn hiding(full: String, why: &str) -> Self {
        let told = format!("{FIELD} {why}; the gateway's log and `mcp-gateway doctor` say which");
        Self { told, full }
    }
}

impl ConfiguredKey {
    /// The key `reference` names in `env`, for the sign-ins in `folder`.
    pub(crate) fn new(reference: &str, env: Arc<EnvOverlay>, folder: PathBuf) -> Self {
        Self {
            reference: reference.to_owned(),
            env,
            folder,
            ready: OnceLock::new(),
            lookup: parking_lot::Mutex::new(None),
        }
    }

    /// Whether a gateway whose sign-ins are in `folder` may start with
    /// `reference`. A key that is not there yet is no reason to refuse: only
    /// the sign-ins need it, and without a folder there are none.
    ///
    /// # Errors
    ///
    /// The reference or the key it leads to can never work.
    pub(crate) fn check(reference: &str, env: &EnvOverlay, folder: Option<PathBuf>) -> Result<()> {
        let Some(folder) = folder else {
            return Ok(());
        };
        match read(reference, env, &folder) {
            Ok(_) | Err(NoKey::NotNow(_)) => Ok(()),
            Err(NoKey::Refused(why)) => Err(Error::ConfigValidation(why.full)),
        }
    }

    /// Why the last lookup failed, in full, for `doctor`.
    pub(super) fn last_failure(&self) -> Option<String> {
        self.lookup.lock().clone()
    }

    fn look_up(&self) -> KeyAnswer {
        let mut last_failure = self.lookup.lock();
        if let Some(key) = self.ready.get() {
            return KeyAnswer::Ready(Arc::clone(key));
        }
        match read(&self.reference, &self.env, &self.folder) {
            Ok(key) => {
                *last_failure = None;
                KeyAnswer::Ready(Arc::clone(self.ready.get_or_init(|| Arc::new(key))))
            }
            Err(NoKey::Refused(why) | NoKey::NotNow(why)) => {
                // Asked at every use, so said once for each reason.
                let said = last_failure.replace(why.full.clone());
                drop(last_failure);
                if said.as_ref() != Some(&why.full) {
                    let full = &why.full;
                    warn!(why = %full, "The key that encrypts saved sign-ins cannot be had");
                }
                KeyAnswer::Unavailable(why.told)
            }
        }
    }
}

impl SignInKeys for ConfiguredKey {
    fn active(&self) -> KeyAnswer {
        self.ready.get().map_or_else(
            || off_async_threads(|| self.look_up()),
            |key| KeyAnswer::Ready(Arc::clone(key)),
        )
    }

    fn named(&self, id: &str) -> KeyAnswer {
        match self.active() {
            KeyAnswer::Ready(key) if key.id != id => KeyAnswer::Lost,
            answer => answer,
        }
    }
}

/// Run `lookup`, which a keychain can hold up for seconds, where no other
/// request waits for it. A runtime with one thread has no such place.
pub(super) fn off_async_threads<T>(lookup: impl FnOnce() -> T) -> T {
    use tokio::runtime::{Handle, RuntimeFlavor};
    match Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() == RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(lookup)
        }
        _ => lookup(),
    }
}

fn read(reference: &str, env: &EnvOverlay, folder: &Path) -> std::result::Result<SignInKey, NoKey> {
    let refused = |why: &str| NoKey::Refused(Reason::open(why));
    let text = match SecretRef::parse(reference) {
        SecretRef::Literal(_) => {
            return Err(refused(
                "is not an env:, file: or keychain: reference. The key itself does not belong in \
                 the config; if it is written there, make a new one.",
            ));
        }
        reference @ SecretRef::Env(_) => {
            let text = reference.resolve(FIELD, env);
            let why = "names an environment variable that cannot be used";
            WipedBytes::new(text.map_err(|e| as_refused(e, why))?.into_bytes())
        }
        SecretRef::File(path) => from_file(path, folder)?,
        SecretRef::Keychain(name) if !is_keychain_name(name) => {
            return Err(refused(
                "uses a keychain: reference whose name is not a valid keychain name (1-128 of \
                 A-Z, a-z, 0-9, '.', '_', '-').",
            ));
        }
        SecretRef::Keychain(name) => env.keychain().read(name).map_err(|e| {
            let why = e.reason();
            let told = match e {
                KeychainError::Missing | KeychainError::Locked | KeychainError::Timeout => {
                    why.as_str()
                }
                // The system's own words may name the entry.
                KeychainError::Unavailable(_) | KeychainError::Refused(_) => "it cannot be read",
            };
            NoKey::NotNow(Reason::hiding(
                format!("{FIELD} names keychain entry '{name}': {why}"),
                &format!("names a keychain entry that cannot be had: {told}"),
            ))
        })?,
    };
    let text = text.expose_bytes().trim_ascii_end();
    let key = WipedBytes::new(STANDARD.decode(text).unwrap_or_default());
    SignInKey::from_wiped(key).ok_or_else(|| {
        refused(
            "does not lead to 32 bytes in base64. `openssl rand -base64 32` makes such a key; \
             the value found is not shown.",
        )
    })
}

fn from_file(path: &Path, folder: &Path) -> std::result::Result<WipedBytes, NoKey> {
    let shown = path.display();
    if path.is_absolute() && canonical_or_parent(path).starts_with(canonical_or_parent(folder)) {
        return Err(NoKey::Refused(Reason::hiding(
            format!(
                "{FIELD} names file:{shown}, which is inside the folder of the saved sign-ins. \
                 Whoever copies that folder would have the key too: keep it somewhere else."
            ),
            "names a file inside the folder of the saved sign-ins, where the key may not be",
        )));
    }
    let gone = |e: std::io::Error| e.kind() == std::io::ErrorKind::NotFound;
    match read_file_ref(FIELD, path) {
        Ok(text) => Ok(WipedBytes::new(text.into_bytes())),
        Err(_) if path.is_absolute() && std::fs::metadata(path).is_err_and(gone) => {
            Err(NoKey::NotNow(Reason::hiding(
                format!("{FIELD} names file:{shown}, which is not there"),
                "names a file that is not there",
            )))
        }
        Err(e) => Err(as_refused(e, "names a file that cannot be used")),
    }
}

/// `e` in full for the operator, and `why` for everyone else.
fn as_refused(e: Error, why: &str) -> NoKey {
    let full = match e {
        Error::ConfigValidation(full) => full,
        other => other.to_string(),
    };
    NoKey::Refused(Reason::hiding(full, why))
}

#[cfg(tp5)]
#[cfg(test)]
#[path = "configured_key_tests.rs"]
mod tests;
