// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The key the gateway makes itself: each lies in the system's password store
//! under its own name, and a small file in the sign-in folder names the active
//! one.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};
use tracing::warn;

use super::configured_key::off_async_threads;
use super::{ConfiguredKey, KeyAnswer, SignInKey, SignInKeys, TokenStorage, there};
use crate::config::keychain::{self, KeychainError, KeychainRead};
use crate::config::{Config, EnvOverlay, SecretStoreChoice};
use crate::config_persistence::{FileMode, Symlink, sync_dir_of, write_atomic};
use crate::secret_store::{SecretStore, StoreError};
use crate::wiped_bytes::WipedBytes;

const ACTIVE_FILE: &str = "sign_in_key.json";

/// How long a new key waits for another process that uses the vault.
const VAULT_WAIT: Duration = Duration::from_secs(5);

pub(super) const NO_HOME: &str = "there is no home directory";
const NO_STORE: &str = "there is no password store on this system";
const NAME_UNUSABLE: &str = "the file that says which key is in use cannot be used; the gateway's \
     log and `mcp-gateway doctor` say why";
const STORE_UNUSABLE: &str = "the password store cannot be used for the key; the gateway's log and \
     `mcp-gateway doctor` say why";
const SET_TO_FILES: &str = "`secrets.store` is `files`, so no key is made in the password store";
const FILES_MOVES_NOTHING: &str = "The key is in the system's password store, and `secrets.store: \
     files` does not move it; `secrets.sign_in_key` with a new sign-in replaces it";

/// The two sides of the system's password store: what writes it, what reads it.
pub(crate) type OsStore = (Arc<dyn SecretStore + Send + Sync>, Arc<dyn KeychainRead>);

/// What `sign_in_key.json` holds. The id is no secret.
#[derive(Serialize, Deserialize)]
struct Active {
    key_id: String,
}

/// Keys in the system's password store.
pub(crate) struct SystemKeys {
    store: Arc<dyn SecretStore + Send + Sync>,
    reader: Arc<dyn KeychainRead>,
    folder: PathBuf,
    vault_lock: PathBuf,
    /// `false` with `secrets.store: files`: a key that is there stays in use,
    /// and none is made.
    makes_keys: bool,
    /// Every key this process has read, by its id. Locked during a lookup, so
    /// that others wait for its answer.
    held: parking_lot::Mutex<BTreeMap<String, Arc<SignInKey>>>,
    /// The last reason that was kept from a caller, in full, until a look finds
    /// the key.
    last_failure: parking_lot::Mutex<Option<String>>,
}

type Held = BTreeMap<String, Arc<SignInKey>>;

impl SystemKeys {
    pub(crate) fn new(
        store: Arc<dyn SecretStore + Send + Sync>,
        reader: Arc<dyn KeychainRead>,
        folder: PathBuf,
        vault_lock: PathBuf,
    ) -> Self {
        Self {
            store,
            reader,
            folder,
            vault_lock,
            makes_keys: true,
            held: parking_lot::Mutex::default(),
            last_failure: parking_lot::Mutex::default(),
        }
    }

    fn active_file(&self) -> PathBuf {
        self.folder.join(ACTIVE_FILE)
    }

    /// The id of the active key; `None` when no file names one. A caller of a
    /// tool may read the reason, so the path is only in the log.
    fn active_id(&self) -> Result<Option<String>, String> {
        active_id_in(&self.active_file()).map_err(|why| self.hide(&why, NAME_UNUSABLE))
    }

    /// Keep `full` for `doctor` and the log, and give what a caller may read.
    /// Asked at every use, so said once for each reason.
    fn hide(&self, full: &str, told: &str) -> String {
        let said = self.last_failure.lock().replace(full.to_owned());
        if said.as_deref() != Some(full) {
            warn!(why = %full, "The key that encrypts saved sign-ins cannot be had");
        }
        told.to_owned()
    }

    /// The key with this id, from memory or from the store.
    fn fetch(&self, held: &mut Held, id: &str) -> KeyAnswer {
        if let Some(key) = held.get(id) {
            return KeyAnswer::Ready(Arc::clone(key));
        }
        match self.reader.read(&entry(id)) {
            Ok(text) => match key_of(&text).filter(|key| key.id == id) {
                Some(key) => {
                    let key = Arc::new(key);
                    held.insert(id.to_owned(), Arc::clone(&key));
                    KeyAnswer::Ready(key)
                }
                None => self.away(&format!("the password store entry of key {id} is damaged")),
            },
            Err(KeychainError::Missing) => KeyAnswer::Lost,
            Err(e @ (KeychainError::Locked | KeychainError::Timeout)) => self.away(&e.reason()),
            // The system's own words may name the entry.
            Err(e @ (KeychainError::Unavailable(_) | KeychainError::Refused(_))) => {
                self.away(&self.hide(&e.reason(), STORE_UNUSABLE))
            }
        }
    }

    /// Not available, with what else the user can do after a switch to files.
    fn away(&self, why: &str) -> KeyAnswer {
        KeyAnswer::Unavailable(if self.makes_keys {
            why.to_owned()
        } else {
            format!("{why}. {FILES_MOVES_NOTHING}")
        })
    }

    /// The active key; `opened_by` stands in where no file names one.
    fn look_up(&self, opened_by: Option<&str>) -> KeyAnswer {
        let mut held = self.held.lock();
        let answer = match (self.active_id(), opened_by) {
            (Err(why), _) => self.away(&why),
            (Ok(Some(id)), _) => self.fetch(&mut held, &id),
            (Ok(None), Some(id)) => self.fetch(&mut held, id),
            (Ok(None), None) if !self.makes_keys => KeyAnswer::Unavailable(SET_TO_FILES.to_owned()),
            (Ok(None), None) => self.make(&mut held, None),
        };
        if matches!(answer, KeyAnswer::Ready(_)) {
            *self.last_failure.lock() = None;
        }
        answer
    }

    /// Make a key, unless another process has made one since: the file may
    /// name none, or only `lost`.
    fn make(&self, held: &mut Held, lost: Option<&str>) -> KeyAnswer {
        let deadline = Instant::now() + VAULT_WAIT;
        let subject = "the secret vault";
        let Ok(_vault) = crate::config_persistence::lock::lock_file_blocking(
            &self.vault_lock,
            subject,
            deadline,
        ) else {
            return self.away("the lock of the password store cannot be taken now");
        };
        match self.active_id() {
            Err(why) => return self.away(&why),
            Ok(Some(id)) if Some(id.as_str()) != lost => return self.fetch(held, &id),
            Ok(_) => {}
        }
        match self.create() {
            Ok(key) => {
                held.insert(key.id.clone(), Arc::clone(&key));
                KeyAnswer::Ready(key)
            }
            Err(why) => self.away(&why),
        }
    }

    /// Create a key, prove that the store kept it, and only then name it.
    fn create(&self) -> Result<Arc<SignInKey>, String> {
        let refused = |e: StoreError| match e {
            StoreError::TimedOut => plain_reason(e),
            // The system's own words, as in `fetch`.
            e => self.hide(&plain_reason(e), STORE_UNUSABLE),
        };
        self.store.probe().map_err(refused)?;
        let key = SignInKey::new(crate::random_secret::random_key());
        let name = entry(&key.id);
        let text = WipedBytes::new(STANDARD.encode(key.bytes.expose_bytes()).into_bytes());
        self.store
            .create(&name, text.expose_bytes())
            .map_err(refused)?;
        let kept = self.reader.read(&name).ok().and_then(|text| key_of(&text));
        if kept.is_none_or(|kept| kept.bytes.expose_bytes() != key.bytes.expose_bytes()) {
            return Err("the password store did not keep the new key".to_owned());
        }
        let path = self.active_file();
        let active = Active {
            key_id: key.id.clone(),
        };
        serde_json::to_vec(&active)
            .map_err(std::io::Error::from)
            .and_then(|text| write_atomic(&path, &text, FileMode::Private, Symlink::Replace))
            .map_err(|e| {
                let path = path.display();
                warn!(%path, error = %e, "The name of a new key cannot be written");
                NAME_UNUSABLE.to_owned()
            })?;
        // The key is used all the same: every encrypted file names its own.
        if let Err(e) = sync_dir_of(&path) {
            let path = path.display();
            warn!(%path, error = %e, "Could not flush the directory of a saved file");
        }
        Ok(Arc::new(key))
    }
}

impl SignInKeys for SystemKeys {
    fn active(&self) -> KeyAnswer {
        off_async_threads(|| self.look_up(None))
    }

    fn named(&self, id: &str) -> KeyAnswer {
        off_async_threads(|| self.fetch(&mut self.held.lock(), id))
    }

    fn for_file_of(&self, id: &str) -> KeyAnswer {
        off_async_threads(|| self.look_up(Some(id)))
    }

    #[cfg(feature = "webui")]
    fn replace_lost(&self) -> KeyAnswer {
        off_async_threads(|| {
            let mut held = self.held.lock();
            let Ok(Some(id)) = self.active_id() else {
                drop(held);
                return self.look_up(None);
            };
            match self.fetch(&mut held, &id) {
                KeyAnswer::Lost if self.makes_keys => self.make(&mut held, Some(&id)),
                answer => answer,
            }
        })
    }
}

/// The operator's key, and beside it the one the gateway made before.
struct ConfiguredFirst {
    own: ConfiguredKey,
    system: Option<SystemKeys>,
}

impl SignInKeys for ConfiguredFirst {
    fn active(&self) -> KeyAnswer {
        self.own.active()
    }

    fn named(&self, id: &str) -> KeyAnswer {
        let own = self.own.named(id);
        let Some(system) = self.system.as_ref() else {
            return own;
        };
        if matches!(own, KeyAnswer::Ready(_)) {
            return own;
        }
        match (own, system.named(id)) {
            (_, KeyAnswer::Ready(key)) => KeyAnswer::Ready(key),
            // Only where the gateway once made a key can this be one of its own.
            (KeyAnswer::Lost, KeyAnswer::Unavailable(why)) if there(&system.active_file()) => {
                KeyAnswer::Unavailable(why)
            }
            (own, _) => own,
        }
    }

    /// A renewal moves its file over to the operator's key. While that one is
    /// away, the key that opens the file goes on: a sign-in that works must
    /// not end over it.
    fn for_file_of(&self, id: &str) -> KeyAnswer {
        let own = self.own.active();
        if matches!(own, KeyAnswer::Ready(_)) {
            return own;
        }
        let opens = Some(self.named(id)).filter(|key| matches!(key, KeyAnswer::Ready(_)));
        opens.unwrap_or(own)
    }
}

/// No key, for a reason that does not change while the process runs.
struct NoKeys(&'static str);

impl SignInKeys for NoKeys {
    fn active(&self) -> KeyAnswer {
        KeyAnswer::Unavailable(self.0.to_owned())
    }

    fn named(&self, _id: &str) -> KeyAnswer {
        self.active()
    }
}

/// Where the keys come from. A configured key always wins.
pub(crate) fn key_source(
    configured: Option<ConfiguredKey>,
    choice: SecretStoreChoice,
    os: Option<OsStore>,
    folder: PathBuf,
    vault_lock: PathBuf,
) -> Arc<dyn SignInKeys> {
    let system = os.map(|(store, reader)| SystemKeys {
        makes_keys: choice != SecretStoreChoice::Files,
        ..SystemKeys::new(store, reader, folder, vault_lock)
    });
    match (configured, system) {
        (Some(own), system) => Arc::new(ConfiguredFirst { own, system }),
        (None, Some(system)) => Arc::new(system),
        (None, None) if choice == SecretStoreChoice::Files => Arc::new(NoKeys(SET_TO_FILES)),
        (None, None) => Arc::new(NoKeys(NO_STORE)),
    }
}

/// Where a gateway that runs with `config` has its keys and its sign-ins.
pub(super) struct Places {
    pub(super) configured: Option<ConfiguredKey>,
    pub(super) os: Option<OsStore>,
    pub(super) folder: PathBuf,
    pub(super) vault_lock: PathBuf,
}

/// The [`Places`] of `config`; `None` without a home directory.
pub(super) fn places_for(config: &Config, env: Arc<EnvOverlay>) -> Option<Places> {
    let folder = TokenStorage::default_folder()?;
    let home = crate::home_dir::home_dir()?;
    let configured = (config.secrets.sign_in_key.as_ref())
        .map(|reference| ConfiguredKey::new(reference, env, folder.clone()));
    Some(Places {
        configured,
        os: os_store(),
        folder,
        vault_lock: home.join(crate::secret_store::VAULT_LOCK_FILE),
    })
}

/// The key source of a gateway that runs with `config`.
pub(crate) fn key_source_for(config: &Config, env: Arc<EnvOverlay>) -> Arc<dyn SignInKeys> {
    match places_for(config, env) {
        Some(at) => key_source(
            at.configured,
            config.secrets.store,
            at.os,
            at.folder,
            at.vault_lock,
        ),
        None => Arc::new(NoKeys(NO_HOME)),
    }
}

/// Where the active key is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum KeyFrom {
    /// `secrets.sign_in_key` names it.
    Config,
    /// It is there, or the first use can make it there.
    PasswordStore,
    Nowhere,
}

/// What [`look_at_key`] saw. The id is no secret, and the problem holds none.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct KeySeen {
    pub(crate) from: KeyFrom,
    /// `None` when the key cannot be read, or was never needed.
    pub(crate) id: Option<String>,
    pub(crate) problem: Option<String>,
}

/// Look at the active key for `doctor`. [`SignInKeys::active`] makes a key
/// where there is none; this never does, and it writes nothing.
pub(super) fn look_at_key(
    configured: Option<&ConfiguredKey>,
    choice: SecretStoreChoice,
    os: Option<&OsStore>,
    folder: &Path,
) -> KeySeen {
    let seen = |from, id, problem| KeySeen { from, id, problem };
    if let Some(own) = configured {
        return match own.active() {
            KeyAnswer::Ready(key) => seen(KeyFrom::Config, Some(key.id.clone()), None),
            // In full: this is for the operator.
            answer => {
                let problem = own.last_failure().or_else(|| problem_of(answer));
                seen(KeyFrom::Config, None, problem)
            }
        };
    }
    match (active_id_in(&folder.join(ACTIVE_FILE)), os) {
        (Err(why), _) => seen(KeyFrom::PasswordStore, None, Some(why)),
        (Ok(Some(id)), Some((store, reader))) => {
            // Reads one entry by its name, so the vault's lock is never taken.
            let keys = SystemKeys {
                makes_keys: choice != SecretStoreChoice::Files,
                ..SystemKeys::new(
                    Arc::clone(store),
                    Arc::clone(reader),
                    folder.to_path_buf(),
                    PathBuf::new(),
                )
            };
            let answer = keys.named(&id);
            // In full: this is for the operator.
            let full = keys.last_failure.lock().take();
            let problem = problem_of(full.map_or(answer, |why| keys.away(&why)));
            seen(KeyFrom::PasswordStore, Some(id), problem)
        }
        (Ok(None), _) if choice == SecretStoreChoice::Files => {
            seen(KeyFrom::Nowhere, None, Some(SET_TO_FILES.to_owned()))
        }
        (Ok(None), Some((store, _))) => match store.probe() {
            Ok(()) => seen(KeyFrom::PasswordStore, None, None),
            Err(e) => seen(KeyFrom::Nowhere, None, Some(plain_reason(e))),
        },
        (Ok(id), None) => seen(KeyFrom::Nowhere, id, Some(NO_STORE.to_owned())),
    }
}

fn problem_of(answer: KeyAnswer) -> Option<String> {
    match answer {
        KeyAnswer::Ready(_) => None,
        KeyAnswer::Lost => Some("the key that encrypts sign-ins is gone".to_owned()),
        KeyAnswer::Unavailable(why) => Some(why),
    }
}

/// The id in the file at `path` that names the active key.
fn active_id_in(path: &Path) -> Result<Option<String>, String> {
    let text = match std::fs::read(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && !there(path) => return Ok(None),
        Err(e) => return Err(format!("{} cannot be read: {e}", path.display())),
    };
    match serde_json::from_slice::<Active>(&text) {
        Ok(active) if SignInKey::is_id(&active.key_id) => Ok(Some(active.key_id)),
        _ => Err(format!(
            "{} is damaged; delete it, and no saved sign-in is lost",
            path.display()
        )),
    }
}

/// The system's password store. A program under a test's home has none, so that
/// no test reads or writes the store of whoever runs it: only the
/// `linux-keychain` CI job gets this pair, in `scripts/ci/sign_in_keyring_row.sh`.
fn os_store() -> Option<OsStore> {
    #[cfg(debug_assertions)]
    if crate::home_dir::test_override().is_some() {
        return None;
    }
    Some((keychain::os_secret_store()?, keychain::os_keychain())).filter(|_| false)
}

/// The key source where no config was read.
pub(crate) fn no_config_read() -> Arc<dyn SignInKeys> {
    Arc::new(NoKeys(
        "the gateway's config was not read here, so there is no key; use the running gateway",
    ))
}

fn entry(id: &str) -> String {
    format!("mcp-gateway.sign-in-key.{id}")
}

fn key_of(text: &WipedBytes) -> Option<SignInKey> {
    let bytes = STANDARD.decode(text.expose_bytes().trim_ascii_end()).ok()?;
    SignInKey::from_wiped(WipedBytes::new(bytes))
}

/// The reason without the advice for other secrets, which does not help here.
fn plain_reason(error: StoreError) -> String {
    match error {
        StoreError::Unavailable(why) => why,
        StoreError::TimedOut => "the password store did not answer in time".to_owned(),
        other => other.reason(),
    }
}

#[cfg(tp5)]
#[cfg(test)]
#[path = "system_keys_tests.rs"]
mod tests;
