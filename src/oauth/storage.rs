// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! OAuth Token Storage
//!
//! Persists OAuth tokens to disk for reuse across gateway restarts.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;
#[cfg(test)]
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tracing::{info, warn};

use crate::{Error, Result};

/// OAuth token information
#[derive(Clone, Serialize, Deserialize)]
pub struct TokenInfo {
    /// Access token
    pub access_token: String,

    /// Token type (usually "Bearer")
    #[serde(default = "default_token_type")]
    pub token_type: String,

    /// Refresh token (optional)
    #[serde(default)]
    pub refresh_token: Option<String>,

    /// Token expiration time (Unix timestamp)
    #[serde(default)]
    pub expires_at: Option<u64>,

    /// Granted scopes
    #[serde(default)]
    pub scope: Option<String>,

    /// OAuth token endpoint stored with the token for executor-level refresh.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_endpoint: Option<String>,

    /// OAuth `client_id` stored alongside the token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,

    /// OAuth `client_secret` stored alongside the token (optional; prefer Keychain).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,

    /// The `expires_in` of the answer that issued this token: its lifetime,
    /// from which an unset refresh buffer is derived (MIK-8044).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lifetime_secs: Option<u64>,
}

fn default_token_type() -> String {
    "Bearer".to_string()
}

/// What a credential's refreshes have shown, kept beside its token (MIK-8018).
///
/// Whether the server rotates refresh tokens has three answers: it rotates,
/// it keeps them, or no settled refresh has said yet. Two flags rather than an
/// enum keep the on-disk shape a sidecar from an earlier build already has:
/// its `rotates: false` meant "not seen to rotate", which reads here as "not
/// seen either way". Read them only through [`RefreshState::may_rotate`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RefreshState {
    /// A refresh answer once carried a refresh token different from the one
    /// sent: the server rotates, so a refresh token whose exchange had an
    /// unknown outcome may already be consumed.
    #[serde(default)]
    pub(crate) rotates: bool,
    /// A settled refresh answer kept the refresh token sent (or carried none):
    /// the server does not rotate, so a token whose exchange had an unknown
    /// outcome is still good (MIK-8145). Ignored once `rotates` is set.
    #[serde(default)]
    pub(crate) keeps: bool,
    /// SHA-256 (hex) of the refresh token an exchange was started with and has
    /// not settled; set before sending, cleared when the exchange settles. Left
    /// set by a process that died mid-exchange.
    #[serde(default)]
    pub(crate) in_flight: Option<String>,
    /// The last removal's random id: a sign-in begun under another is not saved.
    #[serde(default)]
    pub(crate) removed: Option<String>,
    /// The sidecar exists but could not be read: whatever marker it held is
    /// lost, so the stored token may be in flight (MIK-8091). Never written.
    #[serde(skip)]
    pub(crate) damaged: bool,
}

impl RefreshState {
    /// What an unreadable sidecar reads as: possibly holding a marker for the
    /// stored token, and not seen either way, which [`Self::may_rotate`]
    /// treats as rotating. Not `rotates`: a login that repairs the sidecar
    /// writes this state back, and the damage observed nothing about rotation,
    /// so a server that keeps its tokens is not branded rotating for good.
    fn unreadable() -> Self {
        Self {
            damaged: true,
            ..Self::default()
        }
    }

    /// Whether a refresh token whose exchange had an unknown outcome may have
    /// been consumed: unless a settled refresh showed the server keeps its
    /// tokens. A server not yet seen either way counts as rotating, so its
    /// first unsettled refresh is never sent again (MIK-8145).
    #[must_use]
    pub(crate) fn may_rotate(&self) -> bool {
        self.rotates || !self.keeps
    }
}

// Manual `Debug` that redacts the bearer/refresh secrets and the client
// secret. A derived `Debug` would print `access_token`, `refresh_token`, and
// `client_secret` verbatim into any trace or error context — a full compromise
// of the stored OAuth credential. Only non-secret metadata is shown; secret
// presence is surfaced as a redaction marker so diagnostics stay useful.
impl std::fmt::Debug for TokenInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let redact_opt = |v: &Option<String>| if v.is_some() { "<redacted>" } else { "None" };
        f.debug_struct("TokenInfo")
            .field("access_token", &"<redacted>")
            .field("token_type", &self.token_type)
            .field("refresh_token", &redact_opt(&self.refresh_token))
            .field("expires_at", &self.expires_at)
            .field("scope", &self.scope)
            .field("token_endpoint", &self.token_endpoint)
            .field("client_id", &self.client_id)
            .field("client_secret", &redact_opt(&self.client_secret))
            .field("lifetime_secs", &self.lifetime_secs)
            .finish()
    }
}

impl TokenInfo {
    /// [`Self::from_response_at`] on the test thread's clock, for tests that
    /// build a token without a request.
    #[cfg(test)]
    pub fn from_response(
        access_token: String,
        token_type: Option<String>,
        refresh_token: Option<String>,
        expires_in: Option<u64>,
        scope: Option<String>,
    ) -> Self {
        let now = crate::clock::unix_secs().expect("tests build tokens on a readable clock");
        Self::from_response_at(
            access_token,
            token_type,
            refresh_token,
            expires_in,
            scope,
            now,
        )
    }

    /// Create token info from an OAuth token response, its expiry dated from
    /// `now`: the one clock reading the request was checked against before it
    /// was sent, so a clock that cannot be read refuses the request rather
    /// than dating a token from the epoch (MIK-8202).
    pub fn from_response_at(
        access_token: String,
        token_type: Option<String>,
        refresh_token: Option<String>,
        expires_in: Option<u64>,
        scope: Option<String>,
        now: u64,
    ) -> Self {
        // MIK-8207: never wraps. An `expires_in` above the bound gives a token
        // that is already expired; the gateway's own callers refuse such an
        // answer before it gets here.
        let expires_at = expires_in
            .map(|secs| crate::duration_bound::expiry_from_expires_in(now, secs).unwrap_or(now));

        Self {
            access_token,
            token_type: token_type.unwrap_or_else(default_token_type),
            refresh_token,
            expires_at,
            scope,
            token_endpoint: None,
            client_id: None,
            client_secret: None,
            lifetime_secs: expires_in,
        }
    }

    /// Check if the token is expired (with 60 second buffer)
    #[must_use]
    pub fn is_expired(&self) -> bool {
        if let Some(expires_at) = self.expires_at {
            // Expired 60 seconds early, and on a clock that cannot be read
            // (before 1970) whatever the stamp: an access check fails closed,
            // so the caller refreshes or refuses.
            use crate::clock::{Validity, expired_by};
            expired_by(|now| {
                if now.saturating_add(60) >= expires_at {
                    Validity::Expired
                } else {
                    Validity::Live
                }
            }) == Validity::Expired
        } else {
            // No expiry = doesn't expire
            false
        }
    }

    /// Time until expiration
    #[must_use]
    pub fn time_until_expiry(&self) -> Option<Duration> {
        self.expires_at.and_then(|expires_at| {
            // None on a clock that cannot be read (MIK-8202).
            let now = crate::clock::unix_secs().ok()?;

            if expires_at > now {
                Some(Duration::from_secs(expires_at - now))
            } else {
                None
            }
        })
    }
}

/// Token storage for persisting OAuth tokens
pub struct TokenStorage {
    /// Base directory for token storage
    base_dir: PathBuf,
    /// Test-only: token loads and legacy-file checks served, as `(loads, exists)`.
    #[cfg(test)]
    pub(crate) io_counts: [std::sync::atomic::AtomicUsize; 2],
    /// Where the keys that seal sign-ins come from.
    keys: std::sync::Arc<dyn SignInKeys>,
    /// Test-only: made by [`Self::new`], so nothing is sealed, as before 4.0.
    #[cfg(test)]
    unencrypted: bool,
    /// Test-only: what runs at each [`Step`].
    #[cfg(test)]
    hook: parking_lot::Mutex<Option<sealed_file::Hook>>,
}

impl TokenStorage {
    /// A storage without a key, which saves unencrypted as earlier versions
    /// did. Test builds only: a gateway always says where its keys are.
    #[cfg(test)]
    pub fn new(base_dir: PathBuf) -> Result<Self> {
        let mut storage = Self::with_keys(base_dir, no_config_read())?;
        storage.unencrypted = true;
        Ok(storage)
    }

    /// The storage in `base_dir`, its sign-ins sealed with the keys of `keys`.
    ///
    /// # Errors
    ///
    /// Returns an error if the storage directory cannot be created.
    pub(crate) fn with_keys(
        base_dir: PathBuf,
        keys: std::sync::Arc<dyn SignInKeys>,
    ) -> Result<Self> {
        // Create directory if it doesn't exist
        if !base_dir.exists() {
            fs::create_dir_all(&base_dir)
                .map_err(|e| Error::OAuth(format!("Failed to create token storage dir: {e}")))?;
        }

        Ok(Self {
            base_dir,
            #[cfg(test)]
            io_counts: Default::default(),
            keys,
            #[cfg(test)]
            unencrypted: false,
            #[cfg(test)]
            hook: parking_lot::Mutex::default(),
        })
    }

    /// The same folder with another key source.
    ///
    /// # Errors
    ///
    /// Returns an error if the folder is gone and cannot be created.
    pub(crate) fn sealed_by(&self, keys: std::sync::Arc<dyn SignInKeys>) -> Result<Self> {
        Self::with_keys(self.base_dir.clone(), keys)
    }

    /// Whether a 3.x token file sits under the legacy key of this backend and
    /// resource. 4.0.0 does not read it, so a person must sign in again.
    pub(crate) fn legacy_token_exists(&self, backend_name: &str, resource_url: &str) -> bool {
        #[cfg(test)]
        self.io_counts[1].fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.token_path(backend_name, resource_url).exists()
    }

    /// Create token storage in the default location (~/.mcp-gateway/oauth)
    ///
    /// # Errors
    ///
    /// Returns an error if the home directory cannot be determined or the
    /// storage directory cannot be created.
    pub(crate) fn default_location(keys: std::sync::Arc<dyn SignInKeys>) -> Result<Self> {
        let folder = Self::default_folder()
            .ok_or_else(|| Error::OAuth("Cannot determine home directory".to_string()))?;

        Self::with_keys(folder, keys)
    }

    /// Where the sign-ins are kept; `None` without a home directory.
    pub(crate) fn default_folder() -> Option<PathBuf> {
        Some(
            crate::home_dir::home_dir()?
                .join(".mcp-gateway")
                .join("oauth"),
        )
    }

    /// Generate a storage key for a backend
    fn storage_key(backend_name: &str, resource_url: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(backend_name.as_bytes());
        hasher.update(b":");
        hasher.update(resource_url.as_bytes());
        let hash = hasher.finalize();
        hex::encode(&hash[..8])
    }

    /// Resolved token-file path. `pub(crate)` for the 3.x credential migration, which needs a path and not the naming scheme.
    pub(crate) fn token_path(&self, backend_name: &str, resource_url: &str) -> PathBuf {
        let key = Self::storage_key(backend_name, resource_url);
        self.base_dir.join(format!("{key}_tokens.json"))
    }

    /// The stored sign-in, for tests that need not tell why there is none.
    /// Product code asks [`Self::stored`].
    #[cfg(test)]
    pub fn load(&self, backend_name: &str, resource_url: &str) -> Option<TokenInfo> {
        self.stored(backend_name, resource_url).token()
    }

    /// Path to the refresh-state sidecar beside a credential's token file
    /// (MIK-8018). Separate from the token record so every token save, from a
    /// refresh or a login, carries the rotation observation forward untouched.
    pub(crate) fn refresh_state_path(&self, backend_name: &str, resource_url: &str) -> PathBuf {
        let key = Self::storage_key(backend_name, resource_url);
        self.base_dir.join(format!("{key}_refresh.json"))
    }

    /// The credential's refresh state; default when none was ever written.
    ///
    /// A sidecar that exists but cannot be read or parsed reads as "the server
    /// rotates" and as damaged (MIK-8018, MIK-8091): the stored refresh token
    /// is then retired rather than sent, since the lost sidecar may have
    /// marked it in flight. The retirement rewrites the file. An absent one
    /// reads as "not seen either way", which [`RefreshState::may_rotate`]
    /// treats as rotating (MIK-8145).
    #[must_use]
    pub(crate) fn load_refresh_state(
        &self,
        backend_name: &str,
        resource_url: &str,
    ) -> RefreshState {
        let path = self.refresh_state_path(backend_name, resource_url);
        let content = match fs::read_to_string(&path) {
            Ok(content) => content,
            // Absent only when no entry is there: a dangling link reads as
            // NotFound too, and is damage (MIK-8091).
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && !there(&path) => {
                return RefreshState::default();
            }
            Err(e) => {
                warn!(backend = %backend_name, error = %e, "Unreadable refresh state; assuming the server rotates");
                return RefreshState::unreadable();
            }
        };
        serde_json::from_str(&content).unwrap_or_else(|e| {
            warn!(backend = %backend_name, error = %e, "Corrupt refresh state; assuming the server rotates");
            RefreshState::unreadable()
        })
    }

    /// Replace the credential's refresh state, through a 0600 scratch file.
    ///
    /// # Errors
    ///
    /// Returns an error if the state cannot be serialized or written to disk.
    pub(crate) fn save_refresh_state(
        &self,
        backend_name: &str,
        resource_url: &str,
        state: &RefreshState,
    ) -> Result<()> {
        let path = self.refresh_state_path(backend_name, resource_url);
        let content = serde_json::to_string(state)
            .map_err(|e| Error::OAuth(format!("Failed to serialize refresh state: {e}")))?;
        crate::config_persistence::write_atomic(
            &path,
            content.as_bytes(),
            crate::config_persistence::FileMode::Private,
            crate::config_persistence::Symlink::Replace,
        )
        .map_err(|e| Error::OAuth(format!("Failed to write refresh state: {e}")))?;
        Ok(())
    }

    /// Get the file path for a backend's dynamically-registered client id.
    pub(crate) fn client_path(&self, backend_name: &str, resource_url: &str) -> PathBuf {
        let key = Self::storage_key(backend_name, resource_url);
        self.base_dir.join(format!("{key}_client.json"))
    }

    /// Path to the lock file guarding a save of a backend's `client_id`. Never
    /// renamed itself, so the lock survives the replacing of the file.
    fn client_lock_path(&self, backend_name: &str, resource_url: &str) -> PathBuf {
        let key = Self::storage_key(backend_name, resource_url);
        self.base_dir.join(format!(".{key}_client.lock"))
    }

    /// Load a previously-registered dynamic client id for a backend.
    ///
    /// Returns `None` if no client has been registered yet or the record is
    /// unreadable. Persisting this is what prevents a fresh Dynamic Client
    /// Registration (and its browser authorize tab) on every connection.
    #[must_use]
    pub fn load_client_id(&self, backend_name: &str, resource_url: &str) -> Option<String> {
        let path = self.client_path(backend_name, resource_url);
        if !path.exists() {
            return None;
        }
        match fs::read_to_string(&path) {
            Ok(content) => match serde_json::from_str::<String>(&content) {
                Ok(id) => Some(id),
                Err(e) => {
                    warn!(backend = %backend_name, error = %e, "Failed to parse stored client_id");
                    None
                }
            },
            Err(e) => {
                warn!(backend = %backend_name, error = %e, "Failed to read client_id file");
                None
            }
        }
    }

    /// Persist a dynamically-registered client id for a backend.
    ///
    /// Returns the id that is now authoritative on disk: the one passed in when
    /// this call won the first-registration race, and a pre-existing one when
    /// another gateway instance sharing this directory registered first.
    ///
    /// The whole save runs under an exclusive lock on a sidecar file: look, then
    /// write only when no readable id is there. So a second instance adopts the
    /// first one's id instead of clobbering it (last-write-wins would churn the
    /// id across instances, the very bug this persistence exists to prevent),
    /// and of two that meet a damaged file only one replaces it. No hard link
    /// is involved: some disks have none. A gateway older than this lock does
    /// not take it, so one running beside this one can still replace the id.
    ///
    /// # Errors
    ///
    /// Returns an error when the lock cannot be taken or the file cannot be
    /// written.
    pub fn save_client_id(
        &self,
        backend_name: &str,
        resource_url: &str,
        client_id: &str,
    ) -> Result<String> {
        let lock_path = self.client_lock_path(backend_name, resource_url);
        let held = crate::fs_lock::ExclusiveFileLock::acquire(&lock_path)
            .map_err(|e| save_error("client_id", &e))?;
        self.save_client_id_locked(backend_name, resource_url, client_id, &held)
    }

    /// [`save_client_id`](Self::save_client_id) for the async login
    /// path. The lock is polled, never blocked on, so the login's cancel
    /// (a restart, a stop) can end the wait, and `bound` ends a wait on a
    /// holder that never lets go. Either way the file is left as it was.
    ///
    /// # Errors
    ///
    /// As [`save_client_id`](Self::save_client_id), and when the lock is still
    /// held after `bound`.
    pub(crate) async fn save_client_id_polled(
        &self,
        backend_name: &str,
        resource_url: &str,
        client_id: &str,
        bound: Duration,
    ) -> Result<String> {
        let lock_path = self.client_lock_path(backend_name, resource_url);
        let held = lease(&lock_path, "client_id", bound).await?;
        self.save_client_id_locked(backend_name, resource_url, client_id, &held)
    }

    /// Adopt the readable id on disk, or write `client_id` there.
    fn save_client_id_locked(
        &self,
        backend_name: &str,
        resource_url: &str,
        client_id: &str,
        held: &crate::fs_lock::ExclusiveFileLock,
    ) -> Result<String> {
        if let Some(existing) = self.load_client_id(backend_name, resource_url) {
            info!(backend = %backend_name, "client_id already persisted by another instance; adopting it");
            return Ok(existing);
        }
        let path = self.client_path(backend_name, resource_url);
        write_locked(&path, client_id, held).map_err(|e| save_error("client_id", &e))?;
        info!(backend = %backend_name, "Saved registered OAuth client_id");
        Ok(client_id.to_string())
    }

    /// Delete a stored client id so the next connection re-registers.
    ///
    /// Called when the authorization server rejects the persisted id with
    /// `invalid_client` (e.g. the registration was revoked or garbage-collected
    /// server-side). Without this there is no in-product recovery from a stale
    /// registration short of manual file deletion.
    ///
    /// # Errors
    ///
    /// Returns an error if the file exists but cannot be deleted.
    pub fn delete_client_id(&self, backend_name: &str, resource_url: &str) -> Result<()> {
        let path = self.client_path(backend_name, resource_url);
        if path.exists() {
            fs::remove_file(&path)
                .map_err(|e| Error::OAuth(format!("Failed to delete client_id file: {e}")))?;
            info!(backend = %backend_name, "Deleted stored OAuth client_id");
        }
        Ok(())
    }
}

/// How often a save lock held by another process is tried again.
const SAVE_LOCK_POLL: Duration = Duration::from_millis(50);

/// The most a login waits for another process's save of the same file. A save
/// is a read, a write and a rename: milliseconds. A holder past this is stuck.
pub(crate) const SAVE_LOCK_BOUND: Duration = Duration::from_secs(30);

/// Take the lock guarding a save of `what`, waiting at most `bound`.
async fn lease(
    lock_path: &Path,
    what: &str,
    bound: Duration,
) -> Result<crate::fs_lock::ExclusiveFileLock> {
    let deadline = tokio::time::Instant::now() + bound;
    crate::fs_lock::ExclusiveFileLock::lease(lock_path, SAVE_LOCK_POLL, deadline)
        .await
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::TimedOut {
                Error::OAuth(format!(
                    "Failed to save the {what}: its lock {} is still held by another process \
                     after {bound:?}",
                    lock_path.display()
                ))
            } else {
                save_error(what, &e)
            }
        })
}

/// Put `value` at `path` in one step, so a reader sees all of it or none.
/// `_held` is the lock under which the caller saw that it may.
fn write_locked(
    path: &Path,
    value: &str,
    _held: &crate::fs_lock::ExclusiveFileLock,
) -> std::io::Result<()> {
    crate::config_persistence::write_atomic(
        path,
        &serde_json::to_vec(value)?,
        crate::config_persistence::FileMode::Private,
        crate::config_persistence::Symlink::Replace,
    )?;
    // The file is in place. Some disks cannot flush a directory, and failing
    // here would refuse a sign-in over a file that is there.
    if let Err(e) = crate::config_persistence::sync_dir_of(path) {
        warn!(path = %path.display(), error = %e, "Could not flush the directory of a saved file");
    }
    Ok(())
}

fn save_error(what: &str, e: &std::io::Error) -> Error {
    Error::OAuth(format!("Failed to save the {what}: {e}"))
}

mod configured_key;
mod issuer_record;
mod key_watch;
#[cfg(test)]
#[path = "storage/memory_keys_tests.rs"]
mod memory_keys;
mod sealed_file;
mod sign_in_report;
mod system_keys;
pub(crate) use configured_key::ConfiguredKey;
pub(crate) use key_watch::KeyWatch;
#[cfg(test)]
pub(crate) use memory_keys::MemoryKeys;
#[cfg(test)]
pub(crate) use sealed_file::Step;
pub(crate) use sealed_file::{
    KeyAnswer, SaveFor, Settled, SignInKey, SignInKeys, Stored, Took, Unreadable, WAYS_TO_A_KEY,
    plain_of, there,
};
pub(crate) use sign_in_report::saved_sign_ins_row;
pub(crate) use system_keys::{key_source_for, no_config_read};

#[cfg(tp5)]
#[cfg(test)]
mod tests;
