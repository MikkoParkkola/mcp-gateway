// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Durable record types of the events store and their private file I/O
//! (design §5): one JSON file per record, written owner-only through a temp
//! file, a rename and a directory sync.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Highest record version this build loads.
pub(crate) const MAX_LOADABLE_VERSION: u32 = 1;

/// One subscription. `Debug` redacts the secrets (`secret`,
/// `previous_secret`), the stored `id` and the `principal`: the id hashes the
/// stored principal (MIK-8697 §13).
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Subscription {
    pub v: u32,
    pub id: String,
    pub principal: String,
    /// The API key the principal presented, if any: every re-check
    /// resolves the key's expiry and backend scope from live config (I2).
    pub api_key: Option<ApiKeyRef>,
    /// How the subscriber's credential was presented, for the audit
    /// record's `who`. Absent on records written before it was kept.
    #[serde(default)]
    pub credential_kind: Option<crate::security::audit::CredentialKind>,
    /// The audit principal of that credential (a digest, never the secret).
    #[serde(default)]
    pub credential_principal: Option<String>,
    /// The caller key the read verdict judges this principal's frames under
    /// (MIN.2): formed when the subscription was made, only when the verdict
    /// is on. Absent on older records, whose deliveries count as
    /// unattributable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_key: Option<String>,
    /// What every attempt re-checks for a credential that is not an API key
    /// (design F9, MIK-7769). A bound kind without one is refused.
    #[serde(default)]
    pub binding: Option<LiveBinding>,
    /// An early record's bare key name, which binds no secret: such a
    /// subscription fails every re-check and is deleted. Never written.
    #[serde(default, rename = "api_key_name", skip_serializing)]
    pub legacy_api_key_name: Option<String>,
    pub url: String,
    pub name: String,
    pub arguments: Value,
    pub secret: String,
    pub previous_secret: Option<String>,
    pub previous_until: Option<DateTime<Utc>>,
    pub granted_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
    pub active: bool,
    pub failed_since: Option<DateTime<Utc>>,
    pub last_delivery_at: Option<DateTime<Utc>>,
    pub last_error: Option<String>,
    /// Bumped from the store-wide counter on every persisted change of this
    /// row (design r3 G3), by admit, `touch` and `persist_row` alike. Deletes
    /// key on `incarnation`, not on this.
    #[serde(default)]
    pub generation: u64,
    /// The generation this subscription was granted at, kept by every later
    /// write: a re-grant under the same id is a new incarnation, a status or
    /// hold write is not (design r3 G3). Never a timestamp, which two grants
    /// in one clock tick could share.
    #[serde(default)]
    pub incarnation: u64,
    /// The top-level payload fields its event carried when it was last
    /// committed: a restored route without one of them holds it (MIK-8076).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub payload_fields: Vec<String>,
    /// When the routes stopped offering or serving it (MIK-8057, MIK-8076);
    /// cleared when they serve it again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unoffered_since: Option<DateTime<Utc>>,
    /// The latest a held row lives: `unoffered_since` plus the maximum
    /// lease, whatever its refreshes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub held_until: Option<DateTime<Utc>>,
    /// A REST watch's sharing class, recorded at admission (MIK-8122): its
    /// poller, hold and resume follow the row, never a later catalogue read.
    /// `None` on other rows, and on a watch written before it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub watch_class: Option<WatchClass>,
    /// The identity a per-user backend observes this subscriber as, when
    /// `binding` does not already carry it, as stored: it is verified again
    /// only through [`StoredIdentity::verified`]. `Debug` leaves it out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_identity: Option<StoredIdentity>,
    /// The backend config the observation key was derived from (design B3):
    /// `None` on a shared backend and on rows written before it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub obs_basis: Option<super::observation::ObsBasis>,
}

/// Proof that an identity's fields came from a row this gateway stored. Its
/// field is private, so only this module can make one; it is minted only by
/// the two read-back methods below, which the events module alone can call.
pub(crate) struct ReadFromOwnStore {
    _sealed: (),
}

/// A subscriber's observed identity as a row stores it on disk: the fields of
/// the verified identity it was written from, in the same JSON shape, so rows
/// written before it load unchanged. Bytes are no verification, so it never
/// becomes a [`VerifiedIdentity`](crate::key_server::oidc::VerifiedIdentity)
/// except through the checked constructor.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct StoredIdentity {
    subject: String,
    email: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(default)]
    groups: Vec<String>,
    issuer: String,
}

impl StoredIdentity {
    /// The verified identity these fields name, through the checked
    /// constructor: `None` for one that names nobody (an empty or blank
    /// issuer or subject), which then observes as no one.
    ///
    /// What it vouches for, and no more: these fields arrived through a stored
    /// row. Code inside this module could still deserialize such a row from
    /// any text, so nothing here proves a verifier ever saw the values.
    pub(super) fn verified(&self) -> Option<crate::key_server::oidc::VerifiedIdentity> {
        crate::key_server::oidc::VerifiedIdentity::checked(
            crate::key_server::oidc::Provenance::OwnStore(ReadFromOwnStore { _sealed: () }),
            self.issuer.clone(),
            self.subject.clone(),
            self.email.clone(),
            self.name.clone(),
            self.groups.clone(),
        )
    }
}

impl From<&crate::key_server::oidc::VerifiedIdentity> for StoredIdentity {
    fn from(identity: &crate::key_server::oidc::VerifiedIdentity) -> Self {
        Self {
            subject: identity.subject().to_owned(),
            email: identity.email().to_owned(),
            name: identity.name().map(str::to_owned),
            groups: identity.groups().to_vec(),
            issuer: identity.issuer().to_owned(),
        }
    }
}

/// How a REST watch is polled: one shared poller for a credential-free
/// capability, or one per principal under that principal's key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum WatchClass {
    Free,
    Keyed,
}

/// The credential a caller presented, as events keep it: never the secret.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Credential {
    pub kind: crate::security::audit::CredentialKind,
    /// The audit principal: the validated credential's digest.
    pub principal: String,
    /// Set only for a configured API key: the one credential whose live
    /// scope the re-check can read.
    // ci-allow-secret-debug: a key's name and digest-derived principal, never the secret.
    pub api_key: Option<ApiKeyRef>,
    /// When the credential itself stops being valid, if it says.
    pub expires_at: Option<DateTime<Utc>>,
    /// What a delivery attempt re-checks for a credential that is not an
    /// API key.
    pub binding: Option<LiveBinding>,
}

// Not derived: the principal is the stored digest, and a static-bearer
// binding carries an unkeyed hash of the bearer (MIK-8697).
impl std::fmt::Debug for Credential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credential")
            .field("kind", &self.kind)
            .field("principal", &"<redacted>")
            .field("api_key", &self.api_key)
            .field("expires_at", &self.expires_at)
            .field("binding", &self.binding.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// The live fact a non-API-key credential is re-checked against before
/// every delivery attempt (design F9, MIK-7769). Never a secret: a
/// temporary token's `jti`, a verified identity, or a session handle's
/// digest.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum LiveBinding {
    /// A key-server temporary token, by its `jti`.
    KeyServerToken { jti: String },
    /// A delegated OIDC bearer: the identity the key-server policy reads.
    OidcBearer {
        issuer: String,
        subject: String,
        email: String,
        groups: Vec<String>,
        /// The bearer's `iat`: the running max token age still bounds it.
        #[serde(default)]
        issued_at: Option<u64>,
        /// The verifying provider's configuration digest at subscribe time.
        #[serde(default)]
        provider_sha256: Option<String>,
    },
    /// The static bearer of a row written before the full digest was kept:
    /// its principal (a 12-hex fingerprint) is the credential principal.
    StaticBearer,
    /// The static bearer, by the SHA-256 of the bearer itself (MIK-7889).
    StaticBearerSha256 { bearer_sha256: String },
    /// A dashboard session, by the SHA-256 of its handle.
    DashboardSession { session_sha256: String },
}

impl LiveBinding {
    /// The identity an OIDC bearer binding names, read back from the fields
    /// this gateway stored when it verified the bearer: `None` for any other
    /// binding, and for one that names nobody.
    ///
    /// The same limit as the stored identity's read-back: any crate code that
    /// can name this enum can fill an OIDC binding from plain strings and hand
    /// it in, so the token says where the fields came from, not who checked them.
    pub(super) fn oidc_identity(&self) -> Option<crate::key_server::oidc::VerifiedIdentity> {
        let Self::OidcBearer {
            issuer,
            subject,
            email,
            groups,
            ..
        } = self
        else {
            return None;
        };
        crate::key_server::oidc::VerifiedIdentity::checked(
            crate::key_server::oidc::Provenance::OwnStore(ReadFromOwnStore { _sealed: () }),
            issuer.clone(),
            subject.clone(),
            email.clone(),
            None,
            groups.clone(),
        )
    }

    /// The credential kind this binding re-checks.
    pub(crate) const fn kind(&self) -> crate::security::audit::CredentialKind {
        use crate::security::audit::CredentialKind as Kind;
        match self {
            Self::KeyServerToken { .. } => Kind::KeyServerToken,
            Self::OidcBearer { .. } => Kind::OidcBearer,
            Self::StaticBearer | Self::StaticBearerSha256 { .. } => Kind::StaticBearer,
            Self::DashboardSession { .. } => Kind::DashboardSession,
        }
    }
}

impl std::fmt::Debug for LiveBinding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The variant only: an email is personal data.
        f.write_str(match self {
            Self::KeyServerToken { .. } => "KeyServerToken",
            Self::OidcBearer { .. } => "OidcBearer",
            Self::StaticBearer | Self::StaticBearerSha256 { .. } => "StaticBearer",
            Self::DashboardSession { .. } => "DashboardSession",
        })
    }
}

impl Credential {
    /// Whether delivery may outlive this credential only up to a bound: every
    /// kind but an API key, whose expiry and grant every attempt re-reads.
    pub(crate) const fn bounded(&self) -> bool {
        !core::matches!(
            self.kind,
            crate::security::audit::CredentialKind::ApiKey
                | crate::security::audit::CredentialKind::None
        )
    }
}

/// An API key as a caller presented it: its configured name, the
/// principal derived from its secret's digest, and the fingerprint of the
/// digest the caller matched. A key replaced under the same name derives
/// another principal, so it no longer matches (I2); a rotation that keeps the
/// principal still ends whatever the old secret opened once that secret stops
/// being valid, because the fingerprint no longer matches a valid digest.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ApiKeyRef {
    pub name: String,
    pub principal: String,
    /// The fingerprint of the digest that authenticated the caller
    /// (`crate::gateway::auth::digest_tag_of`). Absent on rows stored before
    /// holders were bound to their secret: those are refused (fail closed),
    /// since nothing says which secret opened them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest_tag: Option<String>,
}

// Not derived: the principal is the key's stored digest (MIK-8697).
impl std::fmt::Debug for ApiKeyRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApiKeyRef")
            .field("name", &self.name)
            .field("principal", &"<redacted>")
            .field(
                "digest_tag",
                &self.digest_tag.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

impl std::fmt::Debug for Subscription {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Subscription")
            // The stored id hashes the stored principal (MIK-8697 §13).
            .field("id", &"<redacted>")
            // The owner names the credential's stored principal (MIK-8697).
            .field("principal", &"<redacted>")
            .field("name", &self.name)
            .field("secret", &"<redacted>")
            .field(
                "previous_secret",
                &self.previous_secret.as_ref().map(|_| "<redacted>"),
            )
            .field("expires_at", &self.expires_at)
            .field("active", &self.active)
            .finish_non_exhaustive()
    }
}

impl Subscription {
    /// The identity a per-user backend observes this row as: an OIDC
    /// bearer's own fields, so nothing is stored twice, or the stored one.
    pub(crate) fn observed_as(&self) -> Option<crate::key_server::oidc::VerifiedIdentity> {
        if let Some(binding @ LiveBinding::OidcBearer { .. }) = &self.binding {
            // Checked: a binding that names nobody observes as no one.
            return binding.oidc_identity();
        }
        self.observed_identity.as_ref()?.verified()
    }

    /// When the row stops being live: its expiry or the bound of its hold,
    /// whichever comes first; `None` when neither is set.
    pub(crate) fn effective_expiry(&self) -> Option<DateTime<Utc>> {
        match (self.expires_at, self.held_until) {
            (Some(at), Some(bound)) => Some(at.min(bound)),
            (at, bound) => at.or(bound),
        }
    }

    /// Live at `now`: not past its effective expiry.
    pub(crate) fn live(&self, now: DateTime<Utc>) -> bool {
        self.effective_expiry().is_none_or(|at| at > now)
    }

    /// The previous secret, while its rotation grace runs at the caller's
    /// reading `now`. A clock that cannot be read ends the grace: only the
    /// current secret signs (MIK-8202).
    pub(crate) fn previous_secret_at(
        &self,
        now: Result<DateTime<Utc>, crate::clock::ClockBeforeEpoch>,
    ) -> Option<&str> {
        let until = self.previous_until?;
        let now = now.ok()?;
        self.previous_secret.as_deref().filter(|_| until > now)
    }
}

/// The recorded opt-in of one `(principal, url)`. `Debug` shows the
/// callback host only: a path or query can carry a capability token.
#[derive(Clone, Serialize, Deserialize)]
#[allow(
    clippy::struct_field_names,
    reason = "verified_at is the persisted field name the design fixes"
)]
pub(crate) struct Verified {
    pub v: u32,
    pub principal: String,
    pub url: String,
    pub verified_at: DateTime<Utc>,
    /// When the pair's last subscription ended; `None` while one is live.
    pub last_subscription_ended_at: Option<DateTime<Utc>>,
}

impl std::fmt::Debug for Verified {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let host = url::Url::parse(&self.url)
            .ok()
            .and_then(|u| u.host_str().map(str::to_owned));
        f.debug_struct("Verified")
            .field("principal", &self.principal)
            .field("host", &host)
            .field("verified_at", &self.verified_at)
            .field(
                "last_subscription_ended_at",
                &self.last_subscription_ended_at,
            )
            .finish_non_exhaustive()
    }
}

/// The file name of a `(principal, url)` verification record.
pub(crate) fn verified_file(principal: &str, url: &str) -> String {
    let digest =
        crate::hashing::sha256_hex(&serde_json::to_vec(&[principal, url]).unwrap_or_default());
    std::format!("{digest}.json")
}

/// Create `dir` (and parents) owner-only. Unix: mkdir only creates; the
/// directory is then opened without following a link and its owner judged
/// through that handle before anything changes, so another account's
/// directory is refused with its mode untouched. Only this account's own is
/// made 0700, through the same handle.
pub(crate) fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::io::{Error, ErrorKind};
        use std::os::unix::fs::DirBuilderExt as _;

        use crate::held_dir::{HeldDir, Refused, repair_unreadable};
        let refusal = |why: Refused, shown: &dyn std::fmt::Display| match why {
            Refused::ForeignOwner => Error::new(
                ErrorKind::PermissionDenied,
                std::format!(
                    "{shown} belongs to another account; refusing to use it as a private directory"
                ),
            ),
            Refused::NotDir => Error::new(
                ErrorKind::PermissionDenied,
                std::format!("{shown} is not a directory (a link is not followed)"),
            ),
            Refused::Io(e) => e,
        };
        // A file already at the path falls through to the judge, which
        // refuses it as not a directory.
        match std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
        {
            Err(e) if e.kind() != ErrorKind::AlreadyExists => return Err(e),
            _ => {}
        }
        let shown = dir.display();
        let owner = crate::secret_store::expected_owner();
        let opened = match HeldDir::open_owned(dir, owner) {
            // Its owner cannot read it: repaired through a handle that needs
            // no read permission, where the platform has one.
            Err(Refused::Io(e)) if e.kind() == ErrorKind::PermissionDenied => {
                if !repair_unreadable(dir, owner, 0o700).map_err(|why| refusal(why, &shown))? {
                    return Err(Error::new(
                        ErrorKind::PermissionDenied,
                        std::format!("{shown} is not readable by its owner; chmod u+rwx it"),
                    ));
                }
                HeldDir::open_owned(dir, owner)
            }
            other => other,
        };
        let held = opened.map_err(|why| refusal(why, &shown))?.ok_or_else(|| {
            Error::new(
                ErrorKind::NotFound,
                std::format!("{shown} vanished as it was made"),
            )
        })?;
        held.set_mode(0o700)
    }
    #[cfg(windows)]
    {
        if let Some(parent) = dir.parent() {
            std::fs::create_dir_all(parent)?;
        }
        match crate::private_fs::create_dir_private(dir) {
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
            other => other,
        }
    }
}

/// Whether a store may read and write `dir` for this one call, asked anew
/// every time: any refusal or failure means memory only for the call.
/// `failing` (kept under the store's own lock) limits the warning to the
/// first of a run of them; it goes into `later`, for the store to log once
/// its lock is released. `lost` says what memory-only costs.
pub(crate) fn usable_dir(
    dir: &Path,
    failing: &mut bool,
    lost: &'static str,
    later: &mut Vec<Deferred>,
) -> bool {
    match create_private_dir(dir) {
        Ok(()) => {
            *failing = false;
            true
        }
        Err(error) => {
            if !std::mem::replace(failing, true) {
                later.push(Deferred {
                    what: "events: private directory not usable",
                    lost,
                    error,
                    path: dir.to_path_buf(),
                });
            }
            false
        }
    }
}

pub(crate) use super::deferred_warn::Deferred;

/// Where a write left its record.
#[derive(Debug)]
pub(crate) enum Placed {
    /// Renamed into place and the directory synced.
    Durable,
    /// Renamed into place, but the directory sync failed: the record is
    /// visible and may not survive a crash.
    NotSynced(std::io::Error),
}

impl Placed {
    /// `Err` unless the write is durable.
    pub(crate) fn durable(self) -> std::io::Result<()> {
        match self {
            Self::Durable => Ok(()),
            Self::NotSynced(error) => Err(error),
        }
    }
}

/// Write `value` to `dir/name` owner-only, through a temp file and a rename.
/// `Err` means the record was not put in place and the previous file, if
/// any, is untouched; past the rename the outcome is a [`Placed`].
// Not `config_persistence::write_atomic`: its phase-aware `Placed` outcome after the rename.
pub(crate) fn write_record<T: Serialize>(
    dir: &Path,
    name: &str,
    value: &T,
) -> std::io::Result<Placed> {
    let bytes = serde_json::to_vec_pretty(value).map_err(std::io::Error::other)?;
    #[allow(
        clippy::disallowed_methods,
        reason = "temp name: a record's temporary write name"
    )]
    let suffix = rand::random::<u64>();
    let temp = dir.join(std::format!(".{name}.{suffix}.tmp"));
    // The handle is closed before the rename: Windows refuses to move a file
    // that is still open under an exclusive share mode.
    let written = {
        let mut file = crate::config_persistence::create_new_private(&temp)?;
        file.write_all(&bytes).and_then(|()| file.sync_all())
    };
    let staged = written.and_then(|()| rename(&temp, &dir.join(name)));
    if staged.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    staged?;
    Ok(match sync_dir(dir) {
        Ok(()) => Placed::Durable,
        Err(error) => Placed::NotSynced(error),
    })
}

/// Remove `dir/name` and sync `dir`; `Err` unless the removal is durable.
pub(crate) fn remove_record_durable(dir: &Path, name: &str) -> std::io::Result<()> {
    match std::fs::remove_file(dir.join(name)) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => sync_dir(dir),
    }
}

/// Remove `dir/name`; a missing file is already removed.
pub(crate) fn remove_record(dir: &Path, name: &str) -> std::io::Result<()> {
    match std::fs::remove_file(dir.join(name)) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        // Unlinked: memory must follow, so a failed sync is logged, not
        // returned as though the record were still there.
        _ => {
            if let Err(error) = sync_dir(dir) {
                tracing::warn!(%error, dir = %dir.display(), "events store: directory sync failed after unlink");
            }
            Ok(())
        }
    }
}

/// Whether `path` names a committed record: a `*.json` file. A rewrite's
/// staged copy (`.{name}.{n}.tmp`, [`write_record`]) is not one.
fn is_record_file(path: &Path) -> bool {
    path.extension().and_then(|e| e.to_str()) == Some("json")
}

/// The committed record files in `dir`, test builds only, sorted. A rewrite
/// stages a hidden `.{name}.{n}.tmp` file beside its record until the rename
/// ([`write_record`]), so a raw listing reads a record twice while the worker
/// settles an attempt. The filter is the loader's own ([`is_record_file`]).
#[cfg(test)]
pub(crate) fn committed_records(dir: &Path) -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = std::fs::read_dir(dir).map_or_else(
        |_| Vec::new(),
        |entries| {
            entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| is_record_file(p))
                .collect()
        },
    );
    paths.sort();
    paths
}

/// Every `*.json` record in `dir` this build can load. A record of an
/// unreadable version or shape is skipped and logged, never deleted.
pub(crate) fn load_records<T: for<'de> Deserialize<'de>>(dir: &Path) -> Vec<(PathBuf, T)> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut records = Vec::new();
    for path in entries.flatten().map(|e| e.path()) {
        if !is_record_file(&path) {
            continue;
        }
        // Mode-checked on the handle it is read from: a subscription file
        // holds a secret, so a loosened or foreign-owned one is refused.
        let parsed =
            crate::config::read_checked_bytes(&path, crate::config::CheckedFile::EventsRecord)
                .ok()
                .and_then(|bytes| parse_record::<T>(&bytes));
        if let Some(record) = parsed {
            records.push((path, record));
        } else {
            // The directory only: a subscription file is named by its stored id
            // (MIK-8697 §13).
            tracing::warn!(dir = %dir.display(), "events store record skipped");
        }
    }
    records
}

/// One record's bytes as `T`, if its stored version is one this build loads
/// (1 up to `MAX_LOADABLE_VERSION`; none was ever written as 0).
fn parse_record<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> Option<T> {
    let value: Value = serde_json::from_slice(bytes).ok()?;
    let version = value.get("v")?.as_u64()?;
    if version == 0 || version > u64::from(MAX_LOADABLE_VERSION) {
        return None;
    }
    serde_json::from_value(value).ok()
}

/// [`load_records`] for a store that merges what it stored before it writes
/// again: a listing or read that fails for a passing reason is an error, so
/// a partial load is never taken for a whole one. A record refused for its
/// mode or owner, gone since the listing, or of a shape this build cannot
/// read is skipped and logged, as there.
pub(crate) fn load_records_strict<T: for<'de> Deserialize<'de>>(
    dir: &Path,
) -> std::io::Result<Vec<(PathBuf, T)>> {
    use std::io::ErrorKind;
    let mut records = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        if !is_record_file(&path) {
            continue;
        }
        let read =
            crate::config::read_checked_bytes(&path, crate::config::CheckedFile::EventsRecord);
        let record = match read {
            Ok(bytes) => parse_record::<T>(&bytes),
            Err(e)
                if e.kind() == ErrorKind::NotFound || e.kind() == ErrorKind::PermissionDenied =>
            {
                None
            }
            Err(e) => return Err(e),
        };
        if let Some(record) = record {
            records.push((path, record));
        } else {
            tracing::warn!(dir = %dir.display(), "events store record skipped");
        }
    }
    Ok(records)
}

pub(super) fn rename(from: &Path, to: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        crate::private_fs::replace(from, to)
    }
    #[cfg(not(windows))]
    {
        std::fs::rename(from, to)
    }
}

pub(crate) fn sync_dir(dir: &Path) -> std::io::Result<()> {
    sync_with(dir, || {
        #[cfg(windows)]
        let synced = crate::private_fs::sync_dir(dir);
        #[cfg(not(windows))]
        let synced = std::fs::File::open(dir).and_then(|f| f.sync_all());
        synced
    })
}

/// Runs `sync`, the sync of directory `dir` (by path or through a held
/// handle), behind the test-build fault seam: an armed failure for `dir`
/// fires before it, and a success is counted.
pub(crate) fn sync_with(
    dir: &Path,
    sync: impl FnOnce() -> std::io::Result<()>,
) -> std::io::Result<()> {
    #[cfg(test)]
    if sync_fault::take(dir) {
        return Err(std::io::Error::other("injected directory sync failure"));
    }
    let synced = sync();
    #[cfg(test)]
    if synced.is_ok() {
        sync_fault::count(dir);
    }
    #[cfg(not(test))]
    let _ = dir;
    synced
}

/// Test builds only: make the next directory syncs of one path fail, and count
/// the ones that succeed. Keyed by path, not thread: the RPC runs the store on a
/// blocking worker, where a thread-local armed on the test thread never fires.
#[cfg(test)]
pub(crate) mod sync_fault {
    use std::collections::HashMap;
    use std::path::{Path, PathBuf};
    use std::sync::{Mutex, PoisonError};

    /// Per directory: (failures still armed, successful syncs).
    static SLOTS: Mutex<Option<HashMap<PathBuf, (u32, u32)>>> = Mutex::new(None);

    fn with<T>(dir: &Path, f: impl FnOnce(&mut (u32, u32)) -> T) -> T {
        let mut slots = SLOTS.lock().unwrap_or_else(PoisonError::into_inner);
        f(slots
            .get_or_insert_with(HashMap::new)
            .entry(dir.to_path_buf())
            .or_default())
    }

    /// The next `n` syncs of `dir` fail.
    pub(crate) fn arm(dir: &Path, n: u32) {
        with(dir, |slot| slot.0 += n);
    }

    /// Failures armed on `dir` and not yet spent.
    pub(crate) fn armed(dir: &Path) -> u32 {
        with(dir, |slot| slot.0)
    }

    /// Successful syncs of `dir` so far.
    pub(crate) fn synced(dir: &Path) -> u32 {
        with(dir, |slot| slot.1)
    }

    pub(super) fn take(dir: &Path) -> bool {
        with(dir, |slot| {
            let armed = slot.0 > 0;
            slot.0 = slot.0.saturating_sub(1);
            armed
        })
    }

    pub(super) fn count(dir: &Path) {
        with(dir, |slot| slot.1 += 1);
    }
}

/// A stored identity is verified only through the checked constructor.
#[cfg(tp5)]
#[cfg(test)]
#[path = "stored_identity_pin_tests.rs"]
mod stored_identity_pin_tests;

/// Another account's private directory is refused before its mode is touched.
#[cfg(tp5)]
#[cfg(all(test, unix))]
#[path = "private_dir_owner_tests.rs"]
mod private_dir_owner_tests;
