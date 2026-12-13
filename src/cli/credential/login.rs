// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A login that a crash at any step leaves whole or as it was: the next login
//! finds the complete new profile with exactly the key it names, or the
//! profile from before the login. Nothing is ever deleted that this protocol
//! cannot prove it created for this profile; anything it cannot prove stays
//! and is reported. A leftover is acceptable, a wrong delete is not.
//!
//! Every login picks a fresh entry name with 128 random bits, never reused, so
//! a late call from an earlier login can only touch that login's own entry.
//! Every login and recovery of a profile holds that profile's lock from before
//! its intent is written until after it is cleared. The order: intent, key,
//! `created` mark, profile (activation), previous key deleted, scratch removed,
//! intent cleared. A previous key whose delete fails is left, the intent kept:
//! the login has succeeded, and the next login or logout deletes it.
//!
//! A keychain create that is not proven (it timed out, or the process died
//! before its `created` mark) may still land: its entry, recorded before the
//! create, becomes a sweep record, and [`sweep`] deletes the item whenever it
//! finds it, warns from 24 hours and gives up with a final warning at 30
//! days. An ownership check that cannot decide keeps the intent (and the
//! scratch) until a later run decides it.

use std::path::Path;
use std::time::{Duration, Instant, SystemTime};

use super::{
    Backend, CredentialError, MAX_BYTES, Profile, delete_secret, files, read_profile, read_secret,
    write_profile, write_secret,
};
use crate::fs_lock::ExclusiveFileLock;
use crate::secret_store::{StoreError, StoreKind};

/// The points a login or a recovery passes, in order; a row stops a call at
/// one to stand for a crash there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Step {
    Locked,
    Intended,
    ScratchWritten,
    SecretWritten,
    Marked,
    Activated,
    /// The previous entry is deleted, after activation.
    PreviousDeleted,
    ScratchRemoved,
    Cleared,
    RecoveryDeletedEntry,
    SweepRecorded,
    SweepDeleted,
    EntryDeleted,
    ProfileDeleted,
}

/// What one sweep did with one record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Swept {
    /// The item was there: deleted, and the record dropped.
    Deleted,
    /// Absent, under 24 hours old: the record is kept.
    Kept,
    /// Absent, 24 hours to 30 days old: warned, the record kept.
    Aging,
    /// Absent at 30 days or more: a final warning, the record dropped.
    Expired,
    /// The probe or the delete did not answer: the record is kept.
    Undecided,
}

/// From this age an absent item is warned about each sweep.
const WARN_AFTER: Duration = Duration::from_secs(24 * 3600);

/// At this age an absent item's record is dropped after a final warning.
const DROP_AFTER: Duration = Duration::from_secs(30 * 24 * 3600);

/// A keychain create that may still land: its entry, and when the record was
/// made (seconds since the Unix epoch, wall clock).
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SweepRecord {
    entry: String,
    started_at: u64,
}

/// How often a login waiting for a lock tries again.
const POLL: Duration = Duration::from_millis(25);

/// The longest profile name: a keychain entry `<id>.<name>.<r>` (two 32-hex
/// parts and two dots) must stay within the store's 200-byte name rule.
pub(crate) const MAX_PROFILE_NAME: usize = 200 - 32 - 1 - 32 - 1;

/// A login in flight, as its intent file holds it: the new profile, the
/// entry the profile named before it (deleted once the new profile is live),
/// and whether the key's create returned Ok (`created`), the only proof a
/// keychain rollback deletes on.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Intent {
    origin: String,
    entry: String,
    backend: String,
    previous: Option<String>,
    created: bool,
}

/// The store id record: which root first used the keychain, so a copied root
/// (another path) never acts on the original's entries.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct StoreId {
    id: String,
    root: String,
}

/// 128 random bits from the OS source, as 32 lowercase hex characters.
fn random_hex() -> Result<String, CredentialError> {
    use ring::rand::SecureRandom as _;
    let mut bytes = [0_u8; 16];
    #[allow(clippy::disallowed_methods, reason = "id: a login's entry name")]
    ring::rand::SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| CredentialError::Failed("no OS randomness".to_owned()))?;
    Ok(hex::encode(bytes))
}

fn is_hex32(part: &str) -> bool {
    part.len() == 32
        && part
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// What a login did with the key the profile named before it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PreviousKey {
    /// The profile named no key before this login.
    None,
    /// The previous key's entry is deleted.
    Removed,
    /// The previous key's entry could not be deleted; the intent is kept and
    /// the next login or logout deletes it.
    Left,
}

/// Saves `secret` under a fresh entry of profile `name` at `origin` and makes
/// that profile the live one, all or nothing across a crash; returns the
/// profile. Waits for the profile's lock until `deadline`, then fails `Busy`
/// with nothing written. A leftover intent is recovered first; one recovery
/// cannot decide stops the login before it writes.
pub(crate) fn login(
    root: &Path,
    backend: Backend<'_>,
    name: &str,
    origin: &str,
    secret: &[u8],
    deadline: Instant,
) -> Result<(Profile, PreviousKey), CredentialError> {
    same_root(root, backend)?;
    if name.len() > MAX_PROFILE_NAME {
        return Err(CredentialError::NameTooLong {
            limit: MAX_PROFILE_NAME,
            got: name.len(),
        });
    }
    let (lock_path, _pin) = files::lock_path(root, name)?;
    let lock = take(&lock_path, deadline)?;
    reached(Step::Locked)?;
    recover(root, backend, name, &lock)?;
    let previous = match read_profile(root, name)? {
        Some(live) if live.backend != kind(backend) => {
            return Err(CredentialError::Refused(
                "the live profile names another store",
            ));
        }
        live => live.map(|live| live.entry),
    };
    let entry = match backend {
        Backend::Keychain { .. } => {
            format!("{}.{name}.{}", store_id(root, deadline)?, random_hex()?)
        }
        Backend::Files { .. } => format!("{name}.{}", random_hex()?),
    };
    files::check_name(&entry)?;
    let mut intent = Intent {
        origin: origin.to_owned(),
        entry,
        backend: kind(backend).as_str().to_owned(),
        previous,
        created: true,
    };
    // Bound the marked form, so the rewrite below always fits too.
    encode(&intent)?;
    intent.created = false;
    write_intent(root, name, &intent)?;
    reached(Step::Intended)?;
    match stage(backend, &intent.entry, secret) {
        // A scratch already at the name is not this login's: nothing of this
        // login was written, so only the intent goes, and nothing is deleted.
        Err(CredentialError::Store(StoreError::Exists)) => {
            files::clear_intent(root, name)?;
            return Err(CredentialError::Store(StoreError::Exists));
        }
        Err(error) => {
            undo(root, backend, name, &intent)?;
            return Err(error);
        }
        Ok(()) => {}
    }
    if let Backend::Files { .. } = backend {
        reached(Step::ScratchWritten)?;
    }
    if let Err(error) = publish(backend, &intent.entry, secret) {
        if let (Backend::Keychain { .. }, CredentialError::Store(StoreError::Exists)) =
            (backend, &error)
        {
            // An item already at a fresh 128-bit name was not placed by this
            // create: not ours, so it is never queued for a sweep. Only the
            // intent goes, and nothing is deleted.
            tracing::warn!(
                entry = intent.entry.as_str(),
                "an item already holds the chosen keychain name; it is kept"
            );
            files::clear_intent(root, name)?;
            return Err(error);
        }
        // Undone under the same rules as a crash; an undo that cannot decide
        // keeps the intent and reports that instead.
        undo(root, backend, name, &intent)?;
        return Err(error);
    }
    reached(Step::SecretWritten)?;
    intent.created = true;
    write_intent(root, name, &intent)?;
    reached(Step::Marked)?;
    let profile = Profile {
        origin: intent.origin.clone(),
        entry: intent.entry.clone(),
        backend: kind(backend),
    };
    write_profile(root, name, &profile)?;
    reached(Step::Activated)?;
    // The profile now names the new key, so the previous one may go: deleted
    // before this point, a stop would leave a profile without its key.
    let previous = match retire_previous(root, backend, name, &intent)? {
        Retired::DeleteFailed(error) => {
            // The login has succeeded: the profile names a working key. The
            // intent stays, so the next login or logout deletes the old key.
            tracing::warn!(
                ?error,
                "the previous key could not be deleted; kept for the next login or logout"
            );
            return Ok((profile, PreviousKey::Left));
        }
        Retired::Removed => PreviousKey::Removed,
        Retired::Skipped => PreviousKey::None,
    };
    finish(root, backend, name, &intent)?;
    reached(Step::Cleared)?;
    Ok((profile, previous))
}

/// What deleting the previous entry came to.
enum Retired {
    /// No previous entry, or one that is not this root's to delete.
    Skipped,
    /// Deleted, or already absent.
    Removed,
    /// The store refused or did not answer; nothing is known to be deleted.
    DeleteFailed(CredentialError),
}

/// Deletes the entry `intent` records as the profile's previous one. Called
/// only once the profile names the intent's entry. An entry outside this root's
/// namespace for `name` (`<name>.` and 32 hex characters on files; the root's
/// store id first on the keychain) is never deleted: a profile restored from
/// elsewhere may name an entry another profile still uses.
fn retire_previous(
    root: &Path,
    backend: Backend<'_>,
    name: &str,
    intent: &Intent,
) -> Result<Retired, CredentialError> {
    let Some(previous) = intent.previous.as_deref().filter(|p| *p != intent.entry) else {
        return Ok(Retired::Skipped);
    };
    let owned = match backend {
        Backend::Keychain { .. } => ours_on_keychain(root, name, previous),
        Backend::Files { .. } => Ok(in_namespace(&format!("{name}."), previous)),
    };
    match owned {
        Ok(true) => {}
        Ok(false) => {
            // The value is not logged: a restored profile's field is not ours to echo.
            tracing::warn!(
                "the previous key is not in this profile's key space; it is left alone"
            );
            return Ok(Retired::Skipped);
        }
        // The login has already succeeded, so an ownership check that cannot
        // decide is a delete that did not happen: kept for the next run.
        Err(error) => return Ok(Retired::DeleteFailed(error)),
    }
    if let Err(error) = delete_secret(backend, previous) {
        return Ok(Retired::DeleteFailed(error));
    }
    reached(Step::PreviousDeleted)?;
    Ok(Retired::Removed)
}

/// The store a login of profile `name` saves to: the one a live profile or a
/// leftover intent already names (so a stopped first login is finished in the
/// store it started in), else the keychain when it answers, else files. A
/// keychain choice with no `keychain` is unavailable, never a reason to fall
/// back to files.
pub(crate) fn select_backend<'a>(
    root: &'a Path,
    name: &str,
    keychain: Option<Backend<'a>>,
) -> Result<Backend<'a>, CredentialError> {
    let pinned = match read_profile(root, name)? {
        Some(profile) => Some(profile.backend),
        None => intent_kind(root, name)?,
    };
    let os = match keychain {
        Some(Backend::Keychain { store, .. }) => Some(store),
        _ => None,
    };
    let resolved = super::resolve_backend(crate::config::SecretStoreChoice::Auto, pinned, os)
        .map_err(CredentialError::Store)?;
    match (resolved.kind, keychain) {
        (StoreKind::Keychain, Some(chain)) => Ok(chain),
        (StoreKind::Keychain, None) => Err(CredentialError::Store(StoreError::Unavailable(
            "no keychain is available to save the key in".to_owned(),
        ))),
        (StoreKind::Files, _) => Ok(Backend::Files { root }),
    }
}

/// The lock at `path`, waited for until `deadline`, then `Busy`.
pub(super) fn take(path: &Path, deadline: Instant) -> Result<ExclusiveFileLock, CredentialError> {
    ExclusiveFileLock::acquire_until(path, POLL, deadline).map_err(|e| {
        if e.kind() == std::io::ErrorKind::TimedOut {
            CredentialError::Store(StoreError::Busy)
        } else {
            CredentialError::Failed(format!("take the login lock: {e}"))
        }
    })
}

/// On files, writes `secret` to `entry`'s scratch, a new owner-only file; one
/// already there is `Exists`. The keychain has no scratch.
fn stage(backend: Backend<'_>, entry: &str, secret: &[u8]) -> Result<(), CredentialError> {
    let Backend::Files { root } = backend else {
        return Ok(());
    };
    if secret.is_empty() {
        return Err(CredentialError::Store(StoreError::Empty));
    }
    super::fits(secret, MAX_BYTES, StoreKind::Files)?;
    files::write_scratch(root, entry, secret)
}

/// Creates `entry`, never replacing: the keychain's create, or on files the
/// staged scratch hard-linked to the entry.
fn publish(backend: Backend<'_>, entry: &str, secret: &[u8]) -> Result<(), CredentialError> {
    match backend {
        Backend::Keychain { .. } => write_secret(backend, entry, secret),
        Backend::Files { root } => files::link_scratch(root, entry),
    }
}

/// Finishes or undoes a login that died under the lock; `_held` is the
/// profile's lock, which the caller holds. No intent: nothing to do. The
/// profile names the intent's entry (activated): the activation is synced and
/// the intent cleaned up. Otherwise the new entry is undone, and the old
/// profile and its key stay. Refused, keeping the intent, when it names
/// another store or another root; an ownership check that cannot decide keeps
/// it too, so running this again after any failure is safe.
pub(crate) fn recover(
    root: &Path,
    backend: Backend<'_>,
    name: &str,
    _held: &ExclusiveFileLock,
) -> Result<(), CredentialError> {
    same_root(root, backend)?;
    let Some(bytes) = files::read_intent(root, name)? else {
        return Ok(());
    };
    let intent: Intent = serde_json::from_slice(&bytes)
        .map_err(|_| CredentialError::Refused("not a login intent"))?;
    if intent.backend != kind(backend).as_str() {
        return Err(CredentialError::Refused(
            "the login intent names another store",
        ));
    }
    if read_profile(root, name)?.is_some_and(|live| live.entry == intent.entry) {
        files::sync_profiles(root, name)?;
        // Activated: the previous key goes now, as the login would have done.
        // A delete that fails keeps the intent, so the next run tries again.
        if let Retired::DeleteFailed(error) = retire_previous(root, backend, name, &intent)? {
            return Err(error);
        }
        finish(root, backend, name, &intent)
    } else {
        undo(root, backend, name, &intent)
    }
}

/// The store a leftover login intent for `name` names; `None` with no intent.
pub(super) fn intent_kind(root: &Path, name: &str) -> Result<Option<StoreKind>, CredentialError> {
    let Some(bytes) = files::read_intent(root, name)? else {
        return Ok(None);
    };
    let intent: Intent = serde_json::from_slice(&bytes)
        .map_err(|_| CredentialError::Refused("not a login intent"))?;
    match intent.backend.as_str() {
        "keychain" => Ok(Some(StoreKind::Keychain)),
        "files" => Ok(Some(StoreKind::Files)),
        _ => Err(CredentialError::Refused("not a login intent")),
    }
}

/// Rolls back the intent's entry, deleting it only with proof this login
/// created it: on the keychain the `created` mark and the entry in this
/// root's namespace for `name`; on files the entry being the very file of its
/// scratch. An unmarked keychain entry becomes a sweep record instead; any
/// other entry without proof stays and is reported. Then [`finish`].
fn undo(
    root: &Path,
    backend: Backend<'_>,
    name: &str,
    intent: &Intent,
) -> Result<(), CredentialError> {
    let entry = intent.entry.as_str();
    if let (Backend::Keychain { .. }, false) = (backend, intent.created) {
        // An unmarked keychain create may still land: its entry, recorded
        // before the create, goes to a sweep record, made durable before the
        // intent is cleared. One already there (a crash after writing it)
        // keeps its age.
        if files::read_sweep(root, entry)?.is_none() {
            write_sweep_record(root, entry)?;
        }
        // A visible record may come from a write that stopped after its
        // rename and before its folder sync; the sync runs here either way,
        // so the intent is cleared only once the record is durable.
        files::sync_sweeps(root, entry)?;
        reached(Step::SweepRecorded)?;
        return finish(root, backend, name, intent);
    }
    let proven = match backend {
        Backend::Keychain { .. } => intent.created && ours_on_keychain(root, name, entry)?,
        Backend::Files { root: keys } => files::take_back(keys, entry)? == files::TakeBack::Removed,
    };
    if proven {
        if let Backend::Keychain { .. } = backend {
            delete_secret(backend, entry)?;
        }
        reached(Step::RecoveryDeletedEntry)?;
    } else if read_secret(backend, entry).is_ok() {
        tracing::warn!(
            entry,
            "a login's entry no profile names is kept, listed for cleanup"
        );
    }
    finish(root, backend, name, intent)
}

/// The cleanup order: the scratch first, the intent last, so a crash between
/// them leaves an intent whose cleanup simply runs again.
fn finish(
    root: &Path,
    backend: Backend<'_>,
    name: &str,
    intent: &Intent,
) -> Result<(), CredentialError> {
    if let Backend::Files { root: keys } = backend {
        files::remove_scratch(keys, &intent.entry)?;
        reached(Step::ScratchRemoved)?;
    }
    files::clear_intent(root, name)
}

fn write_sweep_record(root: &Path, entry: &str) -> Result<(), CredentialError> {
    // A clock before 1970 fails the write, which keeps the intent: a record
    // must never look older than it is.
    let started_at = crate::clock::unix_secs()
        .map_err(|_| CredentialError::Failed("the wall clock reads before 1970".to_owned()))?;
    let record = SweepRecord {
        entry: entry.to_owned(),
        started_at,
    };
    let bytes = serde_json::to_vec(&record)
        .map_err(|e| CredentialError::Failed(format!("encode the sweep record: {e}")))?;
    files::write_sweep(root, entry, &bytes)
}

/// When the record for `entry` was made; a record that cannot be read as one,
/// or whose time does not fit the clock, is refused (never a panic).
fn started_at(root: &Path, entry: &str) -> Result<SystemTime, CredentialError> {
    let bytes = files::read_sweep(root, entry)?.ok_or(CredentialError::Missing)?;
    let record: SweepRecord = serde_json::from_slice(&bytes)
        .map_err(|_| CredentialError::Refused("not a sweep record"))?;
    if record.entry != entry {
        return Err(CredentialError::Refused("not a sweep record"));
    }
    SystemTime::UNIX_EPOCH
        .checked_add(Duration::from_secs(record.started_at))
        .ok_or(CredentialError::Refused(
            "a sweep record's time is out of range",
        ))
}

/// Sweeps profile `name`'s records of keychain creates that may still land.
/// Under the profile's lock it only snapshots the records (one naming the
/// live profile's entry is never acted on: the sweep tries to remove it and,
/// on any removal error, warns and skips it); it then releases the
/// lock and probes each entry, so no keychain call runs on a login's path or
/// under the lock: a present item is deleted (its recorded 128-bit name is
/// the proof), an absent one is kept, warned about from 24 hours, and dropped
/// after a final warning at 30 days of wall-clock age (a negative age counts
/// as none). An unanswered probe or delete keeps the record. The lock is
/// retaken briefly to drop the finished records. `now` is the wall clock.
pub(crate) fn sweep(
    root: &Path,
    backend: Backend<'_>,
    name: &str,
    now: SystemTime,
    deadline: Instant,
) -> Result<Vec<(String, Swept)>, CredentialError> {
    let Backend::Keychain { store, .. } = backend else {
        return Ok(Vec::new());
    };
    let due = {
        let (lock_path, _pin) = files::lock_path(root, name)?;
        let _held = take(&lock_path, deadline)?;
        let Some(id) = read_store_id(root)? else {
            return Ok(Vec::new());
        };
        let live = read_profile(root, name)?.map(|profile| profile.entry);
        let prefix = format!("{id}.{name}.");
        let mut due = Vec::new();
        for entry in files::list_sweeps(root, &prefix)? {
            if !in_namespace(&prefix, &entry) {
                continue;
            }
            if live.as_deref() == Some(entry.as_str()) {
                // A record for the live entry is dropped, never acted on; one
                // that cannot be removed is named and skipped, and the rest
                // are still swept.
                if let Err(error) = files::remove_sweep(root, &entry) {
                    tracing::warn!(
                        entry = entry.as_str(),
                        ?error,
                        "a sweep record for the live entry cannot be removed; it is skipped"
                    );
                }
                continue;
            }
            // One unreadable record is skipped, named, and kept; the rest
            // are still swept.
            match started_at(root, &entry) {
                Ok(started) => due.push((entry, started)),
                Err(error) => tracing::warn!(
                    entry = entry.as_str(),
                    ?error,
                    "a sweep record cannot be read; it is skipped and kept"
                ),
            }
        }
        due
    };
    let mut outcomes = Vec::new();
    let mut finished = Vec::new();
    for (entry, started) in due {
        let age = now.duration_since(started).unwrap_or(Duration::ZERO);
        let outcome = match store.exists(&entry) {
            Ok(true) => match store.delete(&entry) {
                Ok(()) => {
                    reached(Step::SweepDeleted)?;
                    Swept::Deleted
                }
                Err(error) => {
                    tracing::warn!(
                        entry = entry.as_str(),
                        ?error,
                        "a sweep delete failed; kept"
                    );
                    Swept::Undecided
                }
            },
            Ok(false) if age >= DROP_AFTER => {
                tracing::warn!(
                    entry = entry.as_str(),
                    "a timed-out keychain create never landed in 30 days; check for this item by hand"
                );
                Swept::Expired
            }
            Ok(false) if age >= WARN_AFTER => {
                tracing::warn!(
                    entry = entry.as_str(),
                    "a timed-out keychain create has not landed in 24 hours; still watched"
                );
                Swept::Aging
            }
            Ok(false) => Swept::Kept,
            Err(error) => {
                tracing::warn!(
                    entry = entry.as_str(),
                    ?error,
                    "a sweep probe did not answer; kept"
                );
                Swept::Undecided
            }
        };
        if matches!(outcome, Swept::Deleted | Swept::Expired) {
            finished.push(entry.clone());
        }
        outcomes.push((entry, outcome));
    }
    if !finished.is_empty() {
        let (lock_path, _pin) = files::lock_path(root, name)?;
        let _held = take(&lock_path, deadline)?;
        for entry in &finished {
            files::remove_sweep(root, entry)?;
        }
    }
    Ok(outcomes)
}

/// `entry` is in this root's keychain namespace for profile `name`; a root
/// copied from another refuses (its store id names the original), so a copied
/// profile never reaches the original's entries.
pub(super) fn owns_keychain_entry(
    root: &Path,
    name: &str,
    entry: &str,
) -> Result<bool, CredentialError> {
    ours_on_keychain(root, name, entry)
}

/// `entry` is `<id>.<name>.<r>` for this root's store id and exactly 32
/// lowercase hex characters of `<r>`, so profile `a` never claims an entry of
/// profile `a.b`.
fn ours_on_keychain(root: &Path, name: &str, entry: &str) -> Result<bool, CredentialError> {
    let Some(id) = read_store_id(root)? else {
        return Ok(false);
    };
    Ok(in_namespace(&format!("{id}.{name}."), entry))
}

/// `entry` is `prefix` (`<id>.<name>.`) then exactly 32 lowercase hex
/// characters: the one namespace rule rollback and the sweep both use.
fn in_namespace(prefix: &str, entry: &str) -> bool {
    entry.strip_prefix(prefix).is_some_and(is_hex32)
}

/// This root's store id, made on first use: under the root lock a fresh id is
/// published without ever replacing one, so two first uses agree on one id.
/// An id read without the lock may have been linked a moment ago by another
/// process that has not synced it yet, so its folder is synced before the id
/// names any entry: an id this login uses survives a power cut.
fn store_id(root: &Path, deadline: Instant) -> Result<String, CredentialError> {
    if let Some(id) = read_store_id(root)? {
        files::sync_store_id(root)?;
        return Ok(id);
    }
    let (path, _pin) = files::root_lock_path(root)?;
    let _held = take(&path, deadline)?;
    if let Some(id) = read_store_id(root)? {
        files::sync_store_id(root)?;
        return Ok(id);
    }
    let record = StoreId {
        id: random_hex()?,
        root: canonical(root)?,
    };
    let bytes = serde_json::to_vec(&record)
        .map_err(|e| CredentialError::Failed(format!("encode the store id: {e}")))?;
    // Bounded as its reader is, so a published id can always be read back.
    if bytes.len() > MAX_BYTES {
        return Err(CredentialError::Refused("store id over the size bound"));
    }
    files::publish_store_id(root, &bytes)?;
    read_store_id(root)?.ok_or(CredentialError::Missing)
}

/// The store id, refused when the record names another root (a copy).
fn read_store_id(root: &Path) -> Result<Option<String>, CredentialError> {
    let Some(bytes) = files::read_store_id(root)? else {
        return Ok(None);
    };
    let record: StoreId =
        serde_json::from_slice(&bytes).map_err(|_| CredentialError::Refused("not a store id"))?;
    if !is_hex32(&record.id) {
        return Err(CredentialError::Refused("not a store id"));
    }
    if record.root != canonical(root)? {
        return Err(CredentialError::Refused(
            "a copied store root refuses keychain logins",
        ));
    }
    Ok(Some(record.id))
}

/// The root's resolved path, encoded losslessly as hex of its OS bytes (unix)
/// or UTF-16 units (Windows), so two distinct roots never share a record.
fn canonical(root: &Path) -> Result<String, CredentialError> {
    let path = std::fs::canonicalize(root)
        .map_err(|e| CredentialError::Failed(format!("resolve the store root: {e}")))?;
    #[cfg(unix)]
    let bytes = std::os::unix::ffi::OsStrExt::as_bytes(path.as_os_str()).to_vec();
    #[cfg(windows)]
    let bytes: Vec<u8> = std::os::windows::ffi::OsStrExt::encode_wide(path.as_os_str())
        .flat_map(u16::to_le_bytes)
        .collect();
    Ok(hex::encode(bytes))
}

/// A files store must sit at the root that holds the lock, intent and profile.
fn same_root(root: &Path, backend: Backend<'_>) -> Result<(), CredentialError> {
    match backend {
        Backend::Files { root: keys } if keys != root => Err(CredentialError::Refused(
            "the files store is not at the profile's root",
        )),
        _ => Ok(()),
    }
}

/// The intent's bytes, refused over [`MAX_BYTES`], the bound its reader keeps.
fn encode(intent: &Intent) -> Result<Vec<u8>, CredentialError> {
    let bytes = serde_json::to_vec(intent)
        .map_err(|e| CredentialError::Failed(format!("encode the login intent: {e}")))?;
    if bytes.len() > MAX_BYTES {
        return Err(CredentialError::Refused("login intent over the size bound"));
    }
    Ok(bytes)
}

fn write_intent(root: &Path, name: &str, intent: &Intent) -> Result<(), CredentialError> {
    files::write_intent(root, name, &encode(intent)?)
}

fn kind(backend: Backend<'_>) -> StoreKind {
    match backend {
        Backend::Keychain { .. } => StoreKind::Keychain,
        Backend::Files { .. } => StoreKind::Files,
    }
}

/// Test-only: the step hook may stop the call here, as a crash would. The
/// `Result` is the seam the rows stop a call through; outside tests it is
/// always `Ok`.
#[cfg_attr(
    not(test),
    expect(
        clippy::unnecessary_wraps,
        reason = "the test hook returns its stop through it"
    )
)]
pub(super) fn reached(step: Step) -> Result<(), CredentialError> {
    #[cfg(test)]
    if super::AT_STEP_FOR_TEST.with_borrow(|hook| hook.as_ref().is_some_and(|stop| stop(step))) {
        return Err(CredentialError::Failed(format!("stopped at {step:?}")));
    }
    #[cfg(not(test))]
    let _ = step;
    Ok(())
}
