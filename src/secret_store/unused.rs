// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Unused entries: a generated suffix in a source, or a `file:` target, names one (ADR-028 rule 6).
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::Value;
use sha2::{Digest, Sha256};
use walkdir::WalkDir;

use super::inflight::{NotTaken, Probed, resolve, take};
use super::{SecretStore, StoreError, StoreKind, UnusedEntry, Vault};
use crate::config_persistence::lock::{NotLocked, lock_file_blocking};
use crate::wiped_bytes::{WipedBytes, WipedText};
const CONFIG_UNREAD: &str = "the config could not be read";
const CONFIG_PARSE: &str = "the config did not parse";
const CAP_UNREAD: &str = "a capability file could not be read";
const CAP_TOO_DEEP: &str = "a capability directory is nested deeper than the scan reads";
/// How deep a capability directory is walked; anything deeper refuses.
const CAP_DEPTH: usize = 16;
const FILE_STAT: &str = "a file reference could not be stat'ed";
const INDEX_UNREAD: &str = "the secrets index could not be read";
const LINKS_UNVERIFIED: &str =
    "files-store entries cannot be deleted here: this platform cannot check the file's links";
/// Every source that can name an entry, read fresh for each check.
pub(crate) struct NamingSources {
    /// The selected `gateway.yaml`.
    pub(crate) config: PathBuf,
    /// Every env file the live overlay was built from.
    pub(crate) env_files: Vec<PathBuf>,
    /// The values the live overlay parsed from those env files.
    pub(crate) env_values: Vec<String>,
    /// Process environment values (the overlay falls through to them).
    pub(crate) process_env: Vec<OsString>,
    /// Capability directories, walked recursively.
    pub(crate) capability_dirs: Vec<PathBuf>,
    /// Where the files store keeps its entries: the directory the vault and the
    /// files store use, which can differ from the config's resolved directory.
    pub(crate) entries_dir: PathBuf,
}
/// Whether an entry is named, with the digest of every source read when it is not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Naming {
    Named,
    NotNamed { digest: String },
}
/// Why a delete did nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DeleteRefused {
    BadName,
    NotListed,
    StoreMismatch,
    Named,
    /// A config write is unsettled; only the admin route checks for one.
    #[cfg(feature = "webui")]
    Pending,
    Busy,
    /// The store's delete call did not answer in time: it may still land.
    TimedOut,
    /// Nothing was sent to the store: a lock, the index or a read refused first.
    NotAttempted(String),
    /// The store was asked to delete, and how that ended is not confirmed.
    Unconfirmed(String),
}
/// What a delete did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Deleted {
    Removed,
    AlreadyGone,
}
/// `name` is `mcp-gateway.<slug>.<unix_ms>.<16 lowercase hex>`, as `fresh_name` makes it.
pub(crate) fn is_generated_name(name: &str) -> bool {
    suffix_of(name).is_some()
}
/// The generated 16-hex suffix of a well-shaped name.
pub(crate) fn suffix_of(name: &str) -> Option<&str> {
    let rest = name.strip_prefix("mcp-gateway.")?;
    let mut parts = rest.split('.');
    let slug = parts.next()?;
    let unix_ms = parts.next()?;
    let suffix = parts.next()?;
    let slug_ok = (1..=40).contains(&slug.len())
        && slug
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-');
    let unix_ok =
        (1..=20).contains(&unix_ms.len()) && unix_ms.bytes().all(|byte| byte.is_ascii_digit());
    let suffix_ok = suffix.len() == 16
        && suffix
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'));
    if parts.next().is_some() || !slug_ok || !unix_ok || !suffix_ok {
        return None;
    }
    Some(suffix)
}
/// Whether any source names `name`. An unreadable source is an error, never "not named".
pub(crate) fn naming(sources: &NamingSources, name: &str) -> Result<Naming, String> {
    corpus(sources)?.naming(name)
}
/// Every source read once: the texts a suffix is searched in (lower-cased), the
/// identities `file:` values resolve to, and one digest over all of it. Each
/// text is an owner, zeroed when the corpus drops.
struct Corpus {
    texts: Vec<WipedText>,
    files: BTreeSet<FileId>,
    digest: String,
    entries_dir: PathBuf,
}
impl Corpus {
    fn naming(&self, name: &str) -> Result<Naming, String> {
        let Some(suffix) = suffix_of(name) else {
            return Err("the entry name has no generated suffix".to_owned());
        };
        if self
            .texts
            .iter()
            .any(|text| text.expose_str().contains(suffix))
        {
            return Ok(Naming::Named);
        }
        let path = self.entries_dir.join(name);
        if let Some((id, links)) = entry_identity(&path)?
            && (links > 1 || self.files.contains(&id))
        {
            return Ok(Naming::Named);
        }
        Ok(Naming::NotNamed {
            digest: self.digest.clone(),
        })
    }
}
fn corpus(sources: &NamingSources) -> Result<Corpus, String> {
    let mut hasher = Sha256::new();
    let mut texts = Vec::new();
    let mut scalars = Vec::new();
    // Through the config guard, as every gateway.yaml read is: a config the
    // gateway would refuse to load is refused here too.
    let config =
        crate::config::read_checked_text(&sources.config, crate::config::CheckedFile::Config)
            .map_err(|_| CONFIG_UNREAD.to_owned())?;
    let root = sources.config.as_os_str().as_encoded_bytes();
    absorb(&mut hasher, 1, root);
    absorb(&mut hasher, 2, config.expose_str().as_bytes());
    config_texts(config.expose_str(), &mut texts, &mut scalars)?;
    for path in &sources.env_files {
        let bytes = read_regular(path, "an env file could not be read")?;
        absorb(&mut hasher, 3, path.as_os_str().as_encoded_bytes());
        absorb(&mut hasher, 4, bytes.expose_bytes());
        texts.push(ascii_lower(bytes.expose_bytes()));
    }
    for value in &sources.env_values {
        absorb(&mut hasher, 5, value.as_bytes());
        scalars.push(WipedText::from(value.clone()));
    }
    for value in &sources.process_env {
        let bytes = value.as_encoded_bytes();
        absorb(&mut hasher, 6, bytes);
        match value.to_str() {
            Some(text) => scalars.push(WipedText::from(text.to_owned())),
            None => texts.push(ascii_lower(bytes)),
        }
    }
    for dir in &sources.capability_dirs {
        read_caps(dir, &mut hasher, &mut texts, &mut scalars)?;
    }
    let files = scalar_texts(&scalars, &mut texts)?;
    Ok(Corpus {
        texts,
        files,
        digest: hex::encode(hasher.finalize()),
        entries_dir: sources.entries_dir.clone(),
    })
}
/// A config's own text, lower-cased, into `texts`, and its parsed scalars
/// and keys into `scalars`. A config that does not parse is an error.
fn config_texts(
    text: &str,
    texts: &mut Vec<WipedText>,
    scalars: &mut Vec<WipedText>,
) -> Result<(), String> {
    texts.push(ascii_lower(text.as_bytes()));
    let parsed = crate::yaml::from_str::<Value>(text).map_err(|_| CONFIG_PARSE.to_owned())?;
    take_strings(parsed, scalars);
    Ok(())
}
/// Each scalar, lower-cased, into `texts`; the identities its `file:` values
/// resolve to are returned.
fn scalar_texts(
    scalars: &[WipedText],
    texts: &mut Vec<WipedText>,
) -> Result<BTreeSet<FileId>, String> {
    let mut files = BTreeSet::new();
    for scalar in scalars {
        let scalar = scalar.expose_str();
        texts.push(lowered(scalar));
        if let Some(rest) = scalar.strip_prefix("file:").filter(|rest| !rest.is_empty()) {
            record_file(Path::new(rest), &mut files)?;
        }
    }
    Ok(files)
}
/// The corpus of one candidate config alone, by the same rule as [`corpus`]:
/// what a config about to be written names.
fn candidate_corpus(candidate: &[u8], entries_dir: &Path) -> Result<Corpus, String> {
    let text = std::str::from_utf8(candidate).map_err(|_| CONFIG_PARSE.to_owned())?;
    let mut texts = Vec::new();
    let mut scalars = Vec::new();
    config_texts(text, &mut texts, &mut scalars)?;
    let files = scalar_texts(&scalars, &mut texts)?;
    Ok(Corpus {
        texts,
        files,
        digest: String::new(),
        entries_dir: entries_dir.to_path_buf(),
    })
}
/// `path`'s bytes through the zeroing read, when it is a regular file.
fn read_regular(path: &Path, sentence: &str) -> Result<WipedBytes, String> {
    match std::fs::metadata(path) {
        Ok(meta) if meta.is_file() => std::fs::File::open(path)
            .ok()
            .and_then(|file| WipedBytes::read(file, Some(meta.len()), None).ok())
            .ok_or_else(|| sentence.to_owned()),
        _ => Err(sentence.to_owned()),
    }
}
fn read_caps(
    dir: &Path,
    hasher: &mut Sha256,
    texts: &mut Vec<WipedText>,
    scalars: &mut Vec<WipedText>,
) -> Result<(), String> {
    match std::fs::metadata(dir) {
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
        Ok(meta) if meta.is_dir() => {}
        _ => return Err(CAP_UNREAD.to_owned()),
    }
    absorb(hasher, 7, dir.as_os_str().as_encoded_bytes());
    let mut paths = Vec::new();
    // One level past the bound is walked so that reaching it refuses: a loop or a
    // file left unread may name an entry, so neither is skipped.
    for item in WalkDir::new(dir)
        .follow_links(true)
        .max_depth(CAP_DEPTH + 1)
    {
        match item {
            Err(_) => return Err(CAP_UNREAD.to_owned()),
            Ok(entry) if entry.depth() > CAP_DEPTH => return Err(CAP_TOO_DEEP.to_owned()),
            Ok(entry) if entry.depth() == 0 || !entry.file_type().is_file() => {}
            Ok(entry) => paths.push(entry.path().to_path_buf()),
        }
    }
    paths.sort();
    for path in paths {
        let bytes = read_regular(&path, CAP_UNREAD)?;
        absorb(hasher, 8, path.as_os_str().as_encoded_bytes());
        absorb(hasher, 9, bytes.expose_bytes());
        texts.push(ascii_lower(bytes.expose_bytes()));
        if let Ok(text) = std::str::from_utf8(bytes.expose_bytes())
            && let Ok(value) = crate::yaml::from_str::<Value>(text)
        {
            take_strings(value, scalars);
        }
    }
    Ok(())
}
/// Moves every string in `value`, keys included and at any depth, into `out`
/// as an owner: the tree is consumed, so no plain copy outlives the call.
fn take_strings(value: Value, out: &mut Vec<WipedText>) {
    let mut pending = vec![value];
    while let Some(next) = pending.pop() {
        match next {
            Value::String(text) => out.push(WipedText::from(text)),
            Value::Array(items) => pending.extend(items),
            Value::Object(map) => {
                // A key can carry a name too, escaped like any scalar.
                for (key, item) in map {
                    out.push(WipedText::from(key));
                    pending.push(item);
                }
            }
            _ => {}
        }
    }
}
fn record_file(path: &Path, files: &mut BTreeSet<FileId>) -> Result<(), String> {
    if let Some((id, _)) = entry_identity(path).map_err(|_| FILE_STAT.to_owned())? {
        files.insert(id);
    }
    Ok(())
}
/// A file's (device, inode).
type FileId = (u64, u64);

fn entry_identity(path: &Path) -> Result<Option<(FileId, u64)>, String> {
    let meta = match std::fs::metadata(path) {
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("the entry could not be stat'ed".to_owned()),
        Ok(meta) => meta,
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Ok(Some(((meta.dev(), meta.ino()), meta.nlink())))
    }
    // Off Unix there is no link count to read: naming skips this check, and
    // `delete_unused` refuses every files-store delete there instead.
    #[cfg(not(unix))]
    {
        let _ = meta;
        Ok(None)
    }
}
fn absorb(hasher: &mut Sha256, tag: u8, bytes: &[u8]) {
    hasher.update([tag]);
    hasher.update(u64::try_from(bytes.len()).unwrap_or(u64::MAX).to_le_bytes());
    hasher.update(bytes);
}
/// `bytes` with ASCII letters lower-cased, so a suffix matches in any case.
fn ascii_lower(bytes: &[u8]) -> WipedText {
    owned_exactly(
        bytes
            .iter()
            .map(|byte| char::from(byte.to_ascii_lowercase())),
    )
}
/// `text` lower-cased, char by char (a suffix is ASCII, so the final-sigma
/// rule `str::to_lowercase` adds cannot change a match).
fn lowered(text: &str) -> WipedText {
    owned_exactly(text.chars().flat_map(char::to_lowercase))
}
/// `chars` in an owner whose buffer is sized once, exactly: a `String` that
/// grew would leave each outgrown allocation behind unzeroed.
fn owned_exactly<I: Iterator<Item = char> + Clone>(chars: I) -> WipedText {
    let mut text = String::with_capacity(chars.clone().map(char::len_utf8).sum());
    text.extend(chars);
    WipedText::from(text)
}
/// A refusal before the store's delete is called: nothing was attempted.
fn refuse(sentence: &str) -> DeleteRefused {
    DeleteRefused::NotAttempted(sentence.to_owned())
}
/// A store read that timed out before the delete was called: nothing was attempted.
const NO_ANSWER: &str = "the secret store did not answer in time";
/// The store's delete was called and what it did is not confirmed.
fn unconfirmed(sentence: &str) -> DeleteRefused {
    DeleteRefused::Unconfirmed(sentence.to_owned())
}
fn unrecorded(_: StoreError) -> DeleteRefused {
    refuse("the removal could not be recorded")
}
/// Delete one unused entry from `store`, re-checking everything under the vault lock.
pub(crate) fn delete_unused(
    vault: &Vault,
    store: &dyn SecretStore,
    name: &str,
    sources: &NamingSources,
    deadline: Instant,
) -> Result<Deleted, DeleteRefused> {
    if !is_generated_name(name) {
        return Err(DeleteRefused::BadName);
    }
    if cfg!(not(unix)) && store.kind() == StoreKind::Files {
        return Err(refuse(LINKS_UNVERIFIED));
    }
    let _held =
        lock_file_blocking(vault.lock_path(), "the secret vault", deadline).map_err(|error| {
            if matches!(error, NotLocked::Busy) {
                DeleteRefused::Busy
            } else {
                refuse("the vault lock could not be taken")
            }
        })?;
    let kind = store.kind();
    let index = vault.index();
    // One store call per name, in any process: before anything asks the store.
    let in_flight = take(index, name).map_err(|error| match error {
        NotTaken::Busy => DeleteRefused::Busy,
        NotTaken::Failed(why) => {
            DeleteRefused::NotAttempted(format!("the in-flight lock could not be taken: {why}"))
        }
    })?;
    // An earlier delete's mark is settled under the lock just taken; one the
    // store cannot settle stays, and so does the entry.
    let marked = index
        .pending()
        .map_err(|_| refuse(INDEX_UNREAD))?
        .iter()
        .any(|mark| mark.name == name && mark.store == kind.as_str());
    let mut absence = Absence::Unasked;
    if marked {
        match resolve(index, store, name) {
            Probed::Kept { class } => {
                let why = class.map(|class| class.text).unwrap_or_default();
                return Err(DeleteRefused::NotAttempted(format!(
                    "an earlier delete of this entry could not be settled: {why}"
                )));
            }
            // The probe just saw the entry gone and recorded its removal; the
            // index checks below still run, then that answer stands.
            Probed::Retired => absence = Absence::SeenByProbe,
            Probed::Ended => {}
        }
    }
    delete_settled(store, name, sources, index, kind, in_flight, absence)
}
/// Whether this delete's probe already saw the entry gone.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Absence {
    /// Seen gone and recorded by the probe just now: asking the store again
    /// could only blur a settled answer.
    SeenByProbe,
    /// Not known: the store is asked.
    Unasked,
}
/// The rest of [`delete_unused`], still under its vault lock and with the
/// in-flight lock taken and any earlier mark settled.
fn delete_settled(
    store: &dyn SecretStore,
    name: &str,
    sources: &NamingSources,
    index: &super::index::Index,
    kind: StoreKind,
    in_flight: super::InFlight,
    absence: Absence,
) -> Result<Deleted, DeleteRefused> {
    let live = index.live().map_err(|_| refuse(INDEX_UNREAD))?;
    let in_this = live
        .iter()
        .any(|row| row.name == name && row.store == kind.as_str());
    if !in_this {
        if live.iter().any(|row| row.name == name) {
            return Err(DeleteRefused::StoreMismatch);
        }
        // Retired by an earlier line: already gone only when the store agrees.
        let recorded = index
            .recorded_in(name, kind)
            .map_err(|_| refuse(INDEX_UNREAD))?;
        if !recorded {
            return Err(DeleteRefused::NotListed);
        }
        if absence == Absence::SeenByProbe {
            return Ok(Deleted::AlreadyGone);
        }
        return match store.exists(name) {
            Ok(false) => Ok(Deleted::AlreadyGone),
            Ok(true) => Err(DeleteRefused::NotListed),
            Err(StoreError::TimedOut) => Err(refuse(NO_ANSWER)),
            Err(_) => Err(refuse("the secret store could not be read")),
        };
    }
    let previous = match naming(sources, name).map_err(DeleteRefused::NotAttempted)? {
        Naming::Named => return Err(DeleteRefused::Named),
        Naming::NotNamed { digest } => digest,
    };
    match store.exists(name) {
        Ok(true) => {}
        Ok(false) => {
            // The absence is made durable before the index records it.
            match store.settle_absent(name) {
                Ok(()) => {}
                Err(StoreError::TimedOut) => return Err(refuse(NO_ANSWER)),
                Err(_) => return Err(refuse("the secret store could not be read")),
            }
            index.append_removed_in(name, kind).map_err(unrecorded)?;
            return Ok(Deleted::AlreadyGone);
        }
        Err(StoreError::TimedOut) => return Err(refuse(NO_ANSWER)),
        Err(_) => return Err(refuse("the secret store could not be read")),
    }
    #[cfg(test)]
    seam::BEFORE_RECHECK.with(|slot| {
        if let Some(run) = slot.borrow_mut().take() {
            run();
        }
    });
    match naming(sources, name).map_err(DeleteRefused::NotAttempted)? {
        Naming::Named => return Err(DeleteRefused::Named),
        Naming::NotNamed { digest } if digest != previous => return Err(DeleteRefused::Named),
        Naming::NotNamed { .. } => {}
    }
    // Write-ahead: the mark is durable before the store is called, so a call
    // that outlives this delete is still known about.
    index
        .append_deleting(name, kind)
        .map_err(|_| refuse("the delete could not be recorded before it started"))?;
    let answer = store.delete_holding(name, in_flight);
    #[cfg(test)]
    seam::BEFORE_OUTCOME.with(|slot| {
        if let Some(run) = slot.borrow_mut().take() {
            run();
        }
    });
    match answer {
        Ok(()) => {}
        // The call may still land: the mark stays for a later probe.
        Err(StoreError::TimedOut) => return Err(DeleteRefused::TimedOut),
        Err(_) => {
            if let Err(error) = index.append_ended(name, kind) {
                tracing::warn!(entry = %name, %error, "a refused delete's end was not recorded; a later probe ends it");
            }
            return Err(unconfirmed("the secret store could not delete the entry"));
        }
    }
    #[cfg(test)]
    if seam::STOP_AFTER_STORE_DELETE.with(std::cell::Cell::get) {
        return Err(unconfirmed("stopped at the seam"));
    }
    index
        .append_removed_in(name, kind)
        .map_err(|_| unconfirmed("the removal could not be recorded"))?;
    Ok(Deleted::Removed)
}
/// Why a config write is refused: a candidate that names an entry whose
/// delete is still pending, with the probe's error word when one kept it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NamesPending {
    pub(crate) class: Option<&'static str>,
}

/// Refuses `candidate`, a config about to be written, when it names an entry
/// whose delete is still pending, by the unused check's naming rule. The marks
/// are read from `config_dir`'s index without a lock; only when one is named
/// is the vault opened and locked, the index read again, and each named mark
/// probed while `deadline` lasts. The vault lock is released on return.
pub(crate) fn pending_named(
    config_dir: &Path,
    open_vault: impl FnOnce() -> Result<Vault, StoreError>,
    stores: &[&dyn SecretStore],
    candidate: &[u8],
    deadline: Instant,
) -> Result<(), NamesPending> {
    const FAILED: NamesPending = NamesPending {
        class: Some("failed"),
    };
    const LOCK: NamesPending = NamesPending {
        class: Some("lock"),
    };
    let marks = super::index::Index::at(config_dir)
        .pending()
        .map_err(|_| FAILED)?;
    if marks.is_empty() {
        return Ok(());
    }
    // Unparseable, or a `file:` value that cannot be stat'ed: refused. File
    // identities are read in the files store's own folder, as a delete reads them.
    let files = super::FilesStore::new(config_dir);
    let corpus = candidate_corpus(candidate, files.entries_dir()).map_err(|_| FAILED)?;
    let named = |name: &str| -> Result<bool, NamesPending> {
        match corpus.naming(name) {
            Ok(Naming::Named) => Ok(true),
            Ok(Naming::NotNamed { .. }) => Ok(false),
            Err(_) => Err(FAILED),
        }
    };
    let mut any = false;
    for mark in &marks {
        any |= named(&mark.name)?;
    }
    if !any {
        return Ok(());
    }
    let vault = open_vault().map_err(|_| FAILED)?;
    let _held =
        lock_file_blocking(vault.lock_path(), "the secret vault", deadline).map_err(|_| LOCK)?;
    // Read again under the lock. Only a named mark is probed, and only while
    // the budget lasts: a named mark still pending, probed or not, refuses.
    for mark in vault.index().pending().map_err(|_| FAILED)? {
        if !named(&mark.name)? {
            continue;
        }
        if writer_now() >= deadline {
            return Err(NamesPending {
                class: Some("timed_out"),
            });
        }
        let Some(store) = stores.iter().find(|s| s.kind().as_str() == mark.store) else {
            return Err(NamesPending { class: None });
        };
        if let Probed::Kept { class } =
            super::inflight::probe_one(vault.index(), *store, &mark.name)
        {
            return Err(NamesPending {
                class: class.map(|class| class.word),
            });
        }
    }
    // A probe that ran past the budget spent the write's time: refused, not written late.
    if writer_now() >= deadline {
        return Err(NamesPending {
            class: Some("timed_out"),
        });
    }
    Ok(())
}
/// The clock [`pending_named`] checks its budget against; a row can move it
/// forward from inside a probe.
fn writer_now() -> Instant {
    #[cfg(test)]
    {
        Instant::now() + seam::WRITER_SKEW.with(std::cell::Cell::get)
    }
    #[cfg(not(test))]
    {
        Instant::now()
    }
}
/// [`pending_named`] for the config at `config_path`, over the vault, the
/// files store beside it and the OS keychain: the ones a delete from the admin
/// route uses.
pub(crate) fn pending_named_at(
    config_path: &Path,
    candidate: &[u8],
    deadline: Instant,
) -> Result<(), NamesPending> {
    let dir = config_path.parent().unwrap_or(Path::new("."));
    let files = super::FilesStore::new(dir);
    let keychain = crate::config::keychain::os_secret_store();
    let mut stores: Vec<&dyn SecretStore> = vec![&files];
    if let Some(store) = &keychain {
        let store: &dyn SecretStore = store.as_ref();
        stores.push(store);
    }
    pending_named(
        dir,
        || Vault::for_config_dir(dir),
        &stores,
        candidate,
        deadline,
    )
}
/// What [`listing`] found: unused entries, entries whose delete is still
/// pending, and each store that could not be read.
#[derive(Debug, Default)]
pub(crate) struct Listing {
    pub(crate) entries: Vec<UnusedEntry>,
    pub(crate) pending: Vec<super::PendingEntry>,
    pub(crate) errors: Vec<(StoreKind, String)>,
}
/// Unused entries per store, each filtered by one read of every naming source. A
/// store that fails is reported by kind and the others still list.
pub(crate) fn listing(
    vault: &Vault,
    stores: &[&dyn SecretStore],
    sources: &NamingSources,
) -> Listing {
    listing_within(vault, stores, sources, Duration::from_secs(30))
}

/// [`listing`], waiting up to `wait` for the vault lock (doctor waits less). The
/// wait starts once the naming sources are read, so a slow read does not use it up.
pub(crate) fn listing_within(
    vault: &Vault,
    stores: &[&dyn SecretStore],
    sources: &NamingSources,
    wait: Duration,
) -> Listing {
    let mut listed = Listing::default();
    let built = match corpus(sources) {
        Ok(built) => built,
        Err(reason) => {
            listed.errors = stores
                .iter()
                .map(|store| (store.kind(), reason.clone()))
                .collect();
            return listed;
        }
    };
    let deadline = Instant::now() + wait;
    for store in stores {
        let (unused, pending) =
            super::unused_and_pending_until(vault, &[*store], &BTreeSet::new(), deadline);
        listed.pending.extend(pending);
        match unused {
            Err(error) => listed.errors.push((store.kind(), error.reason())),
            Ok(entries) => {
                for entry in entries {
                    match built.naming(&entry.name) {
                        Ok(Naming::NotNamed { .. }) => listed.entries.push(entry),
                        Ok(Naming::Named) => {}
                        Err(reason) => listed.errors.push((store.kind(), reason)),
                    }
                }
            }
        }
    }
    listed
}
/// Per-thread seams inside [`delete_unused`], set by a row.
#[cfg(test)]
mod seam {
    use std::cell::{Cell, RefCell};
    thread_local! {
        pub(super) static BEFORE_RECHECK: RefCell<Option<Box<dyn FnOnce()>>> =
            const { RefCell::new(None) };
        pub(super) static STOP_AFTER_STORE_DELETE: Cell<bool> = const { Cell::new(false) };
        /// Runs once the store's delete has answered, before its outcome line.
        pub(super) static BEFORE_OUTCOME: RefCell<Option<Box<dyn FnOnce()>>> =
            const { RefCell::new(None) };
        /// Added to the writer check's clock on this thread.
        pub(super) static WRITER_SKEW: Cell<std::time::Duration> =
            const { Cell::new(std::time::Duration::ZERO) };
    }
}
#[cfg(test)]
#[path = "unused_delete_tests.rs"]
mod delete_tests;
#[cfg(tp4)]
#[cfg(test)]
#[path = "unused_late_delete_tests.rs"]
mod late_delete_tests;
#[cfg(tp4)]
#[cfg(test)]
#[path = "unused_seam_tests.rs"]
mod seam_tests;
#[cfg(test)]
#[path = "unused_tests.rs"]
mod tests;
#[cfg(tp4)]
#[cfg(test)]
#[path = "unused_wipe_tests.rs"]
mod wipe_tests;
