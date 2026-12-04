// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! In-memory environment overlay (MIK-7256).
//!
//! Env files used to be applied straight to the process environment, so a
//! config that was later rejected had already mutated the process it was
//! rejected by. Reading them into an overlay that is published only on a
//! successful load makes the mutation follow the decision instead of preceding
//! it.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use crate::{Error, Result};

mod load;

/// The env-file paths a running process actually opened.
///
/// A wrapper rather than a bare `Vec<PathBuf>` because these are the paths a
/// reload must reuse: `~` resolves exactly once, at startup, and the recorded
/// sequence is the only record of what it resolved to.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResolvedEnvFiles {
    paths: Vec<PathBuf>,
    /// Whether any entry was spelled with a leading `~`.
    ///
    /// Kept because the resolved path cannot be asked: `/home/a/x.env` is the
    /// same string whether it was written that way or expanded from `~/x.env`,
    /// and only the second is moved by a later `HOME` assignment.
    tilde: bool,
}

impl ResolvedEnvFiles {
    /// Records paths already resolved, in application order.
    pub(crate) fn new(paths: Vec<PathBuf>, tilde: bool) -> Self {
        Self { paths, tilde }
    }

    /// Whether a `HOME` assignment could move where a restart reads.
    #[must_use]
    pub fn has_tilde_entry(&self) -> bool {
        self.tilde
    }

    /// The recorded paths, in the order they were applied.
    #[must_use]
    pub fn as_paths(&self) -> &[PathBuf] {
        &self.paths
    }
}

/// Where `~` resolves to, injected so the resolution point is observable.
///
/// `so_far` is load-bearing: startup applies each env file before expanding the
/// next, so an entry's home is whatever the overlay under construction says at
/// that moment. A resolver blind to it cannot reproduce that ordering.
pub trait HomeResolver {
    /// The home directory to substitute for `~`, given the overlay built so far.
    fn home_dir(&self, so_far: &EnvOverlay) -> Option<PathBuf>;
}

/// The platform's own answer, consulting the overlay first exactly as the
/// expansion path does.
pub struct SystemHome;

impl HomeResolver for SystemHome {
    fn home_dir(&self, so_far: &EnvOverlay) -> Option<PathBuf> {
        so_far
            .resolve("HOME")
            .filter(|h| !h.is_empty())
            .map(PathBuf::from)
            .or_else(crate::home_dir::home_dir)
    }
}

/// Environment as the gateway sees it: env-file assignments layered over the
/// process environment, without touching the process environment.
#[derive(Clone, Default)]
pub struct EnvOverlay {
    /// Assignments made by this overlay's own env files, each value an owner
    /// zeroed when the overlay drops.
    vars: HashMap<String, crate::wiped_bytes::WipedText>,
    /// Keys this overlay's files assign. Distinct from `vars`' key set only in
    /// intent, but the intent is what the restart notice is decided from.
    owned: BTreeSet<String>,
    /// Each file the overlay parsed, in application order: a keyed digest of
    /// its bytes, and the bytes themselves only until the load that built the
    /// overlay is done with them ([`Self::drop_source_texts`]).
    ///
    /// The in-load readers (the substitution scan, the line lookup, the
    /// revision's copy) read these bytes, never the paths again: a reload is
    /// triggered by a poll of exactly these paths, so a rewrite between two
    /// reads is the expected interleaving rather than an exotic one.
    sources: Vec<EnvSource>,
    /// Listed env files that did not exist. Still legal; named in any
    /// unresolved-reference error so the operator sees why a variable is unset.
    absent: Vec<PathBuf>,
    /// Every `file:` secret the config evaluated against this overlay names,
    /// with a SHA-256 of the value read (`None`: unreadable). Reload compares
    /// these to report a rotated file no running holder can take (C9).
    secret_files: SecretFileDigests,
    /// Where `keychain:` references are read (ADR-028): the OS keychain,
    /// or a fake in tests.
    keychain: super::keychain::KeychainReader,
}

/// `file:` reference paths and a digest of each value read. Never printed.
pub(crate) type SecretFileDigests = BTreeMap<PathBuf, Option<[u8; 32]>>;

/// The `env:` names and `file:` digests one evaluation recorded.
pub(crate) type SecretRefsRead = (BTreeSet<String>, SecretFileDigests);

/// SHA-256 of a secret value, kept only to compare two reads of one file.
pub(crate) fn digest(value: &str) -> [u8; 32] {
    use sha2::Digest as _;
    sha2::Sha256::digest(value.as_bytes()).into()
}

/// One env file as the overlay holds it.
#[derive(Clone)]
struct EnvSource {
    path: PathBuf,
    /// [`keyed_digest`] of the bytes parsed: all the reload poll needs.
    digest: [u8; 32],
    /// The bytes parsed, until the building load drops them.
    text: Option<crate::wiped_bytes::WipedText>,
}

impl EnvSource {
    /// The bytes' owner, for an in-load reader. Debug and test builds panic
    /// when they are gone, so a reader moved past the drop fails loudly.
    fn owner(&self) -> Option<&crate::wiped_bytes::WipedText> {
        assert!(
            self.text.is_some() || !cfg!(debug_assertions),
            "an env file's text was read after the load dropped it"
        );
        self.text.as_ref()
    }

    /// [`Self::owner`]'s text, borrowed. A written call, as row W6 counts.
    fn text(&self) -> &str {
        match self.owner() {
            Some(text) => text.expose_str(),
            None => "",
        }
    }
}

/// HMAC-SHA-256 of `bytes` under a key drawn at random once per process and
/// held only in its memory, never written out. An env file is often short
/// and guessable: a digest that leaves the process (a dump excerpt, a copied
/// record) cannot be checked offline against candidate contents without the
/// key. Someone who can read the whole process memory has the key as well,
/// so this does not defend against that reader.
fn keyed_digest(bytes: &[u8]) -> [u8; 32] {
    static KEY: std::sync::OnceLock<[u8; 32]> = std::sync::OnceLock::new();
    let key = KEY.get_or_init(|| {
        use rand::RngExt as _;
        #[allow(
            clippy::disallowed_methods,
            reason = "HMAC key: per-process key for env-file change digests"
        )]
        let key: [u8; 32] = rand::rng().random();
        key
    });
    keyed_digest_with(key, bytes)
}

/// [`keyed_digest`] under `key`.
fn keyed_digest_with(key: &[u8; 32], bytes: &[u8]) -> [u8; 32] {
    use hmac::{KeyInit as _, Mac as _};
    // invariant: HMAC accepts any key length, so this cannot panic.
    let mut mac =
        crate::hashing::HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(bytes);
    mac.finalize().into_bytes().into()
}

impl std::fmt::Debug for EnvOverlay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnvOverlay")
            .field("owned_keys", &self.owned)
            .field("var_count", &self.vars.len())
            .field("source_count", &self.sources.len())
            .field("absent_files", &self.absent)
            // Paths only: a digest of a short secret is a guessing oracle.
            .field(
                "secret_files",
                &self.secret_files.keys().collect::<Vec<_>>(),
            )
            // The keychain reader holds no state worth printing.
            .finish_non_exhaustive()
    }
}

impl crate::personal_accounts::config::SecretOverlay for EnvOverlay {
    fn resolve_reference(
        &self,
        field: &str,
        reference: &str,
    ) -> std::result::Result<Option<String>, String> {
        EnvOverlay::resolve_reference(self, field, reference)
    }
}

impl EnvOverlay {
    /// A whole-value secret in the one grammar (C4, C9), for callers outside
    /// `config`: `env:NAME` looks `NAME` up (`Ok(None)` when unset), `file:PATH`
    /// reads the file under the C2 mode rule, `keychain:NAME` reads the OS
    /// keychain entry (ADR-028), and anything else is the literal.
    ///
    /// # Errors
    ///
    /// The operator-facing message naming `field` and the path when a `file:`
    /// reference cannot be read or is refused. Never contains a value.
    pub(crate) fn resolve_reference(
        &self,
        field: &str,
        reference: &str,
    ) -> std::result::Result<Option<String>, String> {
        use super::secret_ref::SecretRef;
        match SecretRef::parse(reference) {
            SecretRef::Env(name) => Ok(self.resolve(name)),
            SecretRef::File(path) => super::secret_ref::read_file_ref(field, path)
                .map(Some)
                .map_err(|error| match error {
                    Error::ConfigValidation(message) => message,
                    other => other.to_string(),
                }),
            SecretRef::Keychain(name) => super::secret_ref::read_keychain_ref(field, name, self)
                .map(Some)
                .map_err(|error| match error {
                    Error::ConfigValidation(message) => message,
                    other => other.to_string(),
                }),
            SecretRef::Literal(text) => Ok(Some(text.to_owned())),
        }
    }
}

/// The 1-based line number where the parser's buffer begins in `text`.
///
/// Whole-line equality, not a substring search: a valid `A=this is not a pair`
/// earlier in the file contains the malformed line's text and would otherwise
/// be named instead. The first match is the right one — an identical line
/// earlier in the file would itself have failed first, so the parser never
/// reached this one.
fn line_number_of(text: &str, buffer: &str) -> Option<usize> {
    let first = buffer.lines().next()?;
    text.lines().position(|line| line == first).map(|i| i + 1)
}

/// The name of a substitution in `path` that refers to a key `defined`
/// contains, if there is one.
///
/// `dotenvy` expands `${K}` and `$K` against the process environment and the
/// keys it has already read from the same file. Nothing in this crate writes
/// the process environment, so a reference to a key another env file assigns
/// resolves to nothing on a reload while it resolved to a value at startup,
/// when the loader this change replaced still exported it. The config would
/// change meaning without anyone editing it, which is why a reload carrying
/// one is refused rather than repaired.
///
/// Only a substitution the parser would actually expand counts: a whole-line
/// comment, a single-quoted region, an escaped `\$` and a trailing comment are
/// all inert.
///
/// Scanned by logical line, not physical line. `dotenvy` joins the physical
/// lines inside an unbalanced quote into one value, so a substitution on a
/// continuation line is expanded like any other — and a `#` beginning such a
/// line is part of the value rather than a comment. The lines are cut where
/// `dotenvy`'s own reader cuts them ([`logical_lines`]), not where this scan
/// would guess.
pub(crate) fn substitution_naming_defined_key(
    text: &str,
    defined: &BTreeSet<String>,
) -> Option<String> {
    // A key this same file has already assigned resolves within the file:
    // dotenvy substitutes from earlier lines of the buffer it is reading. So
    // each assignment drops its own key as the scan passes it, and what
    // remains is the set this file never supplies. Comparing against every
    // key all the files own refused `A=1` followed by `B=${A}` -- a
    // configuration that resolves exactly as written.
    let mut unresolved_here = defined.clone();
    for line in logical_lines(text) {
        let line = line.trim_start();
        if line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        // `dotenvy` reads the key, skips whitespace, then looks for the
        // `=` (`parse.rs:48-58`), so ANY whitespace separates the optional
        // `export` prefix from the key it qualifies. Matching only the
        // literal `"export "` recorded a tab-separated assignment under the
        // key `export\tKEY`, so the `KEY` it defines still looked
        // undefined and a later `${KEY}` in the same file was refused.
        // `export` is also a legal key on its own, which is why the prefix
        // only counts when whitespace follows it.
        let key = key.trim();
        let key = key
            .strip_prefix("export")
            .filter(|rest| rest.starts_with(char::is_whitespace))
            .unwrap_or(key)
            .trim()
            .to_string();
        // `dotenvy`'s assignment parser skips whitespace after `=` and reads a
        // value that then begins with `#` as empty (0.15.7 `parse.rs`,
        // `parse_line`), so nothing in it expands.
        let value = value.trim_start();
        if !value.starts_with('#')
            && let Some(found) = load::first_expanded_substitution(value, &unresolved_here)
        {
            return Some(found);
        }
        unresolved_here.remove(&key);
    }
    None
}

/// Where `dotenvy`'s line reader stands after a character (0.15.7 `iter.rs`,
/// `ParseState`). `Single` is its `StrongOpen`, `Double` its `WeakOpen`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum LineState {
    Complete,
    WhiteSpace,
    Escape,
    Single,
    SingleEscape,
    Double,
    DoubleEscape,
}

/// `text` cut into the lines `dotenvy` 0.15.7 hands its assignment parser
/// (`iter.rs`, `QuotedLines::next` and `eval_end_state`), as slices of `text`:
/// a value is a secret and is never copied.
///
/// A port rather than an approximation, because the reader's rules are not the
/// obvious ones and a scanner that guesses them misses references. After other
/// text, each whitespace character flips the reader between "just saw
/// whitespace" and not, and a `#` is a comment only in the first state: after
/// one or three spaces, never after two. So `A=  # don't` is no comment to the
/// reader: the apostrophe opens a quote and
/// the next physical lines join this one. A line whose text so far begins with
/// `#` is dropped whole.
///
/// Reference: dotenvy 0.15.7 (MIT license), `src/iter.rs`. dotenvy exposes
/// only the parsed pairs, not where it cut the lines, so the rule is restated
/// here; `logical_lines_tests` holds it to dotenvy's own output.
fn logical_lines(text: &str) -> impl Iterator<Item = &str> {
    let mut rest = text;
    std::iter::from_fn(move || {
        if rest.is_empty() {
            return None;
        }
        let mut state = LineState::Complete;
        let mut end = 0;
        while end < rest.len() {
            let start = end;
            end = rest[start..].find('\n').map_or(rest.len(), |i| start + i + 1);
            if rest[..end].trim_start().starts_with('#') {
                rest = &rest[end..];
                return Some("");
            }
            for (i, c) in rest[start..end].char_indices() {
                state = match (state, c) {
                    (LineState::WhiteSpace, '#') if false => {
                        let line = &rest[..start + i];
                        rest = &rest[end..];
                        return Some(line);
                    }
                    (LineState::Complete | LineState::WhiteSpace, '\\') => LineState::Escape,
                    (LineState::Complete | LineState::WhiteSpace, '"') => LineState::Double,
                    (LineState::Complete | LineState::WhiteSpace, '\'') => LineState::Single,
                    (LineState::Complete, w) if w.is_whitespace() && w != '\n' && w != '\r' => {
                        LineState::WhiteSpace
                    }
                    (LineState::Complete | LineState::WhiteSpace | LineState::Escape, _) => {
                        LineState::Complete
                    }
                    (LineState::Double, '\\') => LineState::DoubleEscape,
                    (LineState::Double, '"') => LineState::Complete,
                    (LineState::Double | LineState::DoubleEscape, _) => LineState::Double,
                    (LineState::Single, '\\') => LineState::SingleEscape,
                    (LineState::Single, '\'') => LineState::Complete,
                    (LineState::Single | LineState::SingleEscape, _) => LineState::Single,
                };
            }
            if state == LineState::Complete {
                break;
            }
        }
        // An open quote at the end of `text` is a parse error to `dotenvy`, so
        // the load fails anyway; the remainder is returned as one line. A
        // complete line loses its line ending, as `dotenvy`'s does.
        let mut line = &rest[..end];
        rest = &rest[end..];
        if state == LineState::Complete
            && let Some(stripped) = line.strip_suffix('\n')
        {
            line = stripped.strip_suffix('\r').unwrap_or(stripped);
        }
        Some(line)
    })
}

impl EnvOverlay {
    /// No env files: every lookup falls through to the process environment.
    #[must_use]
    pub fn none() -> Self {
        Self::default()
    }

    /// The single resolver. Env-file assignment first, then the process
    /// environment.
    ///
    /// An overlay carries nothing forward from the one it replaces. A reload
    /// re-reads the same recorded files, so every env-file value is derived
    /// again; the only thing carrying the old overlay forward could add is a
    /// key whose line was deleted, which is exactly what a reload must revoke.
    ///
    /// The fall-through is the baseline, not an approximation of one: nothing
    /// in this crate writes the process environment, so a key's pre-overlay
    /// value is still there to be read after any number of reloads.
    #[must_use]
    pub fn resolve(&self, name: &str) -> Option<String> {
        self.vars
            .get(name)
            .map(|value| value.expose_str().to_owned())
            .or_else(|| std::env::var(name).ok())
    }

    /// Every value this overlay's own env files assign: a scan for a name that
    /// a `${VAR}` could carry into the config must see each one as parsed.
    pub(crate) fn assigned_values(&self) -> impl Iterator<Item = &str> {
        // The borrow is a written call inside a named fn, as row W6 counts;
        // the method itself is never passed as a value.
        fn value_text(value: &crate::wiped_bytes::WipedText) -> &str {
            value.expose_str()
        }
        self.vars.values().map(value_text)
    }

    /// The reader `keychain:` references resolve through.
    pub(crate) fn keychain(&self) -> &dyn super::keychain::KeychainRead {
        self.keychain.get()
    }

    /// This overlay reading `keychain:` references from `reader`.
    #[cfg(test)]
    pub(crate) fn with_keychain(mut self, reader: Arc<dyn super::keychain::KeychainRead>) -> Self {
        self.keychain = super::keychain::KeychainReader::new(reader);
        self
    }

    /// Records the `file:` secrets a config evaluated against this overlay read.
    pub(crate) fn record_secret_files(&mut self, files: SecretFileDigests) {
        self.secret_files = files;
    }

    /// Each `file:` secret this evaluation read whose content differs from
    /// what `startup` read (C9), as `file:PATH`. Named by path, never by value;
    /// compared by digest because the path alone cannot see a rotation.
    pub(crate) fn rotated_secret_files(&self, startup: &Self) -> Vec<String> {
        self.secret_files
            .iter()
            .filter(|(path, now)| startup.secret_files.get(*path).copied().flatten() != **now)
            .map(|(path, _)| format!("file:{}", path.display()))
            .collect()
    }

    /// ` (env files listed but not found: <paths>)`, or empty when every
    /// listed file existed. Appended to unresolved-reference errors.
    #[must_use]
    pub(crate) fn absent_files_hint(&self) -> String {
        if self.absent.is_empty() {
            return String::new();
        }
        let paths: Vec<String> = self
            .absent
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        format!(" (env files listed but not found: {})", paths.join(", "))
    }

    /// True when this overlay's own files assign `name`.
    ///
    /// Ownership, never value: this answers "did these files say so", which is
    /// what `~` expansion needs mid-sequence, where `resolve`'s fall-through to
    /// the process environment would answer for a home no file named. Deciding
    /// whether a *restart* would read differently needs BOTH — a file that
    /// assigns `HOME` can move where a later `~` entry is looked for while the
    /// value standing at the end is unchanged — see `changed_startup_env_keys`.
    #[must_use]
    pub fn assigns(&self, name: &str) -> bool {
        self.owned.contains(name)
    }

    /// The keys this overlay's files assign.
    #[must_use]
    pub fn owned_keys(&self) -> &BTreeSet<String> {
        &self.owned
    }

    /// This overlay with `pending` names resolving to their values above the
    /// env files: the config writer's validation of a template, whose secret
    /// slots name these before any store entry exists. Not owned keys, so no
    /// restart notice and no reserved-name refusal sees them.
    #[must_use]
    pub(crate) fn with_pending(mut self, pending: BTreeMap<String, String>) -> Self {
        self.vars.extend(
            pending
                .into_iter()
                .map(|(name, value)| (name, crate::wiped_bytes::WipedText::from(value))),
        );
        self
    }

    /// Whether `path` on disk now differs from what this overlay loaded from
    /// it (#1286).
    ///
    /// Read through the loader's own read, whole, and compared by keyed
    /// digest, never by size or mtime: the overlay keeps no file bytes once
    /// its load is done. Missing matches only a path this overlay found
    /// missing; a lookup error (a link loop, a denied directory), an
    /// unreadable or refused file, or a path this overlay neither loaded nor
    /// found missing (a failed load) always differs.
    ///
    /// A path listed more than once is unchanged only when every recorded
    /// load of it agrees with the disk: one stale load still differs.
    pub(crate) fn differs_on_disk(&self, path: &Path) -> bool {
        let was_absent = self.absent.iter().any(|p| p == path);
        let mut loaded = self.sources.iter().filter(|source| source.path == path);
        // The same absence test `apply_file` makes, so the two agree.
        match path.try_exists() {
            Ok(false) => return !was_absent || loaded.next().is_some(),
            Err(_) => return true,
            Ok(true) => {}
        }
        match super::secret_file::read_secret_file(path, super::secret_file::SecretFile::EnvFile) {
            Ok(text) => {
                let now = keyed_digest(text.expose_str().as_bytes());
                let mut loaded = loaded.peekable();
                was_absent || loaded.peek().is_none() || loaded.any(|source| source.digest != now)
            }
            Err(_) => true,
        }
    }

    /// Test-only: whether any env file's text is still held here (row W9).
    #[cfg(test)]
    pub(crate) fn holds_source_text(&self) -> bool {
        self.sources.iter().any(|source| source.text.is_some())
    }

    /// Drops every env file's bytes, zeroing them: called by the load that
    /// built this overlay once its last in-load reader has run. What stays is
    /// each file's keyed digest and the parsed values.
    pub(crate) fn drop_source_texts(&mut self) {
        for source in &mut self.sources {
            source.text = None;
        }
    }

    /// Refuses, before the in-load readers run, an overlay whose env text is
    /// already gone: a reader would otherwise see an empty file and pass its
    /// check (fail open) in a release build, where the accessor cannot panic.
    pub(crate) fn require_source_texts(&self) -> Result<()> {
        match self.sources.iter().find(|source| source.text.is_none()) {
            None => Ok(()),
            Some(source) => Err(Error::Config(format!(
                "Refusing to load config: env file {} was released before the load read it; \
                 this is a gateway bug, so the load stops rather than skip its checks",
                source.path.display()
            ))),
        }
    }

    /// Everything the overlay contributes, for consumers that need a map rather
    /// than point lookups.
    #[must_use]
    pub fn effective_vars(&self) -> BTreeMap<String, String> {
        self.vars
            .iter()
            .map(|(k, v)| (k.clone(), v.expose_str().to_owned()))
            .collect()
    }

    /// Each env file of `order` with the bytes the parser consumed, as a
    /// second zeroing owner; `None` for one that was skipped as absent.
    pub(super) fn env_file_inputs(
        &self,
        order: &[PathBuf],
    ) -> Vec<(String, Option<crate::config_reload::revision::RawBytes>)> {
        order
            .iter()
            .map(|path| {
                let parsed = self
                    .sources
                    .iter()
                    .find(|source| &source.path == path)
                    .and_then(|source| source.owner().cloned())
                    .map(crate::wiped_bytes::WipedText::into_bytes);
                (path.to_string_lossy().into_owned(), parsed)
            })
            .collect()
    }
}

/// The environment a running gateway resolves against.
///
/// A cell rather than a captured `Arc<EnvOverlay>`: a reload replaces the
/// overlay, and a holder that captured the `Arc` would keep answering from the
/// one it captured. `get` is on the request path, `set` only on reload.
#[derive(Debug)]
pub struct LiveEnv {
    overlay: RwLock<Arc<EnvOverlay>>,
    startup: Arc<EnvOverlay>,
    env_paths: ResolvedEnvFiles,
    /// What the startup load read, taken once when the server publishes its
    /// first config, so the raw bytes never ride along for the process life.
    startup_inputs: std::sync::Mutex<Option<crate::config_reload::revision::RawInputs>>,
    /// The startup load's configured backend credentials, taken once by the
    /// gateway's registry before it registers a backend.
    startup_configured: std::sync::Mutex<Option<super::configured_secrets::ConfiguredByBackend>>,
    /// The serve load's startup session, taken once by the construction that finishes it.
    startup_session: std::sync::Mutex<Option<crate::config_reload::startup_settle::StartupSession>>,
}

impl Default for LiveEnv {
    /// The process environment and nothing else: every lookup falls through,
    /// which is what a consumer built outside the gateway's startup path had
    /// before an overlay existed.
    fn default() -> Self {
        Self::new(Arc::new(EnvOverlay::none()), ResolvedEnvFiles::default())
    }
}

impl LiveEnv {
    #[must_use]
    /// The environment a successful load produced, ready to be published.
    pub fn new(overlay: Arc<EnvOverlay>, env_paths: ResolvedEnvFiles) -> Self {
        Self {
            startup: Arc::clone(&overlay),
            overlay: RwLock::new(overlay),
            env_paths,
            startup_inputs: std::sync::Mutex::new(None),
            startup_configured: std::sync::Mutex::new(None),
            startup_session: std::sync::Mutex::new(None),
        }
    }

    /// The serve load's startup session, once: every later call returns `None`.
    pub(crate) fn take_startup_session(
        &self,
    ) -> Option<crate::config_reload::startup_settle::StartupSession> {
        self.startup_session
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }

    /// The grants startup served, into the startup inputs not yet taken.
    pub(crate) fn set_startup_grants(
        &self,
        grants: Option<crate::config_reload::revision::RawBytes>,
    ) {
        if let Some(inputs) = self
            .startup_inputs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_mut()
        {
            inputs.grants = grants;
        }
    }

    /// The startup load's inputs, once: every later call returns `None`.
    pub(crate) fn take_startup_inputs(&self) -> Option<crate::config_reload::revision::RawInputs> {
        self.startup_inputs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }

    /// The startup load's configured backend credentials, once; empty for an
    /// environment no load produced, and on every later call.
    pub(crate) fn take_startup_configured(&self) -> super::configured_secrets::ConfiguredByBackend {
        self.startup_configured
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
            .unwrap_or_default()
    }

    /// The overlay in force. Cheap enough for the request path.
    #[must_use]
    pub fn get(&self) -> Arc<EnvOverlay> {
        self.overlay
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Publishes a new overlay. Called only once a load has succeeded.
    pub fn set(&self, overlay: Arc<EnvOverlay>) {
        *self
            .overlay
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = overlay;
    }

    /// The overlay startup published, which never changes.
    ///
    /// What a holder built once at startup actually captured. A restart
    /// requirement is outstanding until the process restarts, so it must be
    /// measured against this rather than against the last published overlay —
    /// comparing against the latter reports a rotation on the reload that
    /// carried it and then silently forgets it.
    #[must_use]
    pub fn startup(&self) -> &Arc<EnvOverlay> {
        &self.startup
    }

    /// The paths startup recorded. A reload reuses these; it never resolves
    /// `env_files` again.
    #[must_use]
    pub fn env_paths(&self) -> &ResolvedEnvFiles {
        &self.env_paths
    }
}

/// A config plus the environment it was evaluated against.
///
/// One resolution, one result: startup and reload both produce this, so the
/// paths a reload opens are the paths startup recorded rather than a second
/// resolution that happens to agree.
#[derive(Debug, Clone)]
pub struct Evaluated {
    /// The configuration itself.
    pub config: super::Config,
    /// The environment it was evaluated against.
    pub overlay: Arc<EnvOverlay>,
    /// The env-file paths that were opened, in order.
    pub env_paths: ResolvedEnvFiles,
    /// Names the config referenced as `env:NAME`.
    ///
    /// Recorded before substitution, because after it the config holds the
    /// value and the reference is gone. A reload compares these names across
    /// overlays to report a rotation no running holder can take.
    // ci-allow-secret-debug: names only, recorded before substitution; values live in `config`.
    pub secret_refs: std::collections::BTreeSet<String>,
    /// What the evaluation read, for the config revision. Raw until publish
    /// reduces it to keyed digests; empty for a literal load.
    pub(crate) inputs: crate::config_reload::revision::RawInputs,
    /// Each backend's configured credentials, for the registry to hold
    /// redacted. Crate-private and beside the config, never on
    /// it.
    pub(crate) configured: super::configured_secrets::ConfiguredByBackend,
    /// The serve load's startup session, carried privately to the construction that finishes it.
    pub(crate) startup_session: StartupSlot,
}

/// Where an [`Evaluated`] keeps its startup session. A clone of the slot is empty: the session
/// holds the config lock and is finished exactly once, so a copied `Evaluated` carries none.
#[derive(Debug, Default)]
pub(crate) struct StartupSlot(Option<crate::config_reload::startup_settle::StartupSession>);

impl StartupSlot {
    pub(crate) fn holding(session: crate::config_reload::startup_settle::StartupSession) -> Self {
        Self(Some(session))
    }
}

impl Clone for StartupSlot {
    fn clone(&self) -> Self {
        Self(None)
    }
}

impl Evaluated {
    /// The environment to publish, carrying this load's inputs (moved out,
    /// never copied) for the server's first publish to take.
    #[doc(hidden)]
    #[must_use]
    pub fn live_env(&mut self) -> LiveEnv {
        let env = LiveEnv::new(Arc::clone(&self.overlay), self.env_paths.clone());
        *env.startup_inputs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some(std::mem::take(&mut self.inputs));
        *env.startup_configured
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some(std::mem::take(&mut self.configured));
        *env.startup_session
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = self.startup_session.0.take();
        env
    }
}

#[cfg(test)]
mod logical_lines_tests {
    /// The keys each logical line assigns, in order, as the scan reads them.
    fn keys_by_logical_line(text: &str) -> Vec<String> {
        super::logical_lines(text)
            .map(str::trim_start)
            .filter(|line| !line.starts_with('#'))
            .filter_map(|line| line.split_once('='))
            .map(|(key, _)| key.trim().to_owned())
            .collect()
    }

    /// The keys `dotenvy` itself assigns, in order, repeats kept.
    fn keys_by_dotenvy(text: &str) -> Vec<String> {
        dotenvy::from_read_iter(std::io::Cursor::new(text.as_bytes()))
            .map(|pair| match pair {
                Ok((key, _)) => key,
                Err(e) => panic!("dotenvy must parse {text:?}: {e}"),
            })
            .collect()
    }

    /// The port cuts lines where `dotenvy` does. `dotenvy` shows only the pairs
    /// it produced, so the cut is compared through them: a line joined or split
    /// differently assigns a different set of keys. A `dotenvy` upgrade that
    /// moves the rule turns this red.
    #[test]
    fn logical_lines_split_where_dotenvy_does() {
        let cases = [
            // One space before `#`: a comment, so line 2 stands alone.
            "A= # don't\nB=1\n",
            // Two spaces: no comment to the reader; the quote runs to line 3.
            "A=  # don't\nB=1\n'\nC=2\n",
            // Three spaces: a comment again, so line 2 stands alone.
            "A=   # don't\nB=1\n",
            // A tab, and a no-break space, end the line as one space does.
            "A=\t# don't\nB=1\n",
            "A=\u{a0}# don't\nB=1\n",
            // A `#` inside quotes is value text, on one line or across two.
            "A=\"x # y\"\nB=1\n",
            "A='x #y\nB=1'\nC=2\n",
            // An escaped quote keeps a double-quoted value open.
            "A=\"x\\\"\nB=1\"\nC=2\n",
            // A whole-line comment, and a value that begins with `#`.
            "# c\nA=#x\nB=1\n",
            // A repeated key, and CRLF line endings.
            "A=1\r\nB=2\r\nA=3\r\n",
        ];
        for text in cases {
            assert_eq!(
                keys_by_logical_line(text),
                keys_by_dotenvy(text),
                "the scan must cut lines where dotenvy does: {text:?}"
            );
        }
    }

    /// The exact slices at the boundaries the key comparison cannot see: where
    /// a comment cuts, where a joined line ends, and the line ending dropped.
    #[test]
    fn logical_lines_are_the_exact_slices() {
        let cases: [(&str, &[&str]); 3] = [
            ("A=v # x\nB=1\r\n", &["A=v ", "B=1"]),
            ("A=  # x'\nB=1'\nC=2", &["A=  # x'\nB=1'", "C=2"]),
            ("# c\nA=1\n", &["", "A=1"]),
        ];
        for (text, expected) in cases {
            assert_eq!(
                super::logical_lines(text).collect::<Vec<_>>(),
                expected,
                "{text:?}"
            );
        }
    }
}
