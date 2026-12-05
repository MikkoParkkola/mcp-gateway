// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Used by the mcp-gateway binary; not part of the library API; no semver
//! guarantee.

#[path = "cli_support/init.rs"]
mod init;
#[path = "cli_support/plan.rs"]
mod plan;
pub use crate::secret_store::SecretPlan;
pub(crate) use init::write_init_files;
pub(crate) use plan::{plan_adopt_literals, plan_backend_literals};

/// Whether `c` is a Unicode format character (general category Cf): bidi
/// overrides, zero-width marks and their kin, which reorder or hide the
/// text around them on a terminal.
#[must_use]
pub fn is_format_char(c: char) -> bool {
    matches!(
        c,
        '\u{00ad}'
            | '\u{0600}'..='\u{0605}'
            | '\u{061c}'
            | '\u{06dd}'
            | '\u{070f}'
            | '\u{0890}'..='\u{0891}'
            | '\u{08e2}'
            | '\u{180e}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206f}'
            | '\u{feff}'
            | '\u{fff9}'..='\u{fffb}'
            | '\u{110bd}'
            | '\u{110cd}'
            | '\u{13430}'..='\u{1343f}'
            | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}'
            | '\u{e0001}'
            | '\u{e0020}'..='\u{e007f}'
    )
}

/// Whether `c` can hide, reorder or break the text around it on a terminal:
/// a control (Cc), a format character (Cf) or a line or paragraph separator
/// (Zl, Zp).
#[must_use]
pub fn is_hidden_char(c: char) -> bool {
    c.is_control() || is_format_char(c) || matches!(c, '\u{2028}' | '\u{2029}')
}

/// Text from a client config, escaped for a terminal. Only [`shown`] makes
/// one, and it can only be printed. The type guides single escaping: a
/// renderer whose line helper takes a `Shown` cannot be handed raw text. It
/// does not forbid `shown(&x.to_string())`, which would escape twice, so a
/// caller passes raw text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shown(String);

impl std::fmt::Display for Shown {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// `text` with every hidden character (see [`is_hidden_char`]) written as
/// `\u{..}`, and every backslash of a run that ends right before `u{` or a
/// hidden character doubled, so every `\u{..}` on screen is one this wrote:
/// a name spelling `\u{1b}` out reads `\\u{1b}`. Every other backslash is
/// kept, so a Windows path reads as it is. The last step before printing: summarize, redact or parse first.
#[must_use]
pub fn shown(text: &str) -> Shown {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(c) = rest.chars().next() {
        if c == '\\' {
            // A whole backslash run at once: every backslash of a run gets
            // the same answer, so it is found once and the run copied, in
            // time linear in its length.
            let after = rest.trim_start_matches('\\');
            let unit = if escapes_next(after) { "\\\\" } else { "\\" };
            for _ in 0..rest.len() - after.len() {
                out.push_str(unit);
            }
            rest = after;
            continue;
        }
        if is_hidden_char(c) {
            out.extend(c.escape_unicode());
        } else {
            out.push(c);
        }
        rest = &rest[c.len_utf8()..];
    }
    Shown(out)
}

/// Whether a backslash run followed by `after` must be doubled: `after`
/// starts with `u{` or a hidden character. Every backslash of such a run is
/// doubled, so on screen an odd run before `u{` is always an escape `shown`
/// wrote and an even run is literal text: no two texts print alike.
fn escapes_next(after: &str) -> bool {
    after.starts_with("u{") || after.chars().next().is_some_and(is_hidden_char)
}

/// Whether [`shown`] would print `text` unchanged: a runnable command that
/// it would alter is withheld rather than shown altered.
#[must_use]
pub fn shows_unchanged(text: &str) -> bool {
    !text.chars().any(is_hidden_char) && !text.contains("\\u{")
}

/// `raw` as safe display text: without controls (Cc), formats (Cf: bidi
/// overrides, zero-width marks) or line and paragraph separators (Zl, Zp),
/// trimmed and capped at `cap` characters, with whether the cap cut it; `None`
/// when nothing is left. A peer picks these strings, so they must not be able
/// to reorder or hide what is shown. No Unicode normalization: format
/// characters are already gone, and display text needs no dependency for it.
pub(crate) fn display_text(raw: &str, cap: usize) -> Option<(String, bool)> {
    let kept: String = raw.chars().filter(|&c| !is_hidden_char(c)).collect();
    let kept = kept.trim();
    if kept.is_empty() {
        return None;
    }
    Some((kept.chars().take(cap).collect(), kept.chars().count() > cap))
}

/// One discovered server's fate in [`adopt_literals`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Written as a backend; its literal values went to the secret store.
    Adopted {
        /// The backend name.
        name: String,
    },
    /// Left out: each reason code with the field it names, never a value.
    Skipped {
        /// The server name as the client file has it.
        name: String,
        /// `(reason code, field)` pairs, sorted by field.
        reasons: Vec<(&'static str, String)>,
        /// Whether a rule left it out or it was refused.
        skip: Skip,
    },
}

/// Why a server was left out. A run whose only skips are by rule is a
/// successful import of nothing; a refusal with nothing adopted fails it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Skip {
    /// Left out by a rule every import applies, not for a fault of the
    /// server: the entry named like `capabilities.name`, usually the
    /// gateway's own export.
    ByRule,
    /// The server cannot be adopted as it stands.
    Refused,
}

/// What [`adopt_literals`] put into the config, and the secret entries it
/// created for it. Settle it with the write's result ([`Adoption::settle`]).
/// Dropped unsettled, it keeps the entries (they may already be named by a
/// saved file); an `Err` from [`adopt_literals`] has already removed them.
#[must_use = "settle the secret entries after the write"]
pub struct Adoption {
    /// One per offered server, in input order.
    pub outcomes: Vec<Outcome>,
    secrets: Option<crate::secret_store::PendingSecrets>,
}

impl Adoption {
    /// Settles the entries by the config write's result: saved keeps them, an
    /// error deletes them. The writer's last fallible step is the atomic
    /// rename, so its `Err` means the old file is still in place and nothing
    /// names them.
    pub fn settle(mut self, saved: &Result<(), String>) {
        let Some(pending) = self.secrets.take() else {
            return;
        };
        if saved.is_ok() {
            pending.keep();
            return;
        }
        let kept = pending.discard();
        if !kept.is_empty() {
            // They stay indexed, so the unused listing shows them.
            tracing::warn!(
                not_removed = kept.len(),
                "secret entries of a discover write that was not saved could not be removed"
            );
        }
    }
}

impl Drop for Adoption {
    fn drop(&mut self) {
        // Unsettled means an unwind somewhere after the edit returned: before
        // the rename or after it (printing a note after the save, say). This
        // side cannot tell which, and a saved file may name these entries,
        // so they are kept; with no file naming them they list as unused.
        if let Some(pending) = self.secrets.take() {
            pending.abandon();
        }
    }
}

/// Puts each adoptable server in `servers` into `config` as a backend, with
/// each `env` and header value the shared rule stores
/// ([`crate::config::secret_values::stores_discovered_value`]) moved to the
/// secret store and only its reference written; any other value (`DEBUG=1`)
/// is written as given. Runs inside the config writer's edit, under its
/// lock; the vault lock is taken inside it, in the ratified order.
///
/// A server is skipped, with its reasons, when it is named like
/// `capabilities.name`, its name is not a valid backend name or repeats an
/// earlier one, the shared adopt rule refuses it, or a literal value is
/// larger than the store keeps. A template (`${NAME}`) and an empty value
/// are copied as written. All literals go to the store in one save, and no
/// store is opened when there are none.
///
/// # Errors
///
/// A message ready to print, after removing any entry this call created:
/// every offered server was skipped, the secret store refused, or an
/// adopted backend's references would not resolve.
pub fn adopt_literals(
    destination: &std::path::Path,
    config: &mut crate::config::Config,
    servers: &[crate::discovery::DiscoveredServer],
) -> Result<Adoption, String> {
    let dir = destination
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."));
    let choice = config.secrets.store;
    adopt_with(config, servers, || {
        let refused = |e: crate::secret_store::StoreError| store_refused(choice, &e);
        let chosen = crate::secret_store::choose_store(choice, dir).map_err(refused)?;
        let vault = crate::secret_store::Vault::for_config_dir(dir).map_err(refused)?;
        Ok((vault, chosen.store))
    })
}

/// Moves each literal of the backends `names` in `config` that the shared
/// rule stores to the secret store, in one save, and puts its reference in
/// place: a credential-named env value and any header value, at least the
/// redactor's short-value bound long ([`crate::config::secret_values`]),
/// never a reference, a template, or a field (`env.KEY`, `headers.NAME`)
/// listed in `keep_as_text`, which applies to every named backend. Runs
/// inside the CLI writer's edit, under its lock, after the backends are in
/// `config`; settle the [`Adoption`] with the write's result. Also returns
/// each stored field (`backends.<name>.env.KEY`) with its reference, in
/// order, never a value. No store is opened when nothing is stored.
///
/// # Errors
///
/// A message ready to print, after removing any entry this call created: a
/// name `config` lacks, a `keep_as_text` field no named backend has, a store
/// that could not be opened or refused, or a value larger than it keeps.
pub fn store_backend_literals(
    destination: &std::path::Path,
    config: &mut crate::config::Config,
    names: &[&str],
    keep_as_text: &[String],
) -> Result<(Adoption, Vec<(String, String)>), String> {
    let dir = destination
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."));
    let choice = config.secrets.store;
    store_backend_with(config, names, keep_as_text, || {
        let refused = |e: crate::secret_store::StoreError| store_refused(choice, &e);
        let chosen = crate::secret_store::choose_store(choice, dir).map_err(refused)?;
        let vault = crate::secret_store::Vault::for_config_dir(dir).map_err(refused)?;
        Ok((vault, chosen.store))
    })
}

/// The checks [`store_backend_with`] makes before any store opens, then each named backend's literals the shared
/// rule stores: the front half that `plan::plan_backend_literals` shares with it.
fn backend_candidates(
    config: &crate::config::Config,
    names: &[&str],
    keep_as_text: &[String],
) -> Result<Vec<Candidate>, String> {
    let mut candidates = Vec::with_capacity(names.len());
    let mut known = std::collections::HashSet::new();
    for (outcome, name) in names.iter().enumerate() {
        // A name given twice would store its values twice, the second set
        // replacing the first's references and leaving those entries unused.
        if names[..outcome].contains(name) {
            return Err(format!(
                "backend '{name}' is named twice; nothing was written"
            ));
        }
        let Some(backend) = config.backends.get(*name) else {
            return Err(format!("no backend named '{name}' to store values for"));
        };
        // A value the shared rule refuses (a literal default, literal text
        // beside a template) is refused here too, by field and code, before
        // any store opens: kept, it would reach gateway.yaml as text.
        let refused: Vec<String> = crate::config::secret_values::literal_refusals(backend)
            .into_iter()
            .map(|(code, field)| format!("{code} ({field})"))
            .collect();
        if !refused.is_empty() {
            return Err(format!(
                "backend '{name}' holds values written as text that may be secrets: {}; nothing was written",
                refused.join(", ")
            ));
        }
        for (header, map) in [(false, &backend.env), (true, &backend.headers)] {
            known.extend(map.keys().map(|key| field_of(header, key)));
        }
        candidates.push(Candidate {
            outcome,
            name: (*name).to_owned(),
            backend: backend.clone(),
            literals: stored_literals(backend, keep_as_text),
        });
    }
    // A field to keep that no named backend has is a typo: refused, so it
    // never silently stores what the operator asked to keep.
    if let Some(missing) = keep_as_text.iter().find(|f| !known.contains(*f)) {
        return Err(format!(
            "--keep-as-text {missing}: no such field; nothing was written"
        ));
    }
    Ok(candidates)
}

/// [`store_backend_literals`] over a store that `open` provides, once, and
/// only when there is a value to store.
pub(crate) fn store_backend_with(
    config: &mut crate::config::Config,
    names: &[&str],
    keep_as_text: &[String],
    open: impl FnOnce() -> Result<Opened, String>,
) -> Result<(Adoption, Vec<(String, String)>), String> {
    let mut candidates = backend_candidates(config, names, keep_as_text)?;
    let outcomes = names
        .iter()
        .map(|name| Outcome::Adopted {
            name: (*name).to_owned(),
        })
        .collect();
    if candidates.iter().all(|c| c.literals.is_empty()) {
        let adoption = Adoption {
            outcomes,
            secrets: None,
        };
        return Ok((adoption, Vec::new()));
    }
    let (vault, store) = open()?;
    let over = candidates.iter().find_map(|c| {
        c.literals
            .iter()
            .find(|(_, _, value)| value.len() > store.limit())
            .map(|(header, key, _)| format!("backends.{}.{}", c.name, field_of(*header, key)))
    });
    if let Some(field) = over {
        return Err(too_large(&field));
    }
    let fields: Vec<(usize, bool, String)> = candidates
        .iter()
        .enumerate()
        .flat_map(|(at, c)| c.literals.iter().map(move |(h, k, _)| (at, *h, k.clone())))
        .collect();
    let pending = store_literals(config.secrets.store, vault, store, &mut candidates)?;
    let stored = fields
        .into_iter()
        .map(|(at, header, key)| {
            let c = &candidates[at];
            let map = if header {
                &c.backend.headers
            } else {
                &c.backend.env
            };
            (
                format!("backends.{}.{}", c.name, field_of(header, &key)),
                map.get(&key).cloned().unwrap_or_default(),
            )
        })
        .collect();
    for candidate in candidates {
        config.backends.insert(candidate.name, candidate.backend);
    }
    Ok((
        Adoption {
            outcomes,
            secrets: pending,
        },
        stored,
    ))
}

/// The `(header?, key, value)` literals of `backend` the shared rule stores,
/// env before headers, each sorted by key; fields in `keep_as_text` stay.
fn stored_literals(
    backend: &crate::config::BackendConfig,
    keep_as_text: &[String],
) -> Vec<(bool, String, String)> {
    use crate::config::secret_values::{
        Syntax, ValueClass, classify, stores_env_value, stores_header_value,
    };
    let mut literals = Vec::new();
    for (header, map) in [(false, &backend.env), (true, &backend.headers)] {
        let mut keys: Vec<&String> = map.keys().collect();
        keys.sort();
        for key in keys {
            let value = &map[key];
            let by_rule = if header {
                stores_header_value(value)
            } else {
                stores_env_value(key, value)
            };
            if classify(value, &Syntax::Dollar) == Ok(ValueClass::Stored)
                && by_rule
                && !keep_as_text.contains(&field_of(header, key))
            {
                literals.push((header, key.clone(), value.clone()));
            }
        }
    }
    literals
}

pub(crate) type Opened = (
    crate::secret_store::Vault,
    std::sync::Arc<dyn crate::secret_store::SecretStore + Send + Sync>,
);

pub(crate) fn store_refused(
    choice: crate::config::SecretStoreChoice,
    error: &crate::secret_store::StoreError,
) -> String {
    format!(
        "secrets.store ({}) refused the discovered values; nothing was written: {error}",
        crate::secret_store::choice_str(choice)
    )
}

/// [`adopt_literals`] over a store that `open` provides, once, and only
/// when there is a literal to save.
pub(crate) fn adopt_with(
    config: &mut crate::config::Config,
    servers: &[crate::discovery::DiscoveredServer],
    open: impl FnOnce() -> Result<Opened, String>,
) -> Result<Adoption, String> {
    let (mut outcomes, mut candidates) = classify(config, servers);

    let opened = if candidates.iter().any(|c| !c.literals.is_empty()) {
        Some(open()?)
    } else {
        None
    };
    if let Some((_, store)) = &opened {
        // A value the store cannot keep skips its server, not the import.
        let limit = store.limit();
        candidates.retain(|candidate| kept_by_size(candidate, &mut outcomes, limit));
    }
    let refused = any_refused(&outcomes);
    // Nothing adopted fails the run only when a server was refused; a run
    // whose only finds were left out by rule writes nothing and succeeds.
    if candidates.is_empty() && refused {
        return Err(nothing_adoptable(&outcomes));
    }

    // Outside an `Adoption` until the end: an `Err` before then drops it
    // undecided, which removes the entries, since no config names them.
    let pending = match opened {
        Some((vault, store)) => {
            store_literals(config.secrets.store, vault, store, &mut candidates)?
        }
        None => None,
    };
    // B3's backstop: a literal is now a fresh reference and a template is
    // not checked, so this should never refuse.
    let overlay = config.env_overlay();
    for Candidate { name, backend, .. } in &candidates {
        backend
            .check_secret_references(name, &overlay)
            .map_err(|refused| unresolved_references(name, &refused))?;
    }
    for Candidate { name, backend, .. } in candidates {
        config.backends.insert(name, backend);
    }
    Ok(Adoption {
        outcomes,
        secrets: pending,
    })
}

/// Each server's fate under the shared rule, before any store is opened:
/// the outcomes in input order, and the servers that passed with their
/// literal values.
fn classify(
    config: &crate::config::Config,
    servers: &[crate::discovery::DiscoveredServer],
) -> (Vec<Outcome>, Vec<Candidate>) {
    let mut outcomes = Vec::with_capacity(servers.len());
    // Adoptable so far: the outcome index, the name, the backend, and its
    // literal values as (header?, key, value).
    let mut candidates: Vec<Candidate> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for server in servers {
        let name = server.name.clone();
        let mut reasons: Vec<(&'static str, String)> = Vec::new();
        if name == config.capabilities.name {
            reasons.push(("capabilities_name", "name".to_owned()));
        } else if crate::config::backend_add::validate_backend_name(&name).is_err() {
            reasons.push(("invalid_name", "name".to_owned()));
        } else if seen.contains(&name) {
            // The first adoptable find of a name wins, as discovery's own
            // dedup does.
            reasons.push(("duplicate_name", "name".to_owned()));
        }
        reasons.extend(
            crate::discovery::adopt::refusals(server)
                .into_iter()
                .map(|(refusal, field)| (refusal.code(), field)),
        );
        if !reasons.is_empty() {
            reasons.sort_by(|a, b| a.1.cmp(&b.1));
            let skip = if reasons.iter().all(|(code, _)| *code == "capabilities_name") {
                Skip::ByRule
            } else {
                Skip::Refused
            };
            outcomes.push(Outcome::Skipped {
                name,
                reasons,
                skip,
            });
            continue;
        }
        seen.insert(name.clone());
        let backend = server.to_backend_config();
        let mut literals = Vec::new();
        for (header, map) in [(false, &backend.env), (true, &backend.headers)] {
            for (key, value) in map {
                if crate::config::secret_values::stores_discovered_value(header, key, value) {
                    literals.push((header, key.clone(), value.clone()));
                }
            }
        }
        candidates.push(Candidate {
            outcome: outcomes.len(),
            name: name.clone(),
            backend,
            literals,
        });
        outcomes.push(Outcome::Adopted { name });
    }
    (outcomes, candidates)
}

/// Saves every candidate's literals in one batch and puts each reference in
/// its place. `None` when there is no literal. The pending save is returned
/// undecided: an `Err` after this drops it, which removes the entries.
fn store_literals(
    choice: crate::config::SecretStoreChoice,
    vault: crate::secret_store::Vault,
    store: std::sync::Arc<dyn crate::secret_store::SecretStore + Send + Sync>,
    candidates: &mut [Candidate],
) -> Result<Option<crate::secret_store::PendingSecrets>, String> {
    use crate::secret_store::{LOCK_WAIT, NewSecretOwned, SaveError, create_secrets};

    let literals: Vec<NewSecretOwned> = candidates
        .iter()
        .flat_map(|c| {
            c.literals
                .iter()
                .map(|(header, key, value)| NewSecretOwned {
                    field: format!("backends.{}.{}", c.name, field_of(*header, key)),
                    value: crate::wiped_bytes::WipedBytes::new(value.clone().into_bytes()),
                })
        })
        .collect();
    if literals.is_empty() {
        return Ok(None);
    }
    let pending = create_secrets(
        vault,
        store,
        &literals,
        std::time::Instant::now() + LOCK_WAIT,
    )
    .map_err(|error| match error {
        SaveError::Refused(e) | SaveError::Store(e) => store_refused(choice, &e),
        SaveError::Commit(never) => match never {},
    })?;
    // References come back in input order: the same walk as above.
    // A short list would leave a literal as text: refuse instead.
    if pending.refs().len() != literals.len() {
        return Err("the secret store returned fewer references than values; \
             nothing was written"
            .to_owned());
    }
    let mut references = pending.refs().iter();
    for candidate in candidates.iter_mut() {
        for (header, key, _) in &candidate.literals {
            let map = if *header {
                &mut candidate.backend.headers
            } else {
                &mut candidate.backend.env
            };
            if let Some(reference) = references.next() {
                map.insert(key.clone(), reference.clone());
            }
        }
    }
    Ok(Some(pending))
}

/// What `ConfigPlan::apply`'s store step did: the entries it created (undecided), the planned backends it kept, in
/// plan order, the names of those a value too large for the store skipped, and the final outcomes.
pub(crate) struct Stored {
    pub(crate) pending: Option<crate::secret_store::PendingSecrets>,
    pub(crate) kept: Vec<crate::secret_store::PlannedBackend>,
    pub(crate) skipped: Vec<String>,
    pub(crate) outcomes: Vec<Outcome>,
}

/// `ConfigPlan::apply`'s store step: open the store through `open` only when the plan holds a literal, check every
/// value against the store's limit before any entry is created (an oversized value refuses a backend from `add` or
/// `setup`, and skips an adopted server with its reason), then create the kept backends' entries in one save. The
/// references come back in `kept`'s literal order.
pub(crate) fn store_planned(
    choice: crate::config::SecretStoreChoice,
    plan: &SecretPlan,
    open: impl FnOnce() -> Result<Opened, String>,
) -> Result<Stored, String> {
    use crate::secret_store::{LOCK_WAIT, NewSecretOwned, SaveError, create_secrets};

    let mut outcomes = plan.outcomes().to_vec();
    let planned = plan.backends();
    if planned.iter().all(|b| b.literals.is_empty()) {
        return Ok(Stored {
            pending: None,
            kept: planned.to_vec(),
            skipped: Vec::new(),
            outcomes,
        });
    }
    let (vault, store) = open()?;
    let limit = store.limit();
    let mut kept = Vec::with_capacity(planned.len());
    let mut skipped = Vec::new();
    for backend in planned {
        let mut over: Vec<(&'static str, String)> = backend
            .literals
            .iter()
            .filter(|(_, _, value)| value.len() > limit)
            .map(|(header, key, _)| ("value_too_large", field_of(*header, key)))
            .collect();
        if over.is_empty() {
            kept.push(backend.clone());
            continue;
        }
        over.sort_by(|a, b| a.1.cmp(&b.1));
        let Some(at) = backend.outcome else {
            return Err(too_large(&format!("backends.{}.{}", backend.name, over[0].1)));
        };
        // A value the store cannot keep skips its server, not the import.
        outcomes[at] = Outcome::Skipped {
            name: backend.name.clone(),
            reasons: over,
            skip: Skip::Refused,
        };
        skipped.push(backend.name.clone());
    }
    if !outcomes.is_empty() && kept.is_empty() && any_refused(&outcomes) {
        return Err(nothing_adoptable(&outcomes));
    }
    let literals: Vec<NewSecretOwned> = kept
        .iter()
        .flat_map(|b| {
            b.literals.iter().map(|(header, key, value)| NewSecretOwned {
                field: format!("backends.{}.{}", b.name, field_of(*header, key)),
                value: crate::wiped_bytes::WipedBytes::new(value.clone().into_bytes()),
            })
        })
        .collect();
    let pending = if literals.is_empty() {
        None
    } else {
        let pending = create_secrets(
            vault,
            store,
            &literals,
            std::time::Instant::now() + LOCK_WAIT,
        )
        .map_err(|error| match error {
            SaveError::Refused(e) | SaveError::Store(e) => store_refused(choice, &e),
            SaveError::Commit(never) => match never {},
        })?;
        // A short list would leave a literal as text: refuse (dropping `pending` removes the entries).
        if pending.refs().len() != literals.len() {
            return Err("the secret store returned fewer references than values; \
                 nothing was written"
                .to_owned());
        }
        Some(pending)
    };
    Ok(Stored {
        pending,
        kept,
        skipped,
        outcomes,
    })
}

/// The refusal when no offered server is left to adopt and one was refused: one home for its words, which both the
/// adoption that writes today and the plan-then-apply adoption print.
fn nothing_adoptable(outcomes: &[Outcome]) -> String {
    format!(
        "no discovered server could be adopted; nothing was written: {}",
        describe_skipped(outcomes)
    )
}

/// The refusal for a discovered server whose secret references do not resolve (`refused` names them): one home for
/// its words, shared as [`nothing_adoptable`]'s are.
fn unresolved_references(name: &str, refused: &[String]) -> String {
    format!(
        "discovered server \"{}\" has secret references that do not resolve: {}",
        shown(name),
        shown(&refused.join("; "))
    )
}

/// The refusal for a value the secret store cannot keep, by `field` (`backends.<name>.env.KEY`): one home for its
/// words, shared by the write of today and `apply`.
fn too_large(field: &str) -> String {
    format!("{field} is larger than the secret store keeps; nothing was written")
}

/// Whether `candidate` keeps its place under a store that keeps `limit` bytes: a value over it skips the server,
/// its outcome naming each such field (`value_too_large`), sorted by field.
fn kept_by_size(candidate: &Candidate, outcomes: &mut [Outcome], limit: usize) -> bool {
    let mut over: Vec<(&'static str, String)> = candidate
        .literals
        .iter()
        .filter(|(_, _, value)| value.len() > limit)
        .map(|(header, key, _)| ("value_too_large", field_of(*header, key)))
        .collect();
    if over.is_empty() {
        return true;
    }
    over.sort_by(|a, b| a.1.cmp(&b.1));
    outcomes[candidate.outcome] = Outcome::Skipped {
        name: candidate.name.clone(),
        reasons: over,
        skip: Skip::Refused,
    };
    false
}

/// Whether any outcome is a refusal, not a skip by rule.
fn any_refused(outcomes: &[Outcome]) -> bool {
    outcomes.iter().any(|outcome| {
        matches!(
            outcome,
            Outcome::Skipped {
                skip: Skip::Refused,
                ..
            }
        )
    })
}

/// A server that passed the rule, before its literals are stored.
struct Candidate {
    outcome: usize,
    name: String,
    backend: crate::config::BackendConfig,
    literals: Vec<(bool, String, String)>,
}

/// `env.KEY` or `headers.KEY`.
fn field_of(header: bool, key: &str) -> String {
    format!("{}.{key}", if header { "headers" } else { "env" })
}

/// `"name": code (field), ...; ...` for every skipped server: codes and
/// field names only, escaped so no control or bidi character reaches a
/// terminal.
#[must_use]
pub fn describe_skipped(outcomes: &[Outcome]) -> String {
    use std::fmt::Write as _;
    // Built by writes of literals and `shown` parts only, so the discovery
    // output guard judges every piece of the result.
    let mut text = String::new();
    for outcome in outcomes {
        let Outcome::Skipped { name, reasons, .. } = outcome else {
            continue;
        };
        if !text.is_empty() {
            text.push_str("; ");
        }
        let _ = write!(text, "\"{}\": ", shown(name));
        for (i, (code, field)) in reasons.iter().enumerate() {
            if i > 0 {
                text.push_str(", ");
            }
            let _ = write!(text, "{code} ({})", shown(field));
        }
    }
    text
}

#[cfg(tp3)]
#[cfg(test)]
#[path = "cli_support_tests.rs"]
mod tests;

#[cfg(tp3)]
#[cfg(test)]
#[path = "cli_support_shown_tests.rs"]
mod shown_tests;

#[cfg(tp3)]
#[cfg(test)]
#[path = "cli_support_store_tests.rs"]
mod store_tests;

#[cfg(tp3)]
#[cfg(test)]
#[path = "cli_support/init_store_tests.rs"]
mod init_store_tests;

#[cfg(tp3)]
#[cfg(test)]
#[path = "cli_support/plan_tests.rs"]
mod plan_tests;
