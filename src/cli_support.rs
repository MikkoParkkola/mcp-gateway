// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Used by the mcp-gateway binary; not part of the library API; no semver
//! guarantee.

#[path = "cli_support/init.rs"]
mod init;
#[path = "cli_support/plan.rs"]
mod plan;
pub use crate::secret_store::SecretPlan;
pub(crate) use init::{check_init_store, filled_init_template, write_init_files};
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

/// One discovered server's fate in an adoption, as `ConfigPlan::apply` reports it.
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

/// The checks `plan::plan_backend_literals` makes before any store opens, then each named backend's literals the
/// shared rule stores.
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
            return Err(too_large(&format!(
                "backends.{}.{}",
                backend.name, over[0].1
            )));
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
            b.literals
                .iter()
                .map(|(header, key, value)| NewSecretOwned {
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

/// The refusal when no offered server is left to adopt and one was refused: one home for its words, which the
/// planner (before any store) and `apply` (after a size skip) both print.
fn nothing_adoptable(outcomes: &[Outcome]) -> String {
    format!(
        "no discovered server could be adopted; nothing was written: {}",
        describe_skipped(outcomes)
    )
}

/// The refusal for a discovered server whose secret references do not resolve (`refused` names them).
fn unresolved_references(name: &str, refused: &[String]) -> String {
    format!(
        "discovered server \"{}\" has secret references that do not resolve: {}",
        shown(name),
        shown(&refused.join("; "))
    )
}

/// The refusal for a value the secret store cannot keep, by `field` (`backends.<name>.env.KEY`).
fn too_large(field: &str) -> String {
    format!("{field} is larger than the secret store keeps; nothing was written")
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

#[cfg(tp3)]
#[cfg(test)]
#[path = "cli_support/plan_stale_tests.rs"]
mod plan_stale_tests;
