// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What one lock says about a recorded changed file, and what the check that
//! keeps the To-do list current does with a record given the answers of the
//! lock in force and of the lock on disk.

use std::path::Path;

use super::super::lock::Lock;
use super::super::verify::{Verdict, judge};
use super::CapabilityBackend;

/// What one lock says about a file's bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Answer {
    /// The entry that owns the file approves the bytes.
    Approved,
    /// The lock refuses the bytes: the owning entry holds another digest, or
    /// no entry lists the file and its name is one the lock reserves.
    Refused,
    /// No entry lists the file, and its name is not reserved.
    NoEntry,
    /// Entries for the same file disagree on its digest.
    Ambiguous,
    /// Whether the lock lists the file cannot be told: the lock did not load,
    /// or an entry that could own the file cannot be resolved.
    Unavailable,
}

/// What the check does with one record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Action {
    Clear,
    Keep,
    /// Judge again under the lock on disk and list that judgement.
    Rebuild,
}

/// The rule: clear only when each lock on its own approves the file or lists
/// nothing for it, rebuild only when both refuse it, keep it as last judged in
/// every other case. A lock not in force answers [`Answer::Unavailable`], so
/// it never clears.
pub(crate) const fn decide(in_force: Answer, on_disk: Answer) -> Action {
    use Answer::{Approved, NoEntry, Refused};
    match (in_force, on_disk) {
        (Approved | NoEntry, Approved | NoEntry) => Action::Clear,
        (Refused, Refused) => Action::Rebuild,
        _ => Action::Keep,
    }
}

/// The entry that owns a file: its keys and approved digest.
struct Owner<'a> {
    root: &'a str,
    relative: &'a str,
    sha256: &'a str,
}

/// Which entry of `lock` owns the file `root`/`relative`: the entries whose
/// path resolves to the same file, the way the loader matches an alias. An
/// entry that cannot be resolved counts against an answer unless it cannot be
/// the file: a different file name, or a root apart from the file's root.
fn resolve_owner<'a>(
    lock: &'a Lock,
    root: &str,
    relative: &str,
) -> Result<Option<Owner<'a>>, Answer> {
    let lexical = Path::new(root).join(relative);
    let canonical = std::fs::canonicalize(&lexical).map_err(|_| Answer::Unavailable)?;
    let own_root = std::fs::canonicalize(root).ok();
    let mut owner: Option<Owner<'a>> = None;
    for (entry_root, entry_relative, resolved) in CapabilityBackend::canonical_entries(lock) {
        let path = Path::new(entry_root).join(entry_relative);
        let may_own = || {
            path.file_name() == lexical.file_name()
                && roots_overlap(own_root.as_deref(), entry_root)
        };
        match resolved {
            Some(found) if found == canonical => {}
            None if may_own() => return Err(Answer::Unavailable),
            Some(_) | None => continue,
        }
        let sha256 = lock
            .get(entry_root, entry_relative)
            .map_or("", |entry| entry.sha256.as_str());
        match &owner {
            Some(seen) if seen.sha256 != sha256 => return Err(Answer::Ambiguous),
            Some(_) => {}
            None => {
                owner = Some(Owner {
                    root: entry_root,
                    relative: entry_relative,
                    sha256,
                });
            }
        }
    }
    Ok(owner)
}

/// Whether an entry's root may hold the record's file: it contains or lies
/// inside the record's root once both are resolved. A root that cannot be
/// resolved may be the same folder by another spelling (a link), so it may.
fn roots_overlap(own_root: Option<&Path>, entry_root: &str) -> bool {
    match (own_root, std::fs::canonicalize(entry_root)) {
        (Some(own), Ok(entry)) => own.starts_with(&entry) || entry.starts_with(own),
        _ => true,
    }
}

/// What `lock` says about `bytes`, read from `root`/`relative` and known as
/// `file`, and the entry the judgement is made against (the record's own keys
/// when no entry owns the file).
pub(crate) fn answer<'a>(
    lock: &'a Lock,
    root: &'a str,
    relative: &'a str,
    file: &str,
    bytes: &[u8],
) -> (Answer, (&'a str, &'a str)) {
    match resolve_owner(lock, root, relative) {
        Err(why) => (why, (root, relative)),
        Ok(Some(owner)) => {
            // The loader's own verifier, at the owner's keys.
            let approved = judge(lock, owner.root, owner.relative, file, bytes)
                .finding
                .is_some_and(|found| found.verdict == Verdict::Approved);
            let said = if approved {
                Answer::Approved
            } else {
                Answer::Refused
            };
            (said, (owner.root, owner.relative))
        }
        Ok(None) => {
            let shadows = judge(lock, root, relative, file, bytes)
                .finding
                .is_some_and(|found| found.verdict == Verdict::Shadowing);
            let said = if shadows {
                Answer::Refused
            } else {
                Answer::NoEntry
            };
            (said, (root, relative))
        }
    }
}
