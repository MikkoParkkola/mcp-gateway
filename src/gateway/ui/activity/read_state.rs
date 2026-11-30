// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What one Activity read carries across its pages: the join, with the
//! settings saves it has left open, and the time it began (`as_of`), against
//! which an unfinished save's age is judged. The pairing rule itself is the
//! `Joiner`'s (`admit`).

use chrono::{DateTime, FixedOffset};
use serde_json::Value;

use super::Logs;
use super::access::Access;
use super::answer::Joined;
use super::joiner::Joiner;
use super::reader::{self, Cursor, Limits, Look, Page, read_page_joined};
use super::rows::{Check, Filter, Kind, kind_of};

/// How long after its intent a save may still be running: twice the reload
/// lock's wait, a labelling rule and not a limit. A save holds both its locks
/// before it writes its intent, so neither half is a lock wait: one is the
/// staging of its secrets, against the save's deadline, and one the reload,
/// which that wait is sized to sit out. Derived, never retyped. A reload's
/// load is unbounded, so an older save is not claimed to have ended: it
/// reads `unknown`.
pub(super) const IN_PROGRESS: std::time::Duration =
    crate::config_reload::RELOAD_LOCK_WAIT.saturating_mul(2);

/// The start of a read: one clock reading taken just before its head is
/// opened, so a floor (the read holds everything appended up to it). `None`
/// on a clock that reads before 1970.
pub(super) fn read_start() -> Option<DateTime<FixedOffset>> {
    crate::clock::utc_now().ok().map(|now| now.fixed_offset())
}

/// A read's `as_of`. A new read (no token, or a restart at the head) takes
/// `start`. A continued page keeps exactly what its token carries: a read that
/// began on a clock it could not read has no start, and its later pages have
/// none either, so their unfinished saves still read `unknown` instead of
/// being aged from a page that began later.
pub(super) fn as_of(
    continued: Option<&Cursor>,
    start: Option<DateTime<FixedOffset>>,
) -> Option<DateTime<FixedOffset>> {
    match continued {
        Some(cursor) => cursor
            .as_of
            .as_deref()
            .and_then(|t| DateTime::parse_from_rfc3339(t).ok()),
        None => start,
    }
}

/// A `config_save` row's `save_outcome`, judged as of the read's start:
/// `in_progress` while the intent is younger than [`IN_PROGRESS`] at `as_of`
/// (an intent stamped after it is of age zero), else `unknown`. An untimed
/// intent, or a read with no start, reads `unknown`: the row then says less,
/// never that a save may still be running. Other rows are left as they are;
/// a receipt is no read and stamps nothing.
pub(super) fn stamp(row: &mut Value, line: &reader::Line, as_of: Option<DateTime<FixedOffset>>) {
    if kind_of(line) != Some(Kind::ConfigSave) {
        return;
    }
    let Some(row) = row.as_object_mut() else {
        return;
    };
    let written = line
        .entry
        .get("timestamp")
        .and_then(Value::as_str)
        .and_then(|t| DateTime::parse_from_rfc3339(t).ok());
    let running = as_of.zip(written).is_some_and(|(start, written)| {
        start
            .signed_duration_since(written)
            .to_std()
            .map_or(true, |age| age < IN_PROGRESS)
    });
    let word = if running { "in_progress" } else { "unknown" };
    row.insert("save_outcome".into(), word.into());
}

/// One page of the list, read from `cursor` with a join of its own that
/// starts with the saves the cursor left open. Returns the page, each kept
/// line's join, and the join itself (its counts, the saves still open).
pub(super) fn list_read<'c, 's>(
    logs: &Logs,
    check: &'c Check<'s>,
    access: &Access,
    filter: &Filter,
    limits: Limits,
    cursor: Option<&Cursor>,
) -> std::io::Result<(Page, Vec<Joined>, Joiner<'c, 's>)> {
    let mut seeded = Joiner::new(check);
    if let Some(cursor) = cursor {
        seeded.seed_open(&cursor.open);
    }
    let joiner = std::cell::RefCell::new(seeded);
    let mut answers: Vec<Joined> = Vec::new();
    let mut fold = |line: &reader::Line, above: u64| {
        joiner.borrow_mut().observe(line, above);
    };
    let keep = |line: &reader::Line, seen: reader::Seen| {
        let Some((kind, this)) = joiner.borrow_mut().admit(line, seen, access) else {
            return false;
        };
        let hit = filter.matches(line, kind, &this);
        if hit {
            answers.push(this);
        }
        hit
    };
    let look = if cursor.is_some() {
        Look::Fold(&mut fold)
    } else {
        Look::Carried(reader::Seen {
            above: 0,
            head_covered: true,
        })
    };
    let page = read_page_joined(
        &logs.invocation,
        logs.governance.as_deref(),
        cursor,
        limits,
        look,
        keep,
    )?;
    Ok((page, answers, joiner.into_inner()))
}

#[cfg(tp5)]
#[cfg(test)]
#[path = "read_state_tests.rs"]
mod tests;
