// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The join of delivery records to calls, held for one read (a page, or all
//! the passes of one export).
//!
//! A delivery sits newer than its call, so a newest-first scan meets it first
//! and holds it in a bounded map until the call arrives. Nothing the map
//! forgets is ever restored: an evicted trace keeps a tombstone with the
//! reason, and a read that outgrows the tombstones says so for every call
//! after it. A record that has been joined to a call row moves to a separate
//! set, so completed traces do not use up the bounds meant for the unresolved
//! ones; a second record for a joined trace reopens it as a duplicate.

use std::collections::{HashMap, HashSet, VecDeque};

use serde_json::{Map, Value, json};

use super::access::Access;
use super::answer::{
    DELIVERY_WINDOW, Delivery, Effect, Findings, Joined, MAX_EVICTED, MAX_JOINED, MAX_PENDING,
    Searched, Why,
};
use super::reader::{Line, Which};
use super::rows::{Check, Kind, NOT_A_CALL, kind_of, save_intent_id};
use crate::security::transparency_log::signature::SignatureState;

pub(super) use super::reader::Seen;

/// Where the first line seen that failed integrity and names no trace sits.
/// First seen is not always the newest: a cursor's look-above folds earlier
/// records forward, so a page and an export may report different lines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Position {
    segment: u64,
    offset: Option<u64>,
}

impl Position {
    /// The manifest and list field: the log, segment and byte offset (null for
    /// a record the writer just announced).
    pub(super) fn to_json(self) -> Value {
        json!({"log": "invocation", "segment": self.segment, "offset": self.offset})
    }
}

/// What is held for one trace. Each entry carries `near`: the largest `above`
/// (bytes of log above the line) among its records, which is the record nearest
/// the calls below it. A call reaches the entry only when it lies within
/// `DELIVERY_WINDOW` of that record.
enum Held {
    One(Delivery, u64),
    Bad(Why, u64),
}

impl Held {
    fn near(&self) -> u64 {
        match self {
            Self::One(_, near) | Self::Bad(_, near) => *near,
        }
    }
}

/// The join state of one read.
pub(super) struct Joiner<'a, 's> {
    check: &'a Check<'s>,
    pending: HashMap<String, Held>,
    /// Insertion order of `pending`, oldest first. An entry that left `pending`
    /// (joined) stays until it reaches the front or the queue is compacted.
    order: VecDeque<String>,
    /// Records already joined to a call row, by trace.
    joined: HashMap<String, (Delivery, u64)>,
    evicted: HashMap<String, (Why, u64)>,
    overflowed: bool,
    /// The first line seen that failed its integrity check and names no usable
    /// trace: older calls left without a delivery cannot rule it out.
    unattributed: Option<Position>,
    /// The largest `above` among the untraceable failures seen.
    unattributed_near: u64,
    /// Set by the last `join` when the call's trace had a record held beyond the window.
    last_beyond: bool,
    /// Admitted calls whose trace has a record held beyond the delivery window.
    pub(super) delivery_beyond_window: usize,
    /// Admitted calls joined incomplete, or unfinished with no record.
    pub(super) join_incomplete: usize,
    /// Calls whose record failed the trust rule or was duplicated.
    pub(super) answer_integrity_failed: usize,
    /// The intent ids of settings saves whose outcome this read has passed
    /// and whose intent it has not reached yet: newest first, an outcome is
    /// met before its intent. Not capped: the writer serialises saves, so a
    /// handful at most, and only a hand-edited log can grow it.
    open: HashSet<String>,
}

fn str_of<'a>(entry: &'a Value, key: &str) -> Option<&'a str> {
    entry.get(key).and_then(Value::as_str)
}

/// The line's trace id, when it is a non-empty string.
fn usable_trace(line: &Line) -> Option<&str> {
    str_of(&line.entry, "trace_id").filter(|t| !t.is_empty())
}

/// The longest a finding's text field is kept: the writer's kinds and parts
/// are short closed sets, so a longer value is not one of them.
const FINDING_FIELD_MAX: usize = 128;

/// One finding as the writer shapes it, and no more: `kind`, `severity` and
/// `where`, each only when it is a string, so a record carrying anything else
/// (a payload, a nested object) never reaches a row or a manifest.
fn project_finding(finding: &Value) -> Option<Value> {
    let object = finding.as_object()?;
    let kept: Map<String, Value> = ["kind", "severity", "where"]
        .into_iter()
        .filter_map(|key| {
            let text = object.get(key)?.as_str()?;
            let capped: String = text.chars().take(FINDING_FIELD_MAX).collect();
            Some((key.to_string(), Value::String(capped)))
        })
        .collect();
    Some(Value::Object(kept))
}

/// The bounded projection of a delivery record.
fn project(entry: &Value, unverifiable: bool) -> Delivery {
    let effect = match str_of(entry, "response_effect").and_then(Effect::parse) {
        Some(e @ (Effect::Delivered | Effect::Annotated | Effect::Rewritten | Effect::Refused)) => {
            e
        }
        _ => Effect::Unknown,
    };
    let findings = match entry.get("response_findings") {
        Some(Value::Array(list)) => Findings::Scanned {
            list: list.iter().take(32).filter_map(project_finding).collect(),
            total: entry.get("response_findings_total").and_then(Value::as_u64),
        },
        Some(Value::Null) => Findings::NotScanned,
        _ => Findings::NotRecorded,
    };
    Delivery {
        effect,
        findings,
        unverifiable,
    }
}

/// Why a line was edited: a failed hash or signature, or a missing signature
/// after signing began. A plain unsigned line, one written before signing, is
/// not tampering: legacy rows carry trace ids too.
fn why_edited(state: SignatureState, integrity: Option<&str>) -> Option<Why> {
    match state {
        SignatureState::Invalid if integrity == Some("sig_missing") => Some(Why::Unsigned),
        SignatureState::Invalid => Some(Why::Invalid),
        _ => None,
    }
}

impl<'a, 's> Joiner<'a, 's> {
    pub(super) fn new(check: &'a Check<'s>) -> Self {
        Self {
            check,
            pending: HashMap::new(),
            order: VecDeque::new(),
            joined: HashMap::new(),
            evicted: HashMap::new(),
            overflowed: false,
            unattributed: None,
            unattributed_near: 0,
            delivery_beyond_window: 0,
            last_beyond: false,
            join_incomplete: 0,
            answer_integrity_failed: 0,
            open: HashSet::new(),
        }
    }

    /// The trust rule: `Err` is why the record cannot be believed; `Ok(true)`
    /// is a record whose signature cannot be verified by this gateway, which
    /// holds no log secret. With a secret, an unsigned record is never
    /// believed, even one written before signing began.
    fn trust(&self, line: &Line) -> Result<bool, Why> {
        let judged = self.check.judge(line);
        if let Some(why) = why_edited(judged.state, judged.integrity) {
            return Err(why);
        }
        match judged.state {
            SignatureState::Valid => Ok(false),
            SignatureState::Unsigned if self.check.has_secret() => Err(Why::Unsigned),
            SignatureState::Unsigned | SignatureState::SignedUnverifiable => Ok(true),
            // `why_edited` has returned for this already; failing closed regardless.
            SignatureState::Invalid => Err(Why::Invalid),
        }
    }

    /// Why a line was edited, for a line that is not a delivery record's own
    /// kind: see [`why_edited`].
    fn tampered(&self, line: &Line) -> Option<Why> {
        let judged = self.check.judge(line);
        why_edited(judged.state, judged.integrity)
    }

    /// Fold a scanned invocation-log line that is not a listed row. `true`
    /// when the line carried a trace and was routed here: the caller drops it.
    pub(super) fn observe(&mut self, line: &Line, above: u64) -> bool {
        if line.log != Which::Invocation {
            return false;
        }
        if kind_of(line).is_some() {
            // A delivery record edited to look like a listed row would drop out
            // of the join unseen, so a tampered line still poisons its trace.
            match usable_trace(line) {
                Some(trace) => {
                    if let Some(why) = self.tampered(line) {
                        self.hold_bad(trace, why, above);
                    }
                }
                None => self.note_unattributed(line, above),
            }
            return false;
        }
        let Some(trace) = usable_trace(line) else {
            self.note_unattributed(line, above);
            return false;
        };
        match self.trust(line) {
            Err(why) => self.hold_bad(trace, why, above),
            Ok(unverifiable) => {
                let is_delivery = str_of(&line.entry, "event") == Some("response_delivery_attempt")
                    && str_of(&line.entry, "response_stage") == Some("transport_finalized");
                if is_delivery {
                    self.hold_record(trace, project(&line.entry, unverifiable), above);
                }
            }
        }
        true
    }
}

impl Joiner<'_, '_> {
    /// Continue a read from its sealed page token: the saves it left open.
    pub(super) fn seed_open(&mut self, ids: &[String]) {
        self.open.extend(ids.iter().cloned());
    }

    /// The saves still open where this read stops, for its next page token,
    /// in a stable order.
    pub(super) fn open_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = self.open.iter().cloned().collect();
        ids.sort_unstable();
        ids
    }

    /// A line with no usable trace that fails its integrity check cannot be
    /// tied to a call; the first one seen is kept.
    fn note_unattributed(&mut self, line: &Line, above: u64) {
        if self.tampered(line).is_none() {
            return;
        }
        if self.unattributed.is_none() {
            self.unattributed = Some(Position {
                segment: line.segment,
                offset: line.span.map(|(offset, _)| offset),
            });
        }
        self.unattributed_near = self.unattributed_near.max(above);
    }

    /// The position for the list's and export's `answer_integrity_unattributed`.
    pub(super) fn unattributed(&self) -> Value {
        self.unattributed.map_or(Value::Null, Position::to_json)
    }

    /// A record that cannot be believed poisons its trace.
    fn hold_bad(&mut self, trace: &str, why: Why, above: u64) {
        if let Some((_, near)) = self.joined.remove(trace) {
            self.insert(trace, Held::Bad(why, near.max(above)));
            return;
        }
        if let Some((reason, near)) = self.evicted.get_mut(trace) {
            *near = (*near).max(above);
            // The first integrity reason stays; an evicted record is upgraded.
            if reason.integrity().is_none() {
                *reason = why;
            }
            return;
        }
        match self.pending.get_mut(trace) {
            Some(held @ Held::One(..)) => {
                let near = held.near().max(above);
                *held = Held::Bad(why, near);
            }
            Some(Held::Bad(_, near)) => *near = (*near).max(above),
            None => self.insert(trace, Held::Bad(why, above)),
        }
    }

    /// A believed `transport_finalized` record: a second one for a trace is
    /// tamper, whether the first is held or was evicted.
    fn hold_record(&mut self, trace: &str, delivery: Delivery, above: u64) {
        if let Some((_, near)) = self.joined.remove(trace) {
            self.insert(trace, Held::Bad(Why::Duplicate, near.max(above)));
            return;
        }
        if let Some((reason, near)) = self.evicted.get_mut(trace) {
            *near = (*near).max(above);
            if *reason == Why::Evicted {
                *reason = Why::Duplicate;
            }
            return;
        }
        match self.pending.get_mut(trace) {
            Some(held @ Held::One(..)) => {
                let near = held.near().max(above);
                *held = Held::Bad(Why::Duplicate, near);
            }
            Some(Held::Bad(_, near)) => *near = (*near).max(above),
            None => self.insert(trace, Held::One(delivery, above)),
        }
    }

    fn insert(&mut self, trace: &str, held: Held) {
        if self.pending.len() >= MAX_PENDING {
            self.evict_oldest();
        }
        if self.order.len() >= 2 * MAX_PENDING {
            let pending = &self.pending;
            self.order.retain(|t| pending.contains_key(t));
        }
        self.order.push_back(trace.to_string());
        self.pending.insert(trace.to_string(), held);
    }

    /// The oldest-inserted entry leaves; its tombstone keeps the reason.
    fn evict_oldest(&mut self) {
        // Skip entries that already left `pending` (joined).
        let (oldest, held) = loop {
            let Some(oldest) = self.order.pop_front() else {
                return;
            };
            if let Some(held) = self.pending.remove(&oldest) {
                break (oldest, held);
            }
        };
        let near = held.near();
        let reason = match held {
            Held::Bad(why, _) => why,
            Held::One(..) => Why::Evicted,
        };
        if self.evicted.len() < MAX_EVICTED {
            self.evicted.insert(oldest, (reason, near));
        } else {
            self.overflowed = true;
        }
    }

    /// A joined record leaves `pending`, so completed traces stop using the
    /// bounds meant for unresolved ones. When `joined` is full it stays in
    /// `pending`, as before.
    fn retire(&mut self, trace: &str) {
        if self.joined.len() >= MAX_JOINED {
            return;
        }
        if let Some(Held::One(d, near)) = self.pending.remove(trace) {
            self.joined.insert(trace.to_string(), (d, near));
        }
    }

    /// Whether a record whose nearest line had `near` bytes above it reaches a
    /// call that had `seen.above` bytes above it: the bytes from the call's end
    /// to the record's end are at most the delivery window.
    fn reaches(near: u64, seen: Seen) -> bool {
        seen.above.saturating_sub(near) <= DELIVERY_WINDOW
    }

    /// The join for a call line. Does not count: see [`Self::count`].
    pub(super) fn join(&mut self, line: &Line, seen: Seen) -> Joined {
        self.last_beyond = false;
        let Some(trace) = usable_trace(line) else {
            // A call with no trace cannot be matched to a delivery, so a failure
            // that names no trace cannot be ruled out for it either.
            return if self.unattributed.is_some() && Self::reaches(self.unattributed_near, seen) {
                Joined::Incomplete(Why::Unattributed)
            } else {
                Joined::NoRecord(Searched::NoTrace)
            };
        };
        if self.overflowed {
            return Joined::Incomplete(Why::Overflow);
        }
        if let Some(&(why, near)) = self.evicted.get(trace) {
            if Self::reaches(near, seen) {
                return Joined::Incomplete(why);
            }
            self.last_beyond = true;
        } else if let Some((d, near)) = self.joined.get(trace) {
            if Self::reaches(*near, seen) {
                return Joined::Found(d.clone());
            }
            self.last_beyond = true;
        } else {
            match self.pending.get(trace) {
                Some(Held::One(d, near)) if Self::reaches(*near, seen) => {
                    let found = d.clone();
                    self.retire(trace);
                    return Joined::Found(found);
                }
                Some(Held::Bad(why, near)) if Self::reaches(*near, seen) => {
                    return Joined::Incomplete(*why);
                }
                Some(_) => self.last_beyond = true,
                None => {}
            }
        }
        if self.unattributed.is_some() && Self::reaches(self.unattributed_near, seen) {
            Joined::Incomplete(Why::Unattributed)
        } else if seen.head_covered || seen.above >= DELIVERY_WINDOW {
            Joined::NoRecord(Searched::Finished)
        } else {
            Joined::NoRecord(Searched::Unfinished)
        }
    }

    /// Count an admitted call's join.
    pub(super) fn count(&mut self, joined: &Joined) {
        if self.last_beyond {
            self.delivery_beyond_window += 1;
        }
        match joined {
            Joined::Incomplete(why) => {
                self.join_incomplete += 1;
                if why.integrity().is_some() {
                    self.answer_integrity_failed += 1;
                }
            }
            Joined::NoRecord(Searched::Unfinished) => self.join_incomplete += 1,
            Joined::Found(_) | Joined::NoRecord(_) => {}
        }
    }

    /// One scanned line through every read's steps, in their order: fold it
    /// into the join, keep only a listed kind, join a call, apply the caller's
    /// access, count an admitted call. `Some` is a row `access` may read, with
    /// its kind and its join; the list, the export and the counting scan all
    /// take their lines from here, so none of them reads a line another drops.
    pub(super) fn admit(
        &mut self,
        line: &Line,
        seen: Seen,
        access: &Access,
    ) -> Option<(Kind, Joined)> {
        if self.observe(line, seen.above) {
            return None;
        }
        let kind = kind_of(line)?;
        // A save's outcome opens its intent's id; the intent it pairs with
        // closes it and is not a row. Here, before access and every filter,
        // so no scope or filter changes which intents are paired; and here
        // only, never in `observe`, which also folds the window above a
        // continued page's cursor (records an earlier page already passed).
        match kind {
            Kind::AdminAction => {
                if let Some(id) = save_intent_id(line, kind)
                    && mutant!("d4k", access.admits(line, kind), true)
                {
                    self.open.insert(id.to_owned());
                }
            }
            Kind::ConfigSave => {
                if save_intent_id(line, kind).is_some_and(|id| self.open.remove(id)) {
                    return None;
                }
            }
            Kind::Call | Kind::Config | Kind::Refusal => {}
        }
        // Only a call has an answer to join; a refusal has none.
        let this = if kind == Kind::Call {
            self.join(line, seen)
        } else {
            NOT_A_CALL
        };
        if !access.admits(line, kind) {
            return None;
        }
        if kind == Kind::Call {
            self.count(&this);
        }
        Some((kind, this))
    }
}
