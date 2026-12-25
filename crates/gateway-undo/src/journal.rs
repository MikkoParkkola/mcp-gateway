// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The record of recent writes and what is needed to take them back.
//!
//! In memory only: a restart empties it. Each record ends after a time limit
//! and the whole is bounded in number and size. What falls out is counted,
//! so an undo of a session says when it no longer covers all of it.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use serde::Serialize;
use serde_json::{Map, Value};

use crate::keep;
use crate::mark::{Mark, Promise};
use crate::rule::{Effect, UndoRule};
use crate::value;

/// The journal's bounds.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// How long a write can be undone.
    pub keep_for: Duration,
    /// How many writes are kept.
    pub max_records: usize,
    /// The largest state kept for one write, in bytes.
    pub max_item_bytes: usize,
    /// The most kept in total, in bytes.
    pub max_total_bytes: usize,
    /// How long after a lost answer the write may still land.
    pub settle: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            keep_for: Duration::from_secs(60 * 60),
            max_records: 1_000,
            max_item_bytes: 256 * 1024,
            max_total_bytes: 64 * 1024 * 1024,
            settle: Duration::from_secs(10),
        }
    }
}

/// Whose call it was.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Owner {
    /// The caller's stable key: compared, never shown.
    pub principal: String,
    /// The caller's display name.
    pub name: String,
    /// The agent the caller said it is, when it said so.
    pub agent: Option<String>,
    /// The session, when there is one.
    pub session: Option<String>,
    /// The call used this caller's own account at the product, so another
    /// person would see a different product, or an empty one.
    pub personal: bool,
}

// The principal is an owner key: never in a log line.
impl std::fmt::Debug for Owner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Owner")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// How the write itself ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Ended {
    /// It has not answered yet.
    Running,
    /// It answered that it worked.
    Answered,
    /// It answered that it failed. It may have acted all the same.
    Failed,
    /// No answer came back.
    Lost,
}

/// Where the record stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Standing {
    /// The change stands.
    Stands,
    /// It was taken back, and that was checked.
    Undone,
    /// It turned out there was nothing to take back.
    NothingToUndo,
    /// Taking it back went wrong part-way: a person has to look.
    Stuck,
}

/// One write.
#[derive(Clone)]
pub struct Record {
    /// Its id, as shown to people.
    pub id: String,
    /// Order of the writes.
    pub seq: u64,
    /// When it was sent, in milliseconds since 1970.
    pub sent_ms: u64,
    /// When its answer came or was given up on.
    pub ended_ms: u64,
    /// The server.
    pub server: String,
    /// The tool.
    pub tool: String,
    /// Whose call.
    pub owner: Owner,
    /// The gateway's trace id of the call.
    pub trace: String,
    /// The mark it carried before it ran.
    pub mark: Mark,
    /// How it ended.
    pub ended: Ended,
    /// Where it stands.
    pub standing: Standing,
    pub(crate) rule: Option<UndoRule>,
    pub(crate) args: Value,
    pub(crate) item: Option<Map<String, Value>>,
    pub(crate) before: Option<Value>,
    pub(crate) after: Option<Value>,
    pub(crate) watched: Vec<Value>,
    /// Delete: once removed, the product says the item may not be seen.
    pub(crate) hidden: bool,
    /// Update: what each touched field held before and what was sent.
    pub(crate) touched: BTreeMap<String, Touched>,
    /// Create: the ids the listing held before the call.
    pub(crate) listed: Option<Vec<String>>,
    /// Why it cannot be undone after all, found once it had run.
    pub(crate) trouble: Option<String>,
    pub(crate) bytes: usize,
}

/// One field an update touched.
#[derive(Clone, PartialEq)]
pub(crate) struct Touched {
    /// The argument that carries it, unless the call sets it by itself.
    pub(crate) argument: Option<String>,
    pub(crate) path: String,
    pub(crate) default: Option<Value>,
    /// What the product held before.
    pub(crate) before: Value,
    /// What the call sent.
    pub(crate) sent: Value,
}

impl Touched {
    pub(crate) fn unordered(&self) -> bool {
        self.path.contains("[]")
    }
}

// Earlier state and arguments are call contents: never in a log line.
impl std::fmt::Debug for Record {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Record")
            .field("id", &self.id)
            .field("server", &self.server)
            .field("tool", &self.tool)
            .field("ended", &self.ended)
            .field("standing", &self.standing)
            .finish_non_exhaustive()
    }
}

impl Record {
    /// The names of the fields the call changed.
    pub fn fields(&self) -> Vec<String> {
        self.touched.keys().cloned().collect()
    }

    pub(crate) fn weigh(&mut self) {
        let map = |m: &Map<String, Value>| m.values().map(keep::size).sum::<usize>();
        self.bytes = 512
            + keep::size(&self.args)
            + self.item.as_ref().map_or(0, map)
            + self.before.as_ref().map_or(0, keep::size)
            + self.after.as_ref().map_or(0, keep::size)
            + self.watched.iter().map(keep::size).sum::<usize>()
            + self
                .touched
                .values()
                .map(|t| keep::size(&t.before) + keep::size(&t.sent))
                .sum::<usize>()
            + self
                .listed
                .as_ref()
                .map_or(0, |ids| ids.iter().map(String::len).sum());
    }
}

/// Which writes to undo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Selection {
    /// One write, by its id or its trace id.
    Call(String),
    /// Every write of one session.
    Session(String),
    /// Every write of one caller, by its display name or stated agent name.
    Agent(String),
    /// Every write of the person asking.
    Mine,
    /// Every write the person asking may see.
    All,
}

/// Who asks.
#[derive(Clone, Default)]
pub struct Asker {
    /// Their stable key.
    pub principal: String,
    /// Whether they administer the gateway, and may undo others' writes.
    pub admin: bool,
}

/// Writes that are gone from the journal, counted per caller and session.
#[derive(Default)]
struct Dropped {
    by: Vec<(Owner, usize)>,
}

impl Dropped {
    fn count(&mut self, owner: Owner) {
        if let Some((_, count)) = self.by.iter_mut().find(|(known, _)| *known == owner) {
            *count += 1;
            return;
        }
        // Bounded: a flood of callers forgets the oldest count.
        if self.by.len() >= 10_000 {
            self.by.remove(0);
        }
        self.by.push((owner, 1));
    }
}

/// How often one way back was seen to work, or not to.
#[derive(Default, Clone, Copy)]
struct Seen {
    worked: u32,
    failed: u32,
}

#[derive(Default)]
struct State {
    records: BTreeMap<u64, Record>,
    next: u64,
    bytes: usize,
    dropped: Dropped,
    evidence: BTreeMap<String, Seen>,
    undoing: bool,
}

/// The journal.
#[derive(Default)]
pub struct Journal {
    limits: Limits,
    /// Tells this run's ids from another's, so an old id finds nothing.
    run: String,
    state: Mutex<State>,
}

impl Journal {
    /// An empty journal. `run` is a short text unique to this process.
    pub fn new(limits: Limits, run: impl Into<String>) -> Self {
        Self {
            limits,
            run: run.into(),
            state: Mutex::default(),
        }
    }

    /// The bounds in force.
    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Add a record, giving it its id and order.
    pub(crate) fn add(&self, mut record: Record, now_ms: u64) -> u64 {
        record.weigh();
        let mut state = self.state();
        state.next += 1;
        let seq = state.next;
        record.seq = seq;
        record.id = format!("{}-{seq}", self.run);
        state.bytes += record.bytes;
        state.records.insert(seq, record);
        self.trim(&mut state, now_ms);
        seq
    }

    /// Change a record in place. Nothing when it is gone.
    pub(crate) fn change<R>(&self, seq: u64, edit: impl FnOnce(&mut Record) -> R) -> Option<R> {
        let mut state = self.state();
        let record = state.records.get_mut(&seq)?;
        let before = record.bytes;
        let out = edit(record);
        record.weigh();
        let after = record.bytes;
        state.bytes = state.bytes.saturating_sub(before) + after;
        Some(out)
    }

    /// Nobody waited for the answer of the write `seq`: from here on it is
    /// one whose answer was lost.
    pub fn abandoned(&self, seq: u64, now_ms: u64) {
        self.change(seq, |record| {
            if record.ended == Ended::Running {
                record.ended = Ended::Lost;
                record.ended_ms = now_ms;
            }
        });
    }

    /// Take a record out: the write was never sent.
    pub(crate) fn forget(&self, seq: u64) {
        let mut state = self.state();
        if let Some(record) = state.records.remove(&seq) {
            state.bytes = state.bytes.saturating_sub(record.bytes);
        }
    }

    pub(crate) fn get(&self, seq: u64) -> Option<Record> {
        self.state().records.get(&seq).cloned()
    }

    fn trim(&self, state: &mut State, now_ms: u64) {
        let keep_ms = u64::try_from(self.limits.keep_for.as_millis()).unwrap_or(u64::MAX);
        loop {
            let Some((&seq, oldest)) = state.records.iter().next() else {
                return;
            };
            let old = oldest.sent_ms.saturating_add(keep_ms) < now_ms;
            let over = state.records.len() > self.limits.max_records
                || state.bytes > self.limits.max_total_bytes;
            if !old && !over {
                return;
            }
            let Some(gone) = state.records.remove(&seq) else {
                return;
            };
            state.bytes = state.bytes.saturating_sub(gone.bytes);
            if gone.standing == Standing::Stands && gone.mark.promise != Promise::NothingToUndo {
                state.dropped.count(gone.owner);
            }
        }
    }

    /// The writes `asker` may see that `selection` names, newest first, and
    /// how many more it named that are no longer kept.
    pub fn select(
        &self,
        selection: &Selection,
        asker: &Asker,
        now_ms: u64,
    ) -> (Vec<Record>, usize) {
        let mut state = self.state();
        self.trim(&mut state, now_ms);
        let owned = |owner: &Owner| asker.admin || owner.principal == asker.principal;
        let named = |owner: &Owner| match selection {
            Selection::Call(_) => false,
            Selection::Session(id) => owner.session.as_deref() == Some(id),
            Selection::Agent(name) => owner.name == *name || owner.agent.as_deref() == Some(name),
            Selection::Mine => owner.principal == asker.principal,
            Selection::All => true,
        };
        let records = state
            .records
            .values()
            .rev()
            .filter(|r| owned(&r.owner))
            .filter(|r| match selection {
                Selection::Call(id) => r.id == *id || r.trace == *id,
                _ => named(&r.owner),
            })
            .cloned()
            .collect();
        let dropped = state
            .dropped
            .by
            .iter()
            .filter(|(owner, _)| owned(owner) && named(owner))
            .map(|(_, count)| count)
            .sum();
        (records, dropped)
    }

    /// Start an undo. One at a time: two at once could take back the same
    /// write twice.
    pub(crate) fn begin_undo(&self) -> Option<Undoing<'_>> {
        let mut state = self.state();
        if state.undoing {
            return None;
        }
        state.undoing = true;
        Some(Undoing(self))
    }

    /// The seqs of the caller's later writes that name the same item, or
    /// something inside it, and still stand or were undone.
    pub(crate) fn later_on(&self, record: &Record) -> Vec<Record> {
        let Some(item) = &record.item else {
            return Vec::new();
        };
        self.state()
            .records
            .range(record.seq + 1..)
            .map(|(_, other)| other)
            .filter(|other| other.server == record.server && names(other, item))
            .cloned()
            .collect()
    }

    /// Whether another kept write is known to have made `item`.
    pub(crate) fn made_by_another(&self, record: &Record, item: &Map<String, Value>) -> bool {
        self.state().records.values().any(|other| {
            other.seq != record.seq
                && other
                    .rule
                    .as_ref()
                    .is_some_and(|r| r.effect == Effect::Create)
                && other.server == record.server
                && other
                    .item
                    .as_ref()
                    .is_some_and(|theirs| holds(theirs, item))
        })
    }

    /// The item `old` was made again as `new` and reads as `is`.
    ///
    /// Every kept write that named the old one now names the new one. Where a
    /// kept earlier state shows the item inside another, it now shows the new
    /// one: an issue made again must name its label by the id the label has
    /// now.
    pub(crate) fn made_again(
        &self,
        server: &str,
        old: &Map<String, Value>,
        new: &Map<String, Value>,
        is: &Value,
    ) {
        let mut state = self.state();
        // As it was at each write to it, so that a state kept before it was
        // edited is known to show it too.
        let mut known: Vec<Value> = Vec::new();
        for record in state.records.values_mut().filter(|r| r.server == server) {
            if let Some(item) = record.item.as_mut().filter(|item| holds(item, old)) {
                item.extend(new.clone());
                known.extend(record.before.iter().chain(&record.after).cloned());
            }
            if let Some(args) = record.args.as_object_mut().filter(|args| holds(args, old)) {
                args.extend(new.clone());
            }
        }
        for record in state.records.values_mut().filter(|r| r.server == server) {
            let Some(before) = record.before.as_mut() else {
                continue;
            };
            let earlier = before.clone();
            let mut changed = false;
            for was in &known {
                changed |= value::replace_inside(before, was, is);
            }
            if !changed {
                continue;
            }
            for touched in record.touched.values_mut() {
                let held = value::at(&earlier, &touched.path).unwrap_or(Value::Null);
                if held == touched.before
                    && let Some(now) = value::at(before, &touched.path)
                {
                    touched.before = now;
                }
            }
        }
    }

    pub(crate) fn note(&self, key: &str, worked: bool) {
        let mut state = self.state();
        if state.evidence.len() >= 10_000 && !state.evidence.contains_key(key) {
            state.evidence.clear();
        }
        let seen = state.evidence.entry(key.to_owned()).or_default();
        if worked {
            seen.worked += 1;
        } else {
            seen.failed += 1;
        }
    }

    /// How often this way back worked and failed since the gateway started.
    pub(crate) fn evidence(&self, key: &str) -> (u32, u32) {
        let seen = self.state().evidence.get(key).copied().unwrap_or_default();
        (seen.worked, seen.failed)
    }
}

/// Whether `other` names `item`: its own item or its arguments hold every
/// field of it.
///
/// By value, whatever the argument is called: a comment's `issue_id` is the
/// issue's `id`.
fn names(other: &Record, item: &Map<String, Value>) -> bool {
    let within = |map: &Map<String, Value>| {
        !item.is_empty()
            && item
                .values()
                .all(|v| map.values().any(|theirs| as_text(theirs) == as_text(v)))
    };
    other.item.as_ref().is_some_and(within) || other.args.as_object().is_some_and(within)
}

fn holds(map: &Map<String, Value>, part: &Map<String, Value>) -> bool {
    !part.is_empty()
        && part.iter().all(|(k, v)| {
            map.get(k)
                .is_some_and(|other| other == v || as_text(other) == as_text(v))
        })
}

/// An id sent as `7` and as `"7"` is one id.
pub(crate) fn as_text(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        other => crate::value::canonical(other),
    }
}

/// Holds the one undo that may run; dropping it lets the next start.
pub(crate) struct Undoing<'a>(&'a Journal);

impl Drop for Undoing<'_> {
    fn drop(&mut self) {
        self.0.state().undoing = false;
    }
}
