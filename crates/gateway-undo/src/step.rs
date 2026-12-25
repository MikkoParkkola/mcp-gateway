// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Taking one write back: the guard before it, the call, the check after.

use std::time::Duration;

use serde_json::{Map, Value};

use crate::answer::{self, Sight};
use crate::door::{Door, Purpose, Reply};
use crate::journal::{Ended, Journal, Record, Standing, Touched};
use crate::keep;
use crate::look::{self, Home};
use crate::report::Outcome;
use crate::rule::{CallTemplate, Effect, UndoRule, path_and_default};
use crate::template::Known;
use crate::undo::Options;
use crate::value;
use crate::write::proof_key;

/// An outcome and why.
pub(crate) type Verdict = (Outcome, String);

/// Waits between looks after the way back was sent.
const LOOK_AFTER: [u64; 4] = [0, 200, 800, 2_000];
/// The wait between looks while a lost call may still land.
const SETTLE_LOOK: Duration = Duration::from_secs(1);

fn refused(why: impl Into<String>) -> Verdict {
    (Outcome::Refused, why.into())
}

/// One write with everything a step reads.
pub(crate) struct Turn<'a> {
    pub(crate) journal: &'a Journal,
    pub(crate) door: &'a dyn Door,
    pub(crate) record: &'a Record,
    pub(crate) rule: &'a UndoRule,
    pub(crate) home: Home<'a>,
}

impl<'a> Turn<'a> {
    fn new(journal: &'a Journal, door: &'a dyn Door, record: &'a Record) -> Option<Self> {
        Some(Self {
            journal,
            door,
            record,
            rule: record.rule.as_ref()?,
            home: Home {
                server: &record.server,
                tool: &record.tool,
            },
        })
    }

    pub(crate) fn known(&self, item: &Map<String, Value>) -> Known {
        let known = Known::new()
            .with("args", &self.record.args)
            .with("item", &Value::Object(item.clone()))
            .with(
                "before",
                self.record.before.as_ref().unwrap_or(&Value::Null),
            );
        match &self.record.after {
            Some(after) => known.with("after", after),
            None => known,
        }
    }

    pub(crate) async fn read(&self, known: &Known) -> Sight {
        match look::item(self.door, self.home, self.rule, known).await {
            Sight::Here(item) => Sight::Here(self.keep(&item)),
            other => other,
        }
    }

    pub(crate) fn keep(&self, item: &Value) -> Value {
        keep::kept(item, &|text| self.door.is_secret(text))
    }

    /// How long a lost call may still land.
    fn still_landing(&self) -> Duration {
        if self.record.ended != Ended::Lost {
            return Duration::ZERO;
        }
        let until = self.record.ended_ms.saturating_add(
            u64::try_from(self.journal.limits().settle.as_millis()).unwrap_or(u64::MAX),
        );
        Duration::from_millis(until.saturating_sub(self.door.now_ms()))
    }

    fn stand(&self, standing: Standing) {
        self.journal
            .change(self.record.seq, |r| r.standing = standing);
    }

    fn evidence(&self, worked: bool) {
        self.journal
            .note(&proof_key(self.record, self.rule), worked);
    }

    /// Nothing to take back: say so and close the record.
    fn nothing(&self, why: &str) -> Verdict {
        self.stand(Standing::NothingToUndo);
        (Outcome::NothingToUndo, why.to_owned())
    }

    /// Tried and not back: close the record so that nothing tries again.
    pub(crate) fn failed(&self, why: impl Into<String>) -> Verdict {
        self.evidence(false);
        self.stand(Standing::Stuck);
        (Outcome::Failed, why.into())
    }

    /// Back, and seen to be.
    pub(crate) fn restored(&self, except: &[String], how: &str) -> Verdict {
        self.stand(Standing::Undone);
        self.evidence(true);
        if except.is_empty() && self.rule.leaves.is_empty() {
            return (Outcome::Restored, how.to_owned());
        }
        let mut why = how.to_owned();
        if !self.rule.leaves.is_empty() {
            why = format!(
                "{why} What stays: {}",
                crate::mark::sentence(&self.rule.leaves)
            );
        }
        if !except.is_empty() {
            why = format!("{why} Not as before: {}.", look::listed(except));
        }
        (Outcome::RestoredInPart, why)
    }

    pub(crate) async fn send(
        &self,
        template: &CallTemplate,
        known: &Known,
        extra: Map<String, Value>,
    ) -> Result<Reply, String> {
        let mut call = look::call(self.home, template, known)?;
        if let Some(arguments) = call.arguments.as_object_mut() {
            arguments.extend(extra);
        }
        if keep::has_withheld(&call.arguments) {
            return Err("the way back needs a secret, and secrets are not kept".to_owned());
        }
        Ok(self.door.call(call, Purpose::Undo).await)
    }

    /// A later write of ours that names this item and still stands.
    pub(crate) fn later_standing(&self) -> Option<Record> {
        self.journal.later_on(self.record).into_iter().find(|r| {
            r.standing == Standing::Stands && r.mark.promise != crate::mark::Promise::NothingToUndo
        })
    }

    pub(crate) fn someone_changed(&self, fields: &[String]) -> Verdict {
        match self.later_standing() {
            Some(later) => refused(format!(
                "A later call ({}, `{}`) changed {} on the same item. Undo that one first.",
                later.id,
                later.tool,
                look::listed(fields)
            )),
            None => refused(format!(
                "{} changed since this call, and not by it. Undoing would lose somebody's work.",
                capital(&look::listed(fields))
            )),
        }
    }
}

fn capital(text: &str) -> String {
    let mut chars = text.chars();
    chars.next().map_or_else(String::new, |c| {
        c.to_uppercase().collect::<String>() + chars.as_str()
    })
}

/// Whether the write could be taken back now. Reads only.
pub(crate) async fn check(journal: &Journal, door: &dyn Door, record: &Record) -> Verdict {
    let Some(turn) = Turn::new(journal, door, record) else {
        return (Outcome::CannotUndo, record.mark.words.clone());
    };
    match guard(&turn).await {
        Guard::Go(_) => (Outcome::Ready, record.mark.words.clone()),
        // Judged again when its turn comes; a lost call may still land.
        Guard::Back(why) => (Outcome::Ready, why.to_owned()),
        Guard::Stop(verdict) => verdict,
    }
}

/// Take the write back.
pub(crate) async fn take_back(
    journal: &Journal,
    door: &dyn Door,
    record: &Record,
    _options: Options,
) -> Verdict {
    let Some(turn) = Turn::new(journal, door, record) else {
        return (Outcome::CannotUndo, record.mark.words.clone());
    };
    loop {
        match guard(&turn).await {
            Guard::Stop(verdict) => return verdict,
            Guard::Back(why) => {
                let left = turn.still_landing();
                if left.is_zero() {
                    return turn.nothing(why);
                }
                door.wait(left.min(SETTLE_LOOK)).await;
            }
            Guard::Go(ready) => {
                return match turn.rule.effect {
                    Effect::Update => undo_update(&turn, *ready).await,
                    Effect::Create => undo_create(&turn, *ready).await,
                    Effect::Delete => crate::again::undo_delete(&turn, *ready).await,
                    Effect::Nothing | Effect::Cannot => {
                        (Outcome::CannotUndo, record.mark.words.clone())
                    }
                };
            }
        }
    }
}

/// What the guard found.
pub(crate) enum Guard {
    /// The change stands and is nobody else's.
    Go(Box<Ready>),
    /// The change is not there now.
    Back(&'static str),
    /// It must not be undone.
    Stop(Verdict),
}

/// The state the guard saw, for the step.
pub(crate) struct Ready {
    /// What names the item.
    pub(crate) item: Map<String, Value>,
    /// Its state now. Null when it is gone.
    pub(crate) now: Value,
    /// The same, with nothing withheld: sent back to the product only.
    raw_now: Value,
}

async fn guard(turn: &Turn<'_>) -> Guard {
    let item = match (&turn.record.item, turn.rule.effect) {
        (Some(item), _) => item.clone(),
        (None, Effect::Create) => match look::made(turn.journal, turn.door, turn.record).await {
            Ok(Some(item)) => item,
            Ok(None) => {
                return Guard::Back("The call never made anything: its item is in no listing.");
            }
            Err(why) => return Guard::Stop(refused(why)),
        },
        (None, _) => return Guard::Stop(refused("Nothing names the item.")),
    };
    let known = turn.known(&item);
    let raw = look::item(turn.door, turn.home, turn.rule, &known).await;
    let ready = |now: &Value| {
        Guard::Go(Box::new(Ready {
            item: item.clone(),
            now: turn.keep(now),
            raw_now: now.clone(),
        }))
    };
    match (turn.rule.effect, raw) {
        // It read the same way right after the call had removed it.
        (Effect::Delete, Sight::Hidden(_)) if turn.record.hidden => ready(&Value::Null),
        (_, Sight::Unknown(why) | Sight::Hidden(why)) => Guard::Stop(refused(format!(
            "The item could not be read, so nobody can tell whether it changed since: {why}"
        ))),
        (Effect::Update, Sight::Absent) => Guard::Stop(refused("The item is no longer there.")),
        (Effect::Update, Sight::Here(now)) => match guard_update(turn, &turn.keep(&now)) {
            None => ready(&now),
            Some(stop) => stop,
        },
        (Effect::Create, Sight::Absent) => Guard::Back("The item is no longer there."),
        (Effect::Create, Sight::Here(now)) => {
            match guard_create(turn, &known, &turn.keep(&now)).await {
                None => ready(&now),
                Some(stop) => Guard::Stop(stop),
            }
        }
        (Effect::Delete, Sight::Absent) => ready(&Value::Null),
        (Effect::Delete, Sight::Here(now)) => {
            let before = turn.record.before.as_ref().unwrap_or(&Value::Null);
            let changed = solid(&look::differs(turn.rule, before, &turn.keep(&now)));
            if changed.is_empty() {
                Guard::Back("The item is there: it was never removed, or somebody brought it back.")
            } else {
                Guard::Stop(refused(format!(
                    "An item with the same name is there now, and {} is different. Undoing would touch somebody's work.",
                    look::listed(&changed)
                )))
            }
        }
        (Effect::Nothing | Effect::Cannot, _) => {
            Guard::Stop((Outcome::CannotUndo, turn.record.mark.words.clone()))
        }
    }
}

/// The fields that do not move by themselves.
pub(crate) fn solid(fields: &[String]) -> Vec<String> {
    fields
        .iter()
        .filter(|f| !value::moves_by_itself(f))
        .cloned()
        .collect()
}

/// Where one touched field stands now.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Now {
    /// As the call left it.
    Ours,
    /// As it was before the call.
    Before,
    /// As nobody here knows it.
    Other,
}

fn where_now(record: &Record, touched: &Touched, now: &Value) -> Now {
    let unordered = touched.unordered();
    let read = value::at(now, &touched.path).unwrap_or(Value::Null);
    if value::same(&read, &touched.before, unordered) {
        return Now::Before;
    }
    let left = record
        .after
        .as_ref()
        .map(|a| value::at(a, &touched.path).unwrap_or(Value::Null));
    if left.is_some_and(|left| value::same(&read, &left, unordered))
        || value::took(&touched.sent, &read, unordered)
    {
        Now::Ours
    } else {
        Now::Other
    }
}

/// `None`: go on.
fn guard_update(turn: &Turn<'_>, now: &Value) -> Option<Guard> {
    let record = turn.record;
    let states: Vec<(&String, Now)> = record
        .touched
        .iter()
        .map(|(name, t)| (name, where_now(record, t, now)))
        .collect();
    let edited: Vec<String> = states
        .iter()
        .filter(|(_, s)| *s == Now::Other)
        .map(|(name, _)| (*name).clone())
        .collect();
    if !edited.is_empty() {
        return Some(Guard::Stop(turn.someone_changed(&edited)));
    }
    if states.iter().all(|(_, s)| *s == Now::Before) && side_effects(turn, now).is_empty() {
        return Some(Guard::Back(
            "The fields hold what they held before the call.",
        ));
    }
    None
}

/// Fields the call changed without naming them, which still are as it left
/// them: closing an item also writes when it was closed.
fn side_effects(turn: &Turn<'_>, now: &Value) -> Vec<String> {
    let (Some(before), Some(after)) = (&turn.record.before, &turn.record.after) else {
        return Vec::new();
    };
    let named: Vec<&str> = turn
        .record
        .touched
        .values()
        .map(|t| root(&t.path))
        .collect();
    solid(&look::differs(turn.rule, before, after))
        .into_iter()
        .filter(|f| !named.contains(&f.as_str()))
        .filter(|f| field_same(after, now, f))
        .collect()
}

fn field_same(a: &Value, b: &Value, field: &str) -> bool {
    value::same(
        a.get(field).unwrap_or(&Value::Null),
        b.get(field).unwrap_or(&Value::Null),
        false,
    )
}

fn root(path: &str) -> &str {
    path.split(['.', '[']).next().unwrap_or("")
}

async fn undo_update(turn: &Turn<'_>, ready: Ready) -> Verdict {
    let mut sent = match put_back(turn, &ready, turn.rule.whole).await {
        Ok(sent) => sent,
        Err(why) => return refused(why),
    };
    // The call empties what it is not given, whatever its definition says:
    // give it everything, as it was before this undo.
    if !turn.rule.whole
        && let Some(read) = &sent.read
        && emptied(turn, &sent.arguments, &ready.now, read)
    {
        sent = match put_back(turn, &ready, true).await {
            Ok(sent) => sent,
            Err(why) => {
                return turn.failed(format!(
                    "The undo emptied fields of the item, and they could not be put back: {why}"
                ));
            }
        };
    }
    let Some(read) = &sent.read else {
        return turn.failed(format!(
            "The undo was sent, and the item could not be read afterwards.{}",
            sent.said
        ));
    };
    if sent.wrong.is_empty() {
        let aside = side_effects(turn, &ready.now);
        return settled_update(turn, &ready, read, &aside);
    }
    turn.failed(format!(
        "The undo was sent, and {} is not back.{}",
        look::listed(&sent.wrong),
        sent.said
    ))
}

/// The earlier values, sent, and the item as it read afterwards.
struct Sent {
    arguments: Map<String, Value>,
    read: Option<Value>,
    /// The touched fields that are not back.
    wrong: Vec<String>,
    /// What the product said, when it was not a plain yes.
    said: String,
}

/// Send the earlier values and look until they are there. `Err`: not sent.
async fn put_back(turn: &Turn<'_>, ready: &Ready, whole: bool) -> Result<Sent, String> {
    let undo = turn.rule.undo.as_ref().ok_or("The rule has no way back.")?;
    let arguments = arguments_back(turn, ready, whole);
    let known = turn.known(&ready.item).with("now", &ready.raw_now);
    let reply = match turn.send(undo, &known, arguments.clone()).await {
        Ok(Reply::NotSent(why)) => return Err(format!("The undo was not sent: {why}")),
        Ok(reply) => reply,
        Err(why) => return Err(format!("The way back could not be filled in: {why}")),
    };
    let said = match &reply {
        Reply::Error { message, .. } => format!(" The product said: {}", answer::short(message)),
        Reply::Answer(a) if answer::says_failed(a) => {
            format!(" The product said: {}", answer::short(&answer::words(a)))
        }
        Reply::Lost(_) => " No answer came back to the undo.".to_owned(),
        _ => String::new(),
    };
    let mut sent = Sent {
        arguments,
        read: None,
        wrong: Vec::new(),
        said,
    };
    let mut waits = LOOK_AFTER.to_vec();
    if matches!(reply, Reply::Lost(_)) {
        waits.push(u64::try_from(turn.journal.limits().settle.as_millis()).unwrap_or(10_000));
    }
    for wait in waits {
        turn.door.wait(Duration::from_millis(wait)).await;
        let Sight::Here(read) = turn.read(&known).await else {
            continue;
        };
        sent.wrong = turn
            .record
            .touched
            .iter()
            .filter(|(_, t)| !is_back(t, &read))
            .map(|(name, _)| name.clone())
            .collect();
        sent.read = Some(read);
        if sent.wrong.is_empty() {
            break;
        }
    }
    Ok(sent)
}

/// Whether a field the call can set, and was not given, went from something
/// to nothing.
fn emptied(turn: &Turn<'_>, given: &Map<String, Value>, now: &Value, read: &Value) -> bool {
    turn.rule.changes.iter().any(|(argument, spec)| {
        let path = path_and_default(spec).0;
        let at = |item: &Value| value::at(item, path).unwrap_or(Value::Null);
        !given.contains_key(argument) && !value::blank(&at(now)) && value::blank(&at(read))
    })
}

/// The changed fields as they were, and for a call that replaces the whole
/// item every other field too: as it is now, unless the call changed it.
fn arguments_back(turn: &Turn<'_>, ready: &Ready, whole: bool) -> Map<String, Value> {
    let record = turn.record;
    let mut out = Map::new();
    let send = |held: &Value, default: &Option<Value>| match default {
        Some(default) if held.is_null() => default.clone(),
        _ => held.clone(),
    };
    for touched in record.touched.values() {
        let Some(argument) = &touched.argument else {
            continue;
        };
        // Every field the call named, one that is back already too: a call may
        // empty what it is not given. Nothing before and nothing now is left
        // out, as the call may not take nothing.
        let nothing = touched.before.is_null() && touched.default.is_none();
        if !nothing || where_now(record, touched, &ready.now) != Now::Before {
            out.insert(argument.clone(), send(&touched.before, &touched.default));
        }
    }
    if whole {
        for (argument, spec) in &turn.rule.changes {
            if out.contains_key(argument) {
                continue;
            }
            let (path, default) = path_and_default(spec);
            let read = |item: &Value| value::at(item, path).unwrap_or(Value::Null);
            let now = read(&ready.now);
            let ours = record
                .after
                .as_ref()
                .is_some_and(|after| value::same(&read(after), &now, false));
            let held = if ours {
                record.before.as_ref().map_or(Value::Null, read)
            } else {
                read(&ready.raw_now)
            };
            // Nothing there, before or now: leaving it out says the same to a
            // call that replaces and to one that does not.
            if held.is_null() && default.is_none() && read(&ready.now).is_null() {
                continue;
            }
            out.insert(argument.clone(), send(&held, &default));
        }
    }
    out
}

/// Whether a touched field holds its earlier value. A field that was empty
/// and has a declared empty value to send is back when it reads empty.
fn is_back(touched: &Touched, read: &Value) -> bool {
    let read = value::at(read, &touched.path).unwrap_or(Value::Null);
    value::same(&read, &touched.before, touched.unordered())
        || (touched.default.is_some()
            && value::empty(&touched.before)
            && value::took(&touched.before, &read, false))
        || touched
            .default
            .as_ref()
            .is_some_and(|d| touched.before.is_null() && value::same(d, &read, false))
}

/// The touched fields are back: look at everything else the two calls did.
fn settled_update(turn: &Turn<'_>, ready: &Ready, read: &Value, aside: &[String]) -> Verdict {
    let before = turn.record.before.as_ref().unwrap_or(&Value::Null);
    let except: Vec<String> = aside
        .iter()
        .filter(|f| !field_same(before, read, f))
        .cloned()
        .collect();
    let named: Vec<&str> = turn
        .record
        .touched
        .values()
        .map(|t| root(&t.path))
        .collect();
    // Something the undo itself changed that neither the call nor a person
    // is known to have.
    let spilled: Vec<String> = solid(&look::differs(turn.rule, &ready.now, read))
        .into_iter()
        .filter(|f| {
            !named.contains(&f.as_str()) && !aside.contains(f) && !field_same(before, read, f)
        })
        .collect();
    // A call that sends only its own fields does not touch others: they moved
    // beside it (a size, a counter, a person at that moment). Said, not failed.
    let mut except = except;
    if !turn.rule.whole {
        except.extend(spilled);
    } else if !spilled.is_empty() {
        return turn.failed(format!(
            "The fields are back, but {} changed while the undo ran. Look at the item in the product.",
            look::listed(&spilled)
        ));
    }
    let fields = look::listed(&turn.record.fields());
    turn.restored(
        &except,
        &format!(
            "{} held the earlier value when read back.",
            capital(&fields)
        ),
    )
}

/// `None`: go on.
async fn guard_create(turn: &Turn<'_>, known: &Known, now: &Value) -> Option<Verdict> {
    let Some(after) = &turn.record.after else {
        // Found after a lost answer: nothing says how the call left it, so
        // the product's own times have to.
        return match (value::made_at(now), touched_at(now)) {
            (Some(made), Some(touched)) if touched > made => Some(refused(
                "The item was changed after it was made, and no answer came back to say by whom.",
            )),
            (_, None) | (None, _) => Some(refused(
                "No answer came back when it was made, and the item does not say whether anybody \
                 changed it since.",
            )),
            _ => match look::inside(turn.door, turn.home, turn.rule, known).await {
                Ok(inside) if look::entries_inside(&inside) == 0 => None,
                Ok(_) => Some(refused(
                    "There is something inside the item, and nothing says whose it is.",
                )),
                Err(why) => Some(refused(format!(
                    "What is inside the item could not be read: {why}"
                ))),
            },
        };
    };
    let changed = look::differs(turn.rule, after, now);
    let real = solid(&changed);
    if !real.is_empty() {
        return Some(turn.someone_changed(&real));
    }
    // Only the "last changed" fields moved. Our own later calls explain
    // that; without any, somebody did something this read does not show.
    if !changed.is_empty() && turn.journal.later_on(turn.record).is_empty() {
        return Some(turn.someone_changed(&changed));
    }
    match look::inside(turn.door, turn.home, turn.rule, known).await {
        Err(why) => Some(refused(format!(
            "What is inside the item could not be read: {why}"
        ))),
        Ok(inside) if inside == turn.record.watched => None,
        Ok(_) => Some(match turn.later_standing() {
            Some(later) => refused(format!(
                "A later call ({}, `{}`) put something inside the item. Undo that one first.",
                later.id, later.tool
            )),
            None => refused(
                "What is inside the item changed since. Removing it would remove somebody's work.",
            ),
        }),
    }
}

/// The instant an item says it was last changed.
fn touched_at(item: &Value) -> Option<i64> {
    item.as_object()?
        .iter()
        .filter(|(k, _)| value::moves_by_itself(k))
        .filter_map(|(_, v)| match v {
            Value::String(s) => value::instant(s),
            Value::Number(n) => n
                .as_i64()
                .filter(|n| *n > 1_000_000_000)
                .map(|n| if n > 100_000_000_000 { n / 1000 } else { n }),
            _ => None,
        })
        .max()
}

/// Whether the rule's listing has `item`. `None` when it cannot tell.
async fn in_listing(turn: &Turn<'_>, known: &Known, item: &Map<String, Value>) -> Option<bool> {
    let wanted = look::key(item);
    look::listing(turn.door, turn.home, turn.rule.find.as_ref()?, known)
        .await
        .ok()
        .map(|entries| entries.iter().any(|entry| entry.key == wanted))
}

async fn undo_create(turn: &Turn<'_>, ready: Ready) -> Verdict {
    let Some(undo) = &turn.rule.undo else {
        return refused("The rule has no way back.");
    };
    let known = turn.known(&ready.item).with("now", &ready.raw_now);
    let was_listed = in_listing(turn, &known, &ready.item).await == Some(true);
    let reply = match turn.send(undo, &known, Map::new()).await {
        Ok(Reply::NotSent(why)) => return refused(format!("The undo was not sent: {why}")),
        Ok(reply) => reply,
        Err(why) => return refused(format!("The way back could not be filled in: {why}")),
    };
    let mut waits = LOOK_AFTER.to_vec();
    if matches!(reply, Reply::Lost(_)) {
        waits.push(u64::try_from(turn.journal.limits().settle.as_millis()).unwrap_or(10_000));
    }
    let mut last = "it is still there".to_owned();
    for wait in waits {
        turn.door.wait(Duration::from_millis(wait)).await;
        match turn.read(&known).await {
            Sight::Absent => {
                turn.journal
                    .change(turn.record.seq, |r| r.item = Some(ready.item.clone()));
                return turn.restored(&[], "What the call made was gone when read back.");
            }
            Sight::Hidden(_) if matches!(&reply, Reply::Answer(answer) if !answer::says_failed(answer)) =>
            {
                return turn.restored(
                    &[],
                    "The product took the removal, and what the call made can no longer be read.",
                );
            }
            // The undo's answer was lost or an error; but the item may no
            // longer be seen, and it left the listing it was in.
            Sight::Hidden(_)
                if was_listed && in_listing(turn, &known, &ready.item).await == Some(false) =>
            {
                return turn.restored(
                    &[],
                    "What the call made can no longer be read, and is gone from the listing.",
                );
            }
            Sight::Here(_) => "it is still there".clone_into(&mut last),
            Sight::Unknown(why) | Sight::Hidden(why) => {
                last = format!("it could not be read afterwards: {why}");
            }
        }
    }
    let said = match &reply {
        Reply::Error { message, .. } => format!(" The product said: {}", answer::short(message)),
        Reply::Answer(a) if answer::says_failed(a) => {
            format!(" The product said: {}", answer::short(&answer::words(a)))
        }
        Reply::Lost(_) => " No answer came back to the undo.".to_owned(),
        _ => String::new(),
    };
    turn.failed(format!("The undo was sent, but {last}.{said}"))
}
