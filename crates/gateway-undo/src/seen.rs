// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! After a write: see what it did, while nobody has had time to change it.

use std::time::Duration;

use serde_json::{Map, Value};

use crate::answer::{self, Sight};
use crate::door::{Door, Reply};
use crate::journal::{Ended, Journal, Record, Standing, Touched};
use crate::keep;
use crate::look::{self, Home};
use crate::mark::{Mark, Promise};
use crate::rule::{Effect, UndoRule, path_and_default};
use crate::template::{self, Known};
use crate::value;
use crate::write::{CLOCK_SLACK_SECS, Prepared, Written, odd_key, proof_key};

/// Waits between looks at a product that has not caught up with itself.
const LOOK_AGAIN: [u64; 2] = [150, 600];

/// See what the write did, and correct the record. `None` when there is no
/// record to correct: the call was never sent, or changes nothing.
pub async fn after(
    journal: &Journal,
    door: &dyn Door,
    prepared: Prepared,
    reply: &Reply,
) -> Option<Written> {
    let seq = prepared.seq?;
    if let Reply::NotSent(_) = reply {
        journal.forget(seq);
        return None;
    }
    let ended = match reply {
        Reply::Answer(answer) if answer::says_failed(answer) => Ended::Failed,
        Reply::Answer(_) => Ended::Answered,
        // A server error or a timeout in between says nothing about whether
        // the product acted, or will yet.
        Reply::Error {
            status: Some(status),
            ..
        } if *status >= 500 || *status == 408 => Ended::Lost,
        Reply::Error { .. } => Ended::Failed,
        Reply::NotSent(_) | Reply::Lost(_) => Ended::Lost,
    };
    let now = door.now_ms();
    journal.change(seq, |r| {
        r.ended = ended;
        r.ended_ms = now;
    })?;
    let record = journal.get(seq)?;
    if ended == Ended::Lost {
        glimpse(journal, door, &record).await;
    } else if let Some(rule) = record
        .rule
        .clone()
        .filter(|_| record.mark.promise != Promise::No)
    {
        let found = observe(door, &record, &rule, reply).await;
        journal.change(seq, |r| {
            r.item = found.item;
            r.after = found.after;
            r.watched = found.watched;
            r.hidden = found.hidden;
            if found.emptied
                && let Some(rule) = &mut r.rule
            {
                rule.whole = true;
            }
            if found.nothing {
                r.standing = Standing::NothingToUndo;
            }
            if let Some(trouble) = &found.trouble {
                r.mark = Mark::no(trouble);
            }
            r.trouble = found.trouble;
        })?;
        if found.odd {
            journal.note(&odd_key(&proof_key(&record, &rule)), false);
        }
        // The answer named nothing: look for what was made while nobody has
        // had time to change it.
        if let Some(record) = journal.get(seq)
            && record.mark.promise != Promise::No
            && rule.effect == Effect::Create
            && record.item.is_none()
        {
            glimpse(journal, door, &record).await;
        }
    }
    let record = journal.get(seq)?;
    let mark = match record.standing {
        Standing::NothingToUndo => Mark::new(Promise::NothingToUndo, "The call changed nothing."),
        _ => record.mark,
    };
    Some(Written {
        id: record.id,
        mark,
    })
}

/// One look after a lost answer. If the write is there already, how it left
/// the item is kept, so that a later change by a person can be told from it.
/// If not, it may still land, and the undo looks again.
async fn glimpse(journal: &Journal, door: &dyn Door, record: &Record) {
    let Some(rule) = record
        .rule
        .clone()
        .filter(|_| record.mark.promise != Promise::No)
    else {
        return;
    };
    let mut record = record.clone();
    if rule.effect == Effect::Create && record.item.is_none() {
        match look::made(journal, door, &record).await {
            Ok(Some(item)) => record.item = Some(item),
            _ => return,
        }
    }
    if rule.effect == Effect::Delete {
        return;
    }
    let home = Home {
        server: &record.server,
        tool: &record.tool,
    };
    let item = record.item.clone().map_or(Value::Null, Value::Object);
    let known = Known::new().with("args", &record.args).with("item", &item);
    let Sight::Here(after) = look::item(door, home, &rule, &known).await else {
        return;
    };
    let after = keep::kept(&after, &|text| door.is_secret(text));
    let watched = match rule.effect {
        Effect::Create => match look::inside(door, home, &rule, &known).await {
            Ok(watched) if not_new(&record, &rule, &after).is_none() => watched,
            _ => return,
        },
        // Landed only when every field holds what was sent.
        _ if record.touched.values().all(|t| {
            seen(t, &after) == Seen::Taken || value::took(&t.sent, &t.before, t.unordered())
        }) =>
        {
            Vec::new()
        }
        _ => return,
    };
    journal.change(record.seq, |r| {
        r.item = record.item;
        r.after = Some(after);
        r.watched = watched;
    });
}

/// What was seen right after a write.
#[allow(clippy::struct_excessive_bools)] // four facts, each on its own
#[derive(Default)]
struct Found {
    item: Option<Map<String, Value>>,
    after: Option<Value>,
    watched: Vec<Value>,
    /// The call changed nothing.
    nothing: bool,
    /// Why it cannot be undone after all.
    trouble: Option<String>,
    /// The product keeps a field in another shape than it was sent.
    odd: bool,
    /// The call emptied fields it did not name: it replaces the whole item,
    /// whatever its definition says, and so would its undo.
    emptied: bool,
    /// The item the call removed now reads as "you may not see this".
    hidden: bool,
}

async fn observe(door: &dyn Door, record: &Record, rule: &UndoRule, reply: &Reply) -> Found {
    let home = Home {
        server: &record.server,
        tool: &record.tool,
    };
    let known = Known::new().with("args", &record.args);
    match rule.effect {
        Effect::Create => created(door, record, rule, reply, home, &known).await,
        Effect::Update => updated(door, record, rule, home, &known).await,
        Effect::Delete => {
            let item = record.item.clone();
            let known = known.with("item", &item.clone().map_or(Value::Null, Value::Object));
            let mut found = Found {
                item,
                ..Found::default()
            };
            for wait in [0, LOOK_AGAIN[0], LOOK_AGAIN[1]] {
                door.wait(Duration::from_millis(wait)).await;
                match look::item(door, home, rule, &known).await {
                    // Unknown is looked at again when the undo is asked for.
                    Sight::Absent | Sight::Unknown(_) => return found,
                    Sight::Hidden(_) => {
                        found.hidden = record.ended == Ended::Answered;
                        return found;
                    }
                    Sight::Here(_) => {}
                }
            }
            found.nothing = true;
            found
        }
        Effect::Nothing | Effect::Cannot => Found::default(),
    }
}

async fn updated(
    door: &dyn Door,
    record: &Record,
    rule: &UndoRule,
    home: Home<'_>,
    known: &Known,
) -> Found {
    let item = record.item.clone();
    let known = known
        .clone()
        .with("item", &item.clone().map_or(Value::Null, Value::Object));
    let mut found = Found {
        item,
        ..Found::default()
    };
    for wait in [0, LOOK_AGAIN[0], LOOK_AGAIN[1]] {
        door.wait(Duration::from_millis(wait)).await;
        let Sight::Here(after) = look::item(door, home, rule, &known).await else {
            // The guard falls back on the values sent.
            return found;
        };
        let after = keep::kept(&after, &|text| door.is_secret(text));
        let states: Vec<Seen> = record.touched.values().map(|t| seen(t, &after)).collect();
        found.emptied = record
            .before
            .as_ref()
            .is_some_and(|before| emptied(record, rule, before, &after));
        found.after = Some(after);
        if states.contains(&Seen::Neither) {
            let fields: Vec<String> = record
                .touched
                .iter()
                .zip(&states)
                .filter(|(_, s)| **s == Seen::Neither)
                .map(|((name, _), _)| name.clone())
                .collect();
            found.trouble = Some(format!(
                "right after the call, {} held neither the old value nor the one sent, so \
                 another person's change could not be told from it",
                look::listed(&fields)
            ));
            found.odd = true;
            return found;
        }
        let whole_moved = rule.whole
            && record
                .before
                .as_ref()
                .zip(found.after.as_ref())
                .is_some_and(|(b, a)| {
                    look::differs(rule, b, a)
                        .iter()
                        .any(|f| !value::moves_by_itself(f))
                });
        if states.contains(&Seen::Taken) || whole_moved {
            return found;
        }
        found.nothing = true;
    }
    found.nothing = true;
    found
}

/// Whether a field the call can set, and did not name, went from something to
/// nothing while it ran.
fn emptied(record: &Record, rule: &UndoRule, before: &Value, after: &Value) -> bool {
    rule.changes.iter().any(|(argument, spec)| {
        let path = path_and_default(spec).0;
        let read = |item: &Value| value::at(item, path).unwrap_or(Value::Null);
        !record.touched.contains_key(argument)
            && !value::blank(&read(before))
            && value::blank(&read(after))
    })
}

/// What one touched field holds.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Seen {
    /// What was sent, and that is a change.
    Taken,
    /// What it held before.
    Before,
    Neither,
}

fn seen(touched: &Touched, item: &Value) -> Seen {
    let read = value::at(item, &touched.path).unwrap_or(Value::Null);
    if value::same(&read, &touched.before, touched.unordered()) {
        Seen::Before
    } else if value::took(&touched.sent, &read, touched.unordered()) {
        Seen::Taken
    } else {
        Seen::Neither
    }
}

async fn created(
    door: &dyn Door,
    record: &Record,
    rule: &UndoRule,
    reply: &Reply,
    home: Home<'_>,
    known: &Known,
) -> Found {
    let mut found = Found::default();
    let result = match reply {
        Reply::Answer(answer) if !answer::says_failed(answer) => answer::payload(answer),
        _ => Value::Null,
    };
    let named = record.item.clone().or_else(|| {
        template::fill_map(&rule.item, &known.clone().with("result", &result))
            .ok()
            .filter(|item| !item.values().any(value::empty))
    });
    let Some(item) = named else {
        if record.ended == Ended::Failed && rule.find.is_none() {
            // It said it failed and named nothing.
            found.trouble = Some(
                "the call failed, and nothing says whether it made something first".to_owned(),
            );
        } else if rule.find.is_none() {
            found.trouble = Some("the answer did not say what was made".to_owned());
        }
        // With `find`, the undo looks for it.
        return found;
    };
    if record.listed.as_ref().is_some_and(|ids| {
        let key = rule.find.as_ref().map_or_else(String::new, |f| {
            let keys: Vec<&String> = f.item.keys().collect();
            look::key(
                &item
                    .iter()
                    .filter(|(k, _)| keys.contains(k))
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
            )
        });
        ids.contains(&key)
    }) {
        found.item = Some(item);
        found.trouble = Some(
            "the item was there before the call, so removing it would remove somebody's work"
                .to_owned(),
        );
        return found;
    }
    let known = known.clone().with("item", &Value::Object(item.clone()));
    for wait in [0, LOOK_AGAIN[0], LOOK_AGAIN[1]] {
        door.wait(Duration::from_millis(wait)).await;
        match look::item(door, home, rule, &known).await {
            Sight::Here(after) => {
                if let Some(trouble) = not_new(record, rule, &after) {
                    found.trouble = Some(trouble);
                }
                found.after = Some(keep::kept(&after, &|text| door.is_secret(text)));
                match look::inside(door, home, rule, &known).await {
                    Ok(watched) => found.watched = watched,
                    Err(why) => found.trouble = Some(why),
                }
                break;
            }
            Sight::Absent | Sight::Unknown(_) | Sight::Hidden(_) => {}
        }
    }
    if found.after.is_none() && found.trouble.is_none() {
        if record.ended == Ended::Failed {
            found.nothing = true;
        } else {
            found.trouble = Some(
                "what was made could not be read back, so later changes to it could not be seen"
                    .to_owned(),
            );
        }
    }
    found.item = Some(item);
    found
}

/// Why the item is not the call's own: the product says it is older.
fn not_new(record: &Record, rule: &UndoRule, after: &Value) -> Option<String> {
    if rule.always_new || (rule.named_by_args() && record.listed.is_none()) {
        return None;
    }
    let made = match &rule.made_at {
        Some(path) => value::at(after, path).and_then(|v| v.as_str().and_then(value::instant)),
        None => value::made_at(after),
    };
    let sent = i64::try_from(record.sent_ms / 1000).unwrap_or(i64::MAX);
    match made {
        Some(made) if made < sent - CLOCK_SLACK_SECS => Some(
            "the item is older than the call, so removing it would remove somebody's work"
                .to_owned(),
        ),
        None if rule.find.is_none() => {
            Some("nothing shows whether the item is new or was there before".to_owned())
        }
        _ => None,
    }
}
