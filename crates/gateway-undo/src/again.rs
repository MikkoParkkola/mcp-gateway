// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Taking a delete back: the item is made again from what it held.

use std::time::Duration;

use serde_json::{Map, Value};

use crate::answer::{self, Sight};
use crate::door::Reply;
use crate::look;
use crate::report::Outcome;
use crate::rule::UndoRule;
use crate::step::{Ready, Turn, Verdict, solid};
use crate::template;
use crate::value;

pub(crate) async fn undo_delete(turn: &Turn<'_>, ready: Ready) -> Verdict {
    let Some(undo) = &turn.rule.undo else {
        return (Outcome::Refused, "The rule has no way back.".to_owned());
    };
    let known = turn.known(&ready.item).with("now", &ready.now);
    // What is listed now, so that a lost answer can be told from an item
    // that was there.
    let listed = match &turn.rule.find {
        Some(find) => match look::listing(turn.door, turn.home, find, &known).await {
            Ok(entries) => Some(entries.into_iter().map(|e| e.key).collect::<Vec<_>>()),
            Err(why) => {
                return (
                    Outcome::Refused,
                    format!("The items there now could not be listed: {why}"),
                );
            }
        },
        None => None,
    };
    let reply = match turn.send(undo, &known, Map::new()).await {
        Ok(Reply::NotSent(why)) => {
            return (Outcome::Refused, format!("The undo was not sent: {why}"));
        }
        Ok(reply) => reply,
        Err(why) => {
            return (
                Outcome::Refused,
                format!("The way back could not be filled in: {why}"),
            );
        }
    };
    let result = match &reply {
        Reply::Answer(a) if !answer::says_failed(a) => answer::payload(a),
        _ => Value::Null,
    };
    let named = template::fill_map(&turn.rule.recreated, &known.clone().with("result", &result))
        .ok()
        .filter(|item| !item.values().any(value::empty));
    let new = match named {
        Some(new) => new,
        None => match find_again(turn, &known, listed.as_deref()).await {
            Some(new) => new,
            None => {
                return turn.failed(match &reply {
                    Reply::Error { message, status } if status.is_none_or(|s| s >= 500) => format!(
                        "The product answered with an error, and the item made again was not found. It may be there all the same; look in the product before trying again. The product said: {}",
                        answer::short(message)
                    ),
                    Reply::Error { message, .. } => format!("The product refused to make the item again: {}", answer::short(message)),
                    Reply::Answer(a) if answer::says_failed(a) => {
                        format!("The product refused to make the item again: {}", answer::short(&answer::words(a)))
                    }
                    _ => "The item may have been made again, but no answer said so. Look in the product before trying again.".to_owned(),
                });
            }
        },
    };
    verify(turn, &new, &reply).await
}

async fn verify(turn: &Turn<'_>, new: &Map<String, Value>, reply: &Reply) -> Verdict {
    let known = turn.known(new);
    let mut last = String::new();
    for wait in [0, 200, 800, 2_000] {
        turn.door.wait(Duration::from_millis(wait)).await;
        match turn.read(&known).await {
            Sight::Here(read) => {
                let before = turn.record.before.as_ref().unwrap_or(&Value::Null);
                let mut differs: Vec<String> = solid(&look::differs(turn.rule, before, &read))
                    .into_iter()
                    .filter(|f| !value::born_with(f))
                    .collect();
                // Exactly what was sent back: `milestone.id`, not all that is
                // shown of the milestone, which counts its own items.
                let (born, wrong): (Vec<String>, Vec<String>) = solid(&sent_back(turn.rule))
                    .into_iter()
                    .filter(|path| {
                        let of = |item: &Value| value::at(item, path).unwrap_or(Value::Null);
                        // The product gives the new item its own id.
                        let renamed = turn.record.item.as_ref().is_some_and(|old| {
                            old != new
                                && old.values().any(|v| value::same(v, &of(before), false))
                                && new.values().any(|v| value::same(v, &of(&read), false))
                        });
                        !renamed && !value::same(&of(before), &of(&read), path.contains("[]"))
                    })
                    .partition(|path| value::born_with(path));
                // A product may give these anew whatever it is sent: said, not
                // taken for a failure.
                differs.extend(born);
                if !wrong.is_empty() {
                    last = format!(
                        "The item was made again, but {} is not as before",
                        look::listed(&wrong)
                    );
                    continue;
                }
                if let Some(old) = &turn.record.item
                    && old != new
                {
                    turn.journal
                        .made_again(&turn.record.server, old, new, &read);
                }
                let how = if turn.record.item.as_ref() == Some(new) {
                    "The item was made again and read back.".to_owned()
                } else {
                    format!(
                        "The item was made again and read back. It now has a new name ({}).",
                        look::key(new)
                    )
                };
                return turn.restored(&differs, &how);
            }
            Sight::Absent => "The item is still not there".clone_into(&mut last),
            Sight::Unknown(why) | Sight::Hidden(why) => {
                last = format!("The item could not be read afterwards: {why}");
            }
        }
    }
    if let Reply::Error { message, .. } = reply {
        last = format!("{last}. The product said: {}", answer::short(message));
    }
    turn.failed(format!("{last}."))
}

/// The parts of the earlier state the way back sends, as paths.
fn sent_back(rule: &UndoRule) -> Vec<String> {
    rule.undo
        .iter()
        .flat_map(|c| c.arguments.values())
        .flat_map(template::names)
        .filter_map(|name| name.strip_prefix("before.").map(str::to_owned))
        .collect()
}

/// Look for the item made again when no answer named it.
async fn find_again(
    turn: &Turn<'_>,
    known: &template::Known,
    listed: Option<&[String]>,
) -> Option<Map<String, Value>> {
    let (find, listed) = (turn.rule.find.as_ref()?, listed?);
    let settle = turn.journal.limits().settle;
    for wait in [Duration::ZERO, Duration::from_secs(1), settle] {
        turn.door.wait(wait).await;
        let Ok(entries) = look::listing(turn.door, turn.home, find, known).await else {
            continue;
        };
        let mut new: Vec<Map<String, Value>> = entries
            .into_iter()
            .filter(|e| e.matches && !listed.contains(&e.key))
            .map(|e| e.item)
            .collect();
        if new.len() == 1 {
            return new.pop();
        }
        if new.len() > 1 {
            return None;
        }
    }
    None
}
