// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The reads an undo makes: one item, what is inside it, and the listing an
//! item without an id is looked for in.

use serde_json::{Map, Value};

use crate::answer::{self, Sight};
use crate::door::{Door, Purpose, ToolCall};
use crate::journal::{Journal, Record, as_text};
use crate::rule::{CallTemplate, Find, UndoRule};
use crate::template::{self, Known};
use crate::value;
use crate::write::CLOCK_SLACK_SECS;

/// The tool a rule belongs to: its calls stay on the same server.
#[derive(Clone, Copy)]
pub(crate) struct Home<'a> {
    pub(crate) server: &'a str,
    pub(crate) tool: &'a str,
}

/// The call `template` stands for.
pub(crate) fn call(
    home: Home<'_>,
    template: &CallTemplate,
    known: &Known,
) -> Result<ToolCall, String> {
    let arguments = template::fill_map(&template.arguments, known).map_err(|m| m.to_string())?;
    Ok(ToolCall {
        server: home.server.to_owned(),
        tool: template
            .tool
            .clone()
            .unwrap_or_else(|| home.tool.to_owned()),
        request: template.request.clone(),
        arguments: Value::Object(arguments),
    })
}

/// Read the item a rule names.
pub(crate) async fn item(door: &dyn Door, home: Home<'_>, rule: &UndoRule, known: &Known) -> Sight {
    let Some(read) = &rule.read else {
        return Sight::Unknown("the rule has no `read`".to_owned());
    };
    match call(home, read, known) {
        Ok(call) => answer::sight(&door.call(call, Purpose::Read).await, rule.gone.as_ref()),
        Err(why) => Sight::Unknown(why),
    }
}

/// Read what lives inside the item: one answer per `watch` call.
pub(crate) async fn inside(
    door: &dyn Door,
    home: Home<'_>,
    rule: &UndoRule,
    known: &Known,
) -> Result<Vec<Value>, String> {
    let mut out = Vec::with_capacity(rule.watch.len());
    for watch in &rule.watch {
        let call = call(home, watch, known)?;
        let named = call.tool.clone();
        match answer::sight(&door.call(call, Purpose::Read).await, None) {
            Sight::Here(value) => out.push(settled(&value)),
            Sight::Absent => out.push(Value::Null),
            Sight::Unknown(why) | Sight::Hidden(why) => {
                return Err(format!("`{named}` could not be read: {why}"));
            }
        }
    }
    Ok(out)
}

/// A value without the fields that move by themselves, entries in one order.
fn settled(value: &Value) -> Value {
    match value {
        Value::Array(items) => {
            let mut items: Vec<Value> = items.iter().map(settled).collect();
            items.sort_by_key(value::canonical);
            Value::Array(items)
        }
        Value::Object(map) => Value::Object(
            map.iter()
                .filter(|(k, v)| !value::moves_by_itself(k) && !v.is_null())
                .map(|(k, v)| (k.clone(), settled(v)))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// How many entries the watched answers hold.
pub(crate) fn entries_inside(watched: &[Value]) -> usize {
    watched.iter().map(count).sum()
}

fn count(value: &Value) -> usize {
    match value {
        Value::Array(items) => items.len(),
        Value::Object(map) => map.values().filter(|v| v.is_array()).map(count).sum(),
        _ => 0,
    }
}

/// One entry of a listing.
pub(crate) struct Entry {
    /// What names it, as one text to compare.
    pub(crate) key: String,
    /// What names it.
    pub(crate) item: Map<String, Value>,
    /// Whether it holds what the call put in the item.
    pub(crate) matches: bool,
    /// When the product says it was made.
    pub(crate) made_at: Option<i64>,
}

/// List the entries `find` looks through.
pub(crate) async fn listing(
    door: &dyn Door,
    home: Home<'_>,
    find: &Find,
    known: &Known,
) -> Result<Vec<Entry>, String> {
    let call = call(home, &find.list, known)?;
    let list = match answer::sight(&door.call(call, Purpose::Read).await, None) {
        Sight::Here(value) => value::at(&value, &find.entries),
        // An empty place answers "not found" on some products.
        Sight::Absent => Some(Value::Array(Vec::new())),
        Sight::Unknown(why) | Sight::Hidden(why) => return Err(why),
    };
    let entries = match list {
        Some(Value::Array(entries)) => entries,
        Some(Value::Null) => Vec::new(),
        _ => return Err("the listing did not answer with a list".to_owned()),
    };
    // What the call left out, the item it made has nothing in.
    let wanted: Map<String, Value> = find
        .matching
        .iter()
        .map(|(path, sent)| {
            let sent = template::fill(sent, known).unwrap_or(Value::Null);
            (path.clone(), sent)
        })
        .collect();
    entries
        .iter()
        .map(|entry| {
            let named = template::fill_map(&find.item, &known.clone().with("found", entry))
                .map_err(|m| format!("a listed entry has no name: {m}"))?;
            Ok(Entry {
                key: key(&named),
                item: named,
                matches: wanted.iter().all(|(path, sent)| {
                    let read = value::at(entry, path).unwrap_or(Value::Null);
                    value::took(sent, &read, path.contains("[]"))
                }),
                made_at: value::made_at(entry),
            })
        })
        .collect()
}

/// Look for what a create made when no answer named it. `Ok(None)`: the
/// listing is whole, and nothing in it can be the call's.
pub(crate) async fn made(
    journal: &Journal,
    door: &dyn Door,
    record: &Record,
) -> Result<Option<Map<String, Value>>, String> {
    let Some(find) = record.rule.as_ref().and_then(|r| r.find.as_ref()) else {
        return Err(
            "No answer came back that names what was made, and nothing says how to look \
                    for it. Look in the product."
                .to_owned(),
        );
    };
    let home = Home {
        server: &record.server,
        tool: &record.tool,
    };
    let known = Known::new().with("args", &record.args);
    let entries = listing(door, home, find, &known)
        .await
        .map_err(|why| format!("What was made could not be looked for: {why}"))?;
    let listed = record.listed.as_deref().unwrap_or_default();
    let sent = i64::try_from(record.sent_ms / 1000).unwrap_or(i64::MAX);
    let (mut ours, others): (Vec<Entry>, Vec<Entry>) = entries
        .into_iter()
        .filter(|e| !listed.contains(&e.key))
        .filter(|e| e.made_at.is_none_or(|made| made >= sent - CLOCK_SLACK_SECS))
        .filter(|e| !journal.made_by_another(record, &e.item))
        .partition(|e| e.matches);
    match (ours.pop(), ours.is_empty()) {
        (Some(entry), true) => Ok(Some(entry.item)),
        (Some(_), false) => Err(
            "More than one new item looks like what the call made. Look in the product.".to_owned(),
        ),
        // Somebody may have changed it before anyone looked.
        (None, _) if !others.is_empty() => Err(
            "No answer came back. New items are there that do not hold what the call sent, and one \
             of them may be its own. Look in the product."
                .to_owned(),
        ),
        (None, _) if find.whole => Ok(None),
        (None, _) => Err(
            "No answer came back, and what the call may have made was not found. Look in the product."
                .to_owned(),
        ),
    }
}

/// What names an item, as one text.
pub(crate) fn key(item: &Map<String, Value>) -> String {
    let mut parts: Vec<String> = item
        .iter()
        .map(|(k, v)| format!("{k}={}", as_text(v)))
        .collect();
    parts.sort();
    parts.join("&")
}

/// The fields that differ and are compared: `ignore` left out.
pub(crate) fn differs(rule: &UndoRule, a: &Value, b: &Value) -> Vec<String> {
    value::differing(a, b)
        .into_iter()
        .filter(|field| !rule.ignore.iter().any(|i| i == field))
        .collect()
}

/// Field names for a sentence: `title`, `body` and 2 more.
pub(crate) fn listed(fields: &[String]) -> String {
    let named: Vec<String> = fields
        .iter()
        .map(|f| {
            if f.is_empty() {
                "its text".to_owned()
            } else {
                format!("`{f}`")
            }
        })
        .collect();
    match named.as_slice() {
        [] => String::new(),
        [one] => one.clone(),
        [init @ .., last] if named.len() <= 5 => format!("{} and {last}", init.join(", ")),
        many => format!("{} and {} more", many[..4].join(", "), many.len() - 4),
    }
}
