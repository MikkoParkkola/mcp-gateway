// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Reading a path out of a JSON value, and comparing two values.
//!
//! A path is `a.b[0].c`; `labels[].id` reads `id` of every entry.

use serde_json::{Map, Value};

/// The value at `path`, or `None` when a step of it is missing.
/// An empty path is the value itself.
pub fn at(value: &Value, path: &str) -> Option<Value> {
    let path = path.trim();
    if path.is_empty() {
        return Some(value.clone());
    }
    let mut steps = Vec::new();
    for part in path.split('.') {
        let (name, mut rest) = part.split_at(part.find('[').unwrap_or(part.len()));
        if !name.is_empty() {
            steps.push(Step::Key(name));
        }
        while let Some(inner) = rest.strip_prefix('[') {
            let end = inner.find(']')?;
            let index = &inner[..end];
            steps.push(if index.is_empty() {
                Step::Each
            } else {
                Step::Index(index.parse().ok()?)
            });
            rest = &inner[end + 1..];
        }
        if !rest.is_empty() {
            return None;
        }
    }
    walk(value, &steps)
}

enum Step<'a> {
    Key(&'a str),
    Index(usize),
    Each,
}

fn walk(value: &Value, steps: &[Step<'_>]) -> Option<Value> {
    let Some((step, rest)) = steps.split_first() else {
        return Some(value.clone());
    };
    match step {
        Step::Key(key) => walk(value.get(key)?, rest),
        Step::Index(index) => walk(value.get(index)?, rest),
        // A missing or null list reads as an empty one: products send either.
        Step::Each if value.is_null() => Some(Value::Array(Vec::new())),
        Step::Each => value
            .as_array()?
            .iter()
            .map(|entry| walk(entry, rest))
            .collect::<Option<Vec<_>>>()
            .map(Value::Array),
    }
}

/// Whether two values are the same state. Object key order never matters;
/// two spellings of one instant are equal; a set of scalars read through
/// `[]` has no order.
pub fn same(a: &Value, b: &Value, unordered: bool) -> bool {
    match (a, b) {
        (Value::Array(x), Value::Array(y)) if unordered => {
            x.len() == y.len() && sorted(x) == sorted(y)
        }
        (Value::Array(x), Value::Array(y)) => {
            x.len() == y.len() && x.iter().zip(y).all(|(l, r)| same(l, r, false))
        }
        (Value::Object(x), Value::Object(y)) => {
            x.len() == y.len()
                && x.iter()
                    .all(|(k, v)| y.get(k).is_some_and(|other| same(v, other, false)))
        }
        (Value::String(x), Value::String(y)) => {
            x == y || instant(x).is_some_and(|at| instant(y) == Some(at))
        }
        (Value::Number(x), Value::Number(y)) => x == y || x.as_f64() == y.as_f64(),
        _ => a == b,
    }
}

/// Whether a value read back is the value sent, allowing what products do on
/// the way in: trimmed text, other line ends, a number sent as text, a colour
/// without its hash, and nothing / null / empty for one another.
pub fn took(sent: &Value, read: &Value, unordered: bool) -> bool {
    if same(sent, read, unordered) || (empty(sent) && empty(read)) {
        return true;
    }
    match (sent, read) {
        (Value::String(x), Value::String(y)) => tidy(x) == tidy(y) || same_colour(x, y),
        (Value::Number(n), Value::String(s)) | (Value::String(s), Value::Number(n)) => {
            s.trim() == n.to_string()
        }
        (Value::Bool(b), Value::String(s)) | (Value::String(s), Value::Bool(b)) => {
            s.trim().eq_ignore_ascii_case(&b.to_string())
        }
        (Value::Array(x), Value::Array(y)) if x.len() == y.len() => {
            if unordered {
                let mut left: Vec<&Value> = y.iter().collect();
                x.iter().all(|item| {
                    left.iter()
                        .position(|other| took(item, other, false))
                        .map(|i| left.swap_remove(i))
                        .is_some()
                })
            } else {
                x.iter().zip(y).all(|(l, r)| took(l, r, false))
            }
        }
        _ => false,
    }
}

/// Null, empty text, an empty list or an empty object.
pub fn empty(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::String(s) => s.is_empty(),
        Value::Array(a) => a.is_empty(),
        Value::Object(o) => o.is_empty(),
        _ => false,
    }
}

/// Empty, or what a product with typed fields shows for "not set": zero,
/// false, and the year one.
pub fn blank(value: &Value) -> bool {
    match value {
        Value::Bool(b) => !b,
        Value::Number(n) => n.as_f64() == Some(0.0),
        Value::String(s) => s.is_empty() || s.starts_with("0001-01-01"),
        other => empty(other),
    }
}

fn tidy(text: &str) -> String {
    text.replace("\r\n", "\n").trim().to_owned()
}

/// `#00aabb` and `00AABB`: products show a colour with or without the hash.
fn same_colour(a: &str, b: &str) -> bool {
    let bare = |s: &str| s.trim().trim_start_matches('#').to_ascii_lowercase();
    let (a, b) = (bare(a), bare(b));
    a == b && matches!(a.len(), 3 | 6 | 8) && a.bytes().all(|c| c.is_ascii_hexdigit())
}

fn sorted(items: &[Value]) -> Vec<String> {
    let mut out: Vec<String> = items.iter().map(canonical).collect();
    out.sort();
    out
}

/// One spelling for one value, whatever map type `serde_json` was built with.
pub fn canonical(value: &Value) -> String {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let body: Vec<String> = keys
                .into_iter()
                .map(|k| format!("{}:{}", Value::String(k.clone()), canonical(&map[k])))
                .collect();
            format!("{{{}}}", body.join(","))
        }
        Value::Array(items) => {
            let body: Vec<String> = items.iter().map(canonical).collect();
            format!("[{}]", body.join(","))
        }
        other => other.to_string(),
    }
}

/// The top-level fields whose value differs between two objects. A value
/// that is not an object is one unnamed field.
pub fn differing(a: &Value, b: &Value) -> Vec<String> {
    let (Value::Object(x), Value::Object(y)) = (a, b) else {
        return if same(a, b, false) {
            Vec::new()
        } else {
            vec![String::new()]
        };
    };
    let mut out: Vec<String> = x
        .iter()
        .filter(|(k, v)| !same_or_absent(Some(v), y.get(*k)))
        .map(|(k, _)| k.clone())
        .collect();
    out.extend(
        y.iter()
            .filter(|(k, v)| !x.contains_key(*k) && !same_or_absent(None, Some(v)))
            .map(|(k, _)| k.clone()),
    );
    out.sort();
    out
}

/// A field a product leaves out and one it sends as null are one state.
fn same_or_absent(a: Option<&Value>, b: Option<&Value>) -> bool {
    same(a.unwrap_or(&Value::Null), b.unwrap_or(&Value::Null), false)
}

/// Seconds since 1970 for an RFC 3339 instant with a date and a time.
/// The year-one instant some products write for "never" is left alone.
pub fn instant(text: &str) -> Option<i64> {
    let bytes = text.as_bytes();
    if bytes.len() < 20 || bytes[4] != b'-' || bytes[7] != b'-' || !matches!(bytes[10], b'T' | b' ')
    {
        return None;
    }
    let number = |range: std::ops::Range<usize>| text.get(range)?.parse::<i64>().ok();
    let (year, month, day) = (number(0..4)?, number(5..7)?, number(8..10)?);
    let (hour, minute, second) = (number(11..13)?, number(14..16)?, number(17..19)?);
    let zone = text.get(19..)?;
    let zone = zone.trim_start_matches(|c: char| c == '.' || c.is_ascii_digit());
    let offset = if zone.eq_ignore_ascii_case("z") {
        0
    } else {
        let sign = match zone.as_bytes().first()? {
            b'+' => 1,
            b'-' => -1,
            _ => return None,
        };
        let digits: String = zone[1..].chars().filter(char::is_ascii_digit).collect();
        let hours: i64 = digits.get(0..2)?.parse().ok()?;
        let minutes: i64 = digits.get(2..4).unwrap_or("0").parse().ok()?;
        sign * (hours * 3600 + minutes * 60)
    };
    // Days from the civil date (proleptic Gregorian, March-based years).
    let shifted = if month <= 2 { year - 1 } else { year };
    let era = shifted.div_euclid(400);
    let of_era = shifted - era * 400;
    let of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let days = era * 146_097 + of_era * 365 + of_era / 4 - of_era / 100 + of_year - 719_468;
    Some(days * 86_400 + hour * 3600 + minute * 60 + second - offset)
}

/// The names products give a field that moves on every touch.
pub fn moves_by_itself(field: &str) -> bool {
    let name: String = field
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .collect::<String>()
        .to_ascii_lowercase();
    matches!(
        name.as_str(),
        "updated"
            | "updatedat"
            | "updateat"
            | "updatedon"
            | "updatetime"
            | "modified"
            | "modifiedat"
            | "modifiedon"
            | "modifytime"
            | "lastmodified"
            | "lastmodifiedtime"
            | "lastmodifieddate"
            | "lastupdated"
            | "lastupdate"
            | "lastedited"
            | "lasteditedtime"
            | "lasteditedat"
            | "lastactivityat"
            | "lastpostat"
            | "editat"
            | "editedat"
            | "dateupdated"
            | "datemodified"
            | "etag"
            | "version"
            | "rev"
            | "revision"
            | "sequence"
            | "changedate"
            | "mtime"
            | "updatedby"
            | "lastmodifiedby"
            | "syncat"
            | "lastcommitsha"
            | "lastcommitterdate"
            | "lastauthordate"
            | "lastcommitdate"
            | "lastcommitat"
    )
}

/// Give each object inside `state` that shows the item `was` the id, and what
/// else a product writes itself, of the item `is`.
///
/// An object shows `was` when most of its fields are fields of `was`, an id
/// they share is equal, and so is every text and flag they share, one text at
/// least. Numbers may differ: they are often counts.
pub fn replace_inside(state: &mut Value, was: &Value, is: &Value) -> bool {
    let shows = |inner: &Value| {
        let (Some(inner), Some(was)) = (inner.as_object(), was.as_object()) else {
            return false;
        };
        let (mut named, mut said) = (false, false);
        for (key, held) in inner {
            let Some(other) = was.get(key) else { continue };
            if held.is_object() || held.is_array() || moves_by_itself(key) {
                continue;
            }
            let text = held.as_str().is_some_and(|text| !text.is_empty());
            if held == other {
                named |= born_with(key) && !blank(held);
                said |= text && !born_with(key);
            } else if text || born_with(key) || held.is_boolean() {
                return false;
            }
        }
        named && said && inner.keys().filter(|key| was.contains_key(*key)).count() * 2 > inner.len()
    };
    let mut changed = false;
    let inner: Vec<&mut Value> = match state {
        Value::Array(items) => items.iter_mut().collect(),
        Value::Object(map) => map.values_mut().collect(),
        _ => return false,
    };
    for value in inner {
        if shows(value) {
            for (key, held) in value.as_object_mut().into_iter().flatten() {
                if (born_with(key) || moves_by_itself(key))
                    && let Some(now) = is.get(key).filter(|now| *now != held)
                {
                    *held = now.clone();
                    changed = true;
                }
            }
        } else {
            changed |= replace_inside(value, was, is);
        }
    }
    changed
}

/// The fields a product writes when it makes an item: never the same twice.
pub fn born_with(field: &str) -> bool {
    let name: String = field
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .collect::<String>()
        .to_ascii_lowercase();
    matches!(
        name.as_str(),
        "id" | "nodeid"
            | "uuid"
            | "uid"
            | "number"
            | "iid"
            | "index"
            | "key"
            | "identifier"
            | "created"
            | "createdat"
            | "createat"
            | "createdon"
            | "createtime"
            | "creationtime"
            | "createddate"
            | "datecreated"
            | "createdby"
            | "creator"
            | "author"
            | "user"
            | "owner"
            | "url"
            | "htmlurl"
            | "weburl"
            | "selflink"
            | "htmllink"
            | "href"
            | "links"
            | "link"
    )
}

/// The instant an item says it was made, whatever the field is called.
pub fn made_at(item: &Value) -> Option<i64> {
    let map: &Map<String, Value> = item.as_object()?;
    for (field, value) in map {
        let name: String = field
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .collect::<String>()
            .to_ascii_lowercase();
        if matches!(
            name.as_str(),
            "created"
                | "createdat"
                | "createat"
                | "createdon"
                | "createtime"
                | "creationtime"
                | "createddate"
                | "datecreated"
        ) {
            return match value {
                Value::String(s) => instant(s),
                // Seconds, or milliseconds when too large for seconds.
                Value::Number(n) => n
                    .as_i64()
                    .map(|n| if n > 100_000_000_000 { n / 1000 } else { n }),
                _ => None,
            };
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_path_reads_keys_indexes_and_every_entry() {
        let v = json!({"a": {"b": [{"id": 3}, {"id": 1}]}, "n": null});
        assert_eq!(at(&v, "a.b[1].id"), Some(json!(1)));
        assert_eq!(at(&v, "a.b[].id"), Some(json!([3, 1])));
        assert_eq!(at(&v, "n[].id"), Some(json!([])));
        assert_eq!(at(&v, "a.c"), None);
        assert_eq!(at(&v, ""), Some(v.clone()));
        assert_eq!(at(&v, "a.b[x]"), None);
    }

    #[test]
    fn one_instant_in_two_spellings_is_one_state() {
        let (a, b) = (
            json!("2026-12-25T10:00:00Z"),
            json!("2026-12-25T12:00:00.000+02:00"),
        );
        assert!(same(&a, &b, false));
        assert!(!same(&a, &json!("2026-12-25T10:00:01Z"), false));
        assert_eq!(instant("1970-01-02T00:00:00Z"), Some(86_400));
        assert_eq!(instant("not a date at all, no"), None);
    }

    #[test]
    fn took_allows_what_products_tidy_and_same_does_not() {
        assert!(took(&json!("a\r\nb "), &json!("a\nb"), false));
        assert!(!same(&json!("a "), &json!("a"), false));
        assert!(took(&json!(""), &Value::Null, false));
        assert!(!same(&json!(""), &Value::Null, false));
        assert!(took(&json!(["2", 1]), &json!([1, 2]), true));
        assert!(!took(&json!([1, 2]), &json!([2, 1]), false));
        assert!(took(&json!("#00AAbb"), &json!("00aabb"), false));
        assert!(!took(&json!("#a tag"), &json!("a tag"), false));
    }

    #[test]
    fn differing_names_the_fields() {
        let a = json!({"x": 1, "y": null, "z": [1]});
        assert_eq!(differing(&a, &json!({"x": 2, "z": [1]})), ["x"]);
        assert_eq!(differing(&a, &json!({"x": 1, "z": [1], "w": 0})), ["w"]);
    }

    #[test]
    fn an_item_made_again_is_shown_under_its_new_id() {
        let was = json!({"id": 5, "name": "bug", "color": "red"});
        let is = json!({"id": 9, "name": "bug", "color": "red"});
        let mut issue = json!({"id": 5, "size": 5, "labels": [{"id": 5, "name": "bug"},
            {"id": 6, "name": "docs"}], "other": {"id": 5, "name": "else"}});
        assert!(replace_inside(&mut issue, &was, &is));
        assert_eq!(
            issue["labels"],
            json!([{"id": 9, "name": "bug"}, {"id": 6, "name": "docs"}])
        );
        // A count has moved, and the flag beside it says it is another item.
        let was = json!({"id": 5, "title": "one", "open": 0, "locked": false});
        let is = json!({"id": 9, "title": "one", "open": 0, "locked": false});
        let mut issue = json!({"a": {"id": 5, "title": "one", "open": 1},
            "b": {"id": 5, "title": "one", "locked": true}});
        assert!(replace_inside(&mut issue, &was, &is));
        assert_eq!(issue["a"], json!({"id": 9, "title": "one", "open": 1}));
        assert_eq!(issue["b"]["id"], json!(5));
        let mut issue = json!({"id": 5, "other": {"id": 5, "name": "else"}});
        assert!(!replace_inside(&mut issue, &was, &is));
        // The same number on something else is not that item.
        assert_eq!(
            (&issue["id"], &issue["other"]["id"]),
            (&json!(5), &json!(5))
        );
    }
}
