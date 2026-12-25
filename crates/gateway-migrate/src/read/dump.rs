// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Tables out of a plain-text dump of a database, or out of a JSON file that maps
//! table names to lists of rows.
//!
//! `COPY ... FROM stdin;` blocks are read here
//! (<https://www.postgresql.org/docs/current/sql-copy.html>, "Text Format"),
//! `INSERT` statements in [`super::inserts`]. No statement is run.

use std::collections::BTreeMap;

use serde_json::{Map, Value};

use super::{Doc, Source, is_dump};

/// Rows of each table, by its bare name.
pub type Tables = BTreeMap<String, Vec<Value>>;

/// Every table in the `.sql` files of `source` and in `docs` that hold
/// lists of rows under one of `names`.
pub fn tables(source: &Source<'_>, docs: &[Doc<'_>], names: &[&str]) -> Result<Tables, String> {
    let mut out = Tables::new();
    for file in source.files.iter().filter(|f| is_dump(f)) {
        copy_blocks(&file.name, &file.text, &mut out)?;
    }
    for doc in docs {
        for name in names {
            if let Some(Value::Array(rows)) = doc.tree.get(*name) {
                out.entry((*name).to_owned())
                    .or_default()
                    .extend(rows.iter().cloned());
            }
        }
    }
    Ok(out)
}

fn copy_blocks(file: &str, text: &str, out: &mut Tables) -> Result<(), String> {
    let mut lines = text.lines();
    let mut any = false;
    while let Some(line) = lines.next() {
        let Some((table, columns)) = copy_head(line) else {
            continue;
        };
        any = true;
        let rows = out.entry(table.clone()).or_default();
        loop {
            let Some(row) = lines.next() else {
                return Err(format!(
                    "{file} ends in the middle of the table {table}: the dump is cut off"
                ));
            };
            if row == "\\." {
                break;
            }
            let fields: Vec<&str> = row.split('\t').collect();
            if fields.len() != columns.len() {
                return Err(format!(
                    "{file}: a row of the table {table} has {} fields where the table has {} columns",
                    fields.len(),
                    columns.len()
                ));
            }
            let row: Map<String, Value> = columns
                .iter()
                .zip(fields)
                .map(|(c, f)| (c.clone(), field(f)))
                .collect();
            rows.push(Value::Object(row));
        }
    }
    if !any && !super::inserts::read(file, text, out)? {
        return Err(format!(
            "{file} holds no rows; make the dump with `pg_dump --format=plain` or `sqlite3 FILE .dump`"
        ));
    }
    let ends = if text.contains("PostgreSQL database dump") {
        text.contains("PostgreSQL database dump complete")
    } else {
        any || text.trim_end().ends_with("COMMIT;")
    };
    if !ends {
        return Err(format!(
            "{file} lacks the line a dump ends with: it is cut off"
        ));
    }
    Ok(())
}

/// The table and columns of `COPY public.t (a, "b") FROM stdin;`.
fn copy_head(line: &str) -> Option<(String, Vec<String>)> {
    let rest = line.strip_prefix("COPY ")?.strip_suffix(" FROM stdin;")?;
    let (table, columns) = rest.split_once(" (")?;
    let bare = |s: &str| s.trim().trim_matches('"').to_owned();
    let table = bare(table.rsplit('.').next()?);
    let columns = columns.strip_suffix(')')?.split(',').map(bare).collect();
    Some((table, columns))
}

fn field(raw: &str) -> Value {
    if raw == "\\N" {
        return Value::Null;
    }
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('t') => out.push('\t'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('b') => out.push('\u{8}'),
            Some('f') => out.push('\u{c}'),
            Some('v') => out.push('\u{b}'),
            Some(other) => out.push(other),
            None => {}
        }
    }
    Value::String(out)
}

/// A list column: a JSON list, or `PostgreSQL`'s `{a,"b c"}`.
pub fn list(value: Option<&Value>) -> Result<Vec<String>, String> {
    let bad = || "a list column cannot be read".to_owned();
    match value {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::String(s)) if s.starts_with('{') => array(s).ok_or_else(bad),
        Some(Value::String(s)) if s.is_empty() => Ok(Vec::new()),
        Some(Value::String(s)) => serde_json::from_str::<Value>(s)
            .ok()
            .and_then(|v| crate::obj::texts(&v))
            .ok_or_else(bad),
        Some(other) => crate::obj::texts(other).ok_or_else(bad),
    }
}

fn array(s: &str) -> Option<Vec<String>> {
    let inner = s.strip_prefix('{')?.strip_suffix('}')?;
    let mut out = Vec::new();
    let mut chars = inner.chars().peekable();
    while chars.peek().is_some() {
        let mut item = String::new();
        if chars.peek() == Some(&'"') {
            chars.next();
            loop {
                match chars.next()? {
                    '"' => break,
                    '\\' => item.push(chars.next()?),
                    c => item.push(c),
                }
            }
        } else {
            while let Some(c) = chars.next_if(|c| *c != ',') {
                item.push(c);
            }
        }
        out.push(item);
        match chars.next() {
            None => break,
            Some(',') => {}
            Some(_) => return None,
        }
    }
    Some(out)
}

/// A JSON column: the tree, whether it is stored as text or as itself.
pub fn json(value: Option<&Value>) -> Result<Value, String> {
    match value {
        None => Ok(Value::Null),
        Some(Value::String(s)) if s.trim().is_empty() => Ok(Value::Null),
        Some(Value::String(s)) => {
            serde_json::from_str(s).map_err(|_| "a JSON column cannot be read".to_owned())
        }
        Some(other) => Ok(other.clone()),
    }
}
