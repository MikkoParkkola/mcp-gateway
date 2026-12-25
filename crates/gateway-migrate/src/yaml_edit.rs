// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Lays a change over a YAML file as text, so comments and every untouched
//! line survive. The result is parsed again and must equal the old tree with
//! the change merged in; otherwise nothing is returned.

use serde_json::Value;

use crate::ParseYaml;
use crate::dest::{ONLY, merge};

/// Why a file cannot be edited as text.
pub const NOT_IN_PLACE: &str = "the change cannot be made in this file as a text edit that keeps its comments (it uses anchors, \
     inline `{...}` or an unusual layout)";

/// `original` with `delta` laid over it.
pub fn edit(original: &str, delta: &Value, parse: ParseYaml<'_>) -> Result<String, String> {
    if delta.as_object().is_some_and(serde_json::Map::is_empty) {
        return Ok(original.to_owned());
    }
    let mut want = match parse(original)? {
        Value::Null => Value::Object(serde_json::Map::new()),
        tree => tree,
    };
    merge(&mut want, delta);
    let mut lines: Vec<String> = original.lines().map(str::to_owned).collect();
    let end = lines.len();
    lay(&mut lines, 0, end, 0, delta).ok_or(NOT_IN_PLACE)?;
    let eol = if original.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let mut text = lines.join(eol);
    text.push_str(eol);
    if parse(&text)? != want {
        return Err(NOT_IN_PLACE.to_owned());
    }
    Ok(text)
}

fn indent_of(line: &str) -> usize {
    line.len() - line.trim_start_matches(' ').len()
}

fn blank(line: &str) -> bool {
    let line = line.trim_start();
    line.is_empty() || line.starts_with('#')
}

/// The end of the block whose header is `at`: the first later line that is
/// not deeper than `indent`, with trailing blanks and comments left outside.
fn block_end(lines: &[String], at: usize, end: usize, indent: usize) -> usize {
    let list = lines[at + 1..end]
        .iter()
        .find(|l| !blank(l))
        .is_some_and(|l| indent_of(l) == indent && l.trim_start().starts_with('-'));
    let mut last = at;
    for (i, line) in lines.iter().enumerate().take(end).skip(at + 1) {
        if blank(line) {
            continue;
        }
        let deeper = indent_of(line) > indent
            || (list && indent_of(line) == indent && line.trim_start().starts_with('-'));
        if !deeper {
            break;
        }
        last = i;
    }
    last + 1
}

/// Lay the mapping `delta` over lines `from..to`, whose keys sit at `indent`.
fn lay(
    lines: &mut Vec<String>,
    from: usize,
    to: usize,
    indent: usize,
    delta: &Value,
) -> Option<()> {
    let mut to = to;
    for (key, value) in delta.as_object()? {
        let before = lines.len();
        let found = (from..to).find(|&i| {
            let line = &lines[i];
            !blank(line) && indent_of(line) == indent && key_of(line).as_deref() == Some(key)
        });
        match found {
            None => {
                // Keep a blank line and comments that lead the next section
                // below the new entry.
                let last = (from..to)
                    .rev()
                    .find(|&i| !blank(&lines[i]))
                    .map_or(from, |i| i + 1);
                let at = if indent == 0 && last > 0 && to == lines.len() {
                    to
                } else {
                    last
                };
                lines.splice(at..at, render_entry(key, value, indent));
            }
            Some(at) => replace(lines, at, to, indent, value)?,
        }
        to = to + lines.len() - before;
    }
    Some(())
}

fn key_of(line: &str) -> Option<String> {
    let line = line.trim_start();
    let (key, after) = if let Some(rest) = line.strip_prefix(['"', '\'']) {
        let quote = line.chars().next()?;
        let (key, after) = rest.split_once(quote)?;
        (key, after.strip_prefix(':')?)
    } else {
        line.split_once(':')?
    };
    (after.is_empty() || after.starts_with([' ', '\t'])).then(|| key.to_owned())
}

/// The inline value of a `key: value # comment` line, and the comment.
fn inline(line: &str) -> (&str, &str) {
    let after = line.split_once(':').map_or("", |(_, a)| a);
    let comment = if after.trim_start().starts_with('#') {
        after.find('#')
    } else {
        after.find(" #").map(|i| i + 1)
    };
    comment.map_or((after.trim(), ""), |i| (after[..i].trim(), &after[i..]))
}

fn replace(
    lines: &mut Vec<String>,
    at: usize,
    to: usize,
    indent: usize,
    value: &Value,
) -> Option<()> {
    let end = block_end(lines, at, to, indent);
    let (now, comment) = inline(&lines[at]);
    let (now, comment) = (now.to_owned(), comment.to_owned());
    let header = |line: &str| {
        let colon = line.find(':').unwrap_or(line.len() - 1);
        let mut head = line[..=colon].to_owned();
        if !comment.is_empty() {
            head.push(' ');
            head.push_str(&comment);
        }
        head
    };
    match value {
        Value::Object(o) if o.contains_key(ONLY) => {
            let only = crate::obj::texts(&o[ONLY])?;
            if !now.is_empty() || only.is_empty() {
                let list = serde_json::to_string(&only).ok()?;
                lines[at] = format!("{} {list}", header(&lines[at]));
                lines.drain(at + 1..end);
                return Some(());
            }
            let kept = |line: &String| {
                let Some(item) = line.trim_start().strip_prefix("- ") else {
                    return true;
                };
                let item = item.find(" #").map_or(item, |i| &item[..i]).trim();
                only.iter().any(|o| item.trim_matches(['"', '\'']) == o)
            };
            let mut block: Vec<String> = lines.drain(at + 1..end).collect();
            block.retain(kept);
            lines.splice(at + 1..=at, block);
            Some(())
        }
        Value::Object(_) => {
            if end == at + 1 {
                if !matches!(now.as_str(), "" | "{}" | "null" | "~") {
                    return None;
                }
                lines[at] = header(&lines[at]);
                lines.splice(at + 1..=at, render(value, indent + 2));
                return Some(());
            }
            if !now.is_empty() {
                return None;
            }
            let child = lines[at + 1..end]
                .iter()
                .find(|l| !blank(l))
                .map(|l| indent_of(l))?;
            lay(lines, at + 1, end, child, value)
        }
        Value::Array(items) => {
            if items.is_empty() {
                return Some(());
            }
            if end == at + 1 {
                if !matches!(now.as_str(), "" | "[]" | "null" | "~") {
                    return None;
                }
                lines[at] = header(&lines[at]);
                lines.splice(at + 1..=at, render(value, indent + 2));
                return Some(());
            }
            if !now.is_empty() {
                return None;
            }
            let child = lines[at + 1..end]
                .iter()
                .find(|l| !blank(l))
                .map(|l| indent_of(l))?;
            lines.splice(end..end, render(value, child));
            Some(())
        }
        scalar => {
            if end != at + 1 || now.starts_with(['|', '>', '{', '[', '&', '*', '!']) {
                return None;
            }
            let colon = lines[at].find(':')?;
            let mut line = format!("{} {}", &lines[at][..=colon], scalar_text(scalar));
            if !comment.is_empty() {
                line.push(' ');
                line.push_str(&comment);
            }
            lines[at] = line;
            Some(())
        }
    }
}

fn render_entry(key: &str, value: &Value, indent: usize) -> Vec<String> {
    let pad = " ".repeat(indent);
    let key = plain_or_quoted(key);
    match value {
        Value::Object(o) if !o.is_empty() => {
            let mut out = vec![format!("{pad}{key}:")];
            out.extend(render(value, indent + 2));
            out
        }
        Value::Array(a) if !a.is_empty() => {
            let mut out = vec![format!("{pad}{key}:")];
            out.extend(render(value, indent + 2));
            out
        }
        _ => vec![format!("{pad}{key}: {}", scalar_text(value))],
    }
}

/// `value` as block YAML at `indent`.
pub fn render(value: &Value, indent: usize) -> Vec<String> {
    match value {
        Value::Object(o) => o
            .iter()
            .flat_map(|(k, v)| render_entry(k, v, indent))
            .collect(),
        Value::Array(a) => a
            .iter()
            .flat_map(|item| {
                let pad = " ".repeat(indent);
                if matches!(item, Value::Object(o) if !o.is_empty()) {
                    let mut lines = render(item, indent + 2);
                    lines[0] = format!("{pad}- {}", lines[0].trim_start());
                    lines
                } else {
                    vec![format!("{pad}- {}", scalar_text(item))]
                }
            })
            .collect(),
        scalar => vec![format!("{}{}", " ".repeat(indent), scalar_text(scalar))],
    }
}

fn scalar_text(value: &Value) -> String {
    match value {
        Value::String(s) => plain_or_quoted(s),
        other => other.to_string(),
    }
}

/// A word that is safe bare stays bare; anything else is quoted.
fn plain_or_quoted(s: &str) -> String {
    let word = s.starts_with(|c: char| c.is_ascii_alphabetic())
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "_-.".contains(c))
        && !matches!(
            s.to_ascii_lowercase().as_str(),
            "true" | "false" | "yes" | "no" | "on" | "off" | "null" | "y" | "n"
        );
    if word {
        s.to_owned()
    } else {
        Value::String(s.to_owned()).to_string()
    }
}
