// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Every text of a tool that can reach an agent, with its place and its role.
//!
//! One walk feeds the check for hidden instructions and the digest an operator
//! approves a flagged tool by, so what is judged and what is approved cannot
//! drift apart.

use serde_json::Value;

use crate::capability::CapabilityDefinition;
use crate::protocol::Tool;

/// How a text is judged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Role {
    /// Written to be read as sentences: the whole rule applies.
    Prose,
    /// A name, value, pattern, command or address: only instructions count.
    Other,
    /// An object's key, entered at the object's place and judged as `Other`.
    Key,
}

impl Role {
    /// The role's spelling in the digest.
    const fn label(self) -> &'static str {
        match self {
            Self::Prose => "prose",
            Self::Other => "other",
            Self::Key => "key",
        }
    }
}

/// One text, where it stands and how it is judged.
#[derive(Debug)]
pub(crate) struct Entry {
    pub(crate) place: String,
    pub(crate) role: Role,
    pub(crate) text: String,
}

/// What the walk is inside of.
#[derive(Clone, Copy)]
enum Mode {
    /// A JSON Schema: its `description` and `title` are prose.
    Schema,
    /// A map from names to schemas: a parameter called `default` is a schema.
    Names,
    /// Data and settings: nothing is prose.
    Data,
}

/// Keywords whose value is data, not a schema.
const DATA: &[&str] = &["default", "const", "enum", "examples"];
/// Keywords whose value maps names to schemas.
const NAMES: &[&str] = &[
    "properties",
    "patternProperties",
    "$defs",
    "definitions",
    "dependentSchemas",
];
/// Longest tool name shown in a finding or a log line.
const MAX_NAME: usize = 128;

/// A server's tool name for a finding or a log line: one line, of bounded
/// length.
pub(crate) fn shown_name(name: &str) -> String {
    let mut shown = name
        .chars()
        .take(MAX_NAME)
        .collect::<String>()
        .escape_debug()
        .to_string();
    if name.chars().nth(MAX_NAME).is_some() {
        shown.push_str("...");
    }
    shown
}

/// Longest place kept as written. A longer one keeps its start and gets a
/// hash, so a long key above many children cannot multiply in memory.
const MAX_PLACE: usize = 256;

/// The place of `key` in the object at `place`. The marks a place is built
/// with are escaped in the key, so no key can imitate another place.
fn below(place: &str, key: &str) -> String {
    let key = key
        .replace('\\', "\\\\")
        .replace('.', "\\.")
        .replace('[', "\\[");
    bounded(format!("{place}.{key}"))
}

/// `full`, shortened when it is too long. The hash comes first: every other
/// place starts with a word of ours, so no key can spell out a short form.
fn bounded(full: String) -> String {
    if full.len() <= MAX_PLACE {
        return full;
    }
    let start: String = full.chars().take(MAX_PLACE / 8).collect();
    let hash = crate::hashing::sha256_hex(full.as_bytes());
    format!("#{hash} {start}...")
}

/// Append every key and string of `root`. A list of open nodes, not
/// recursion: a deep schema costs memory here, never the stack.
fn walk(root: &Value, place: &str, mode: Mode, out: &mut Vec<Entry>) {
    let mut open = vec![(root, place.to_owned(), "", mode)];
    while let Some((node, place, name, mode)) = open.pop() {
        match node {
            Value::String(text) => {
                let prose = matches!(mode, Mode::Schema) && matches!(name, "description" | "title");
                out.push(Entry {
                    place,
                    role: if prose { Role::Prose } else { Role::Other },
                    text: text.clone(),
                });
            }
            Value::Array(items) => {
                for (i, item) in items.iter().enumerate() {
                    open.push((item, bounded(format!("{place}[{i}]")), "", mode));
                }
            }
            Value::Object(map) => {
                for (key, value) in map {
                    let (name, inner) = match mode {
                        Mode::Names => ("", Mode::Schema),
                        Mode::Schema if DATA.contains(&key.as_str()) => ("", Mode::Data),
                        Mode::Schema if NAMES.contains(&key.as_str()) => ("", Mode::Names),
                        same => (key.as_str(), same),
                    };
                    open.push((value, below(&place, key), name, inner));
                    out.push(Entry {
                        place: place.clone(),
                        role: Role::Key,
                        text: key.clone(),
                    });
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
        }
    }
}

fn prose(place: &str, text: Option<&str>, out: &mut Vec<Entry>) {
    out.extend(text.map(|text| Entry {
        place: place.to_owned(),
        role: Role::Prose,
        text: text.to_owned(),
    }));
}

/// The texts of a tool as a connected server lists it, sorted.
pub(crate) fn of_tool(tool: &Tool) -> Vec<Entry> {
    let mut out = vec![Entry {
        place: "name".to_owned(),
        role: Role::Other,
        text: tool.name.clone(),
    }];
    prose("title", tool.title.as_deref(), &mut out);
    prose("description", tool.description.as_deref(), &mut out);
    let annotated = tool.annotations.as_ref().and_then(|a| a.title.as_deref());
    prose("annotations.title", annotated, &mut out);
    walk(&tool.input_schema, "inputSchema", Mode::Schema, &mut out);
    if let Some(schema) = &tool.output_schema {
        walk(schema, "outputSchema", Mode::Schema, &mut out);
    }
    sorted(out)
}

/// The texts of a tool file's definition, sorted.
///
/// # Errors
///
/// When the definition cannot be serialised; the caller then refuses it.
pub(crate) fn of_definition(cap: &CapabilityDefinition) -> serde_json::Result<Vec<Entry>> {
    let mut whole = serde_json::to_value(cap)?;
    let mut out = Vec::new();
    // The prose and the schemas are taken out; what is left is settings.
    for place in ["description", "attribution"] {
        let text = whole.get_mut(place).map(Value::take);
        prose(place, text.as_ref().and_then(Value::as_str), &mut out);
    }
    let text = whole.pointer_mut("/auth/description").map(Value::take);
    let text = text.as_ref().and_then(Value::as_str);
    prose("auth.description", text, &mut out);
    for (route, hook) in whole["webhooks"].as_object_mut().into_iter().flatten() {
        let text = hook.pointer_mut("/event/description").map(Value::take);
        let place = bounded(format!("{}.event.description", below("webhooks", route)));
        prose(&place, text.as_ref().and_then(Value::as_str), &mut out);
    }
    for side in ["input", "output"] {
        let schema = whole["schema"][side].take();
        walk(&schema, &below("schema", side), Mode::Schema, &mut out);
    }
    // Serialised as `named` and `fallback`; the file writes the names directly.
    let mut providers = whole["providers"].take();
    walk(
        &providers["named"].take(),
        "providers",
        Mode::Data,
        &mut out,
    );
    walk(
        &providers["fallback"].take(),
        "providers.fallback",
        Mode::Data,
        &mut out,
    );
    for (key, value) in whole.as_object().into_iter().flatten() {
        walk(value, key, Mode::Data, &mut out);
    }
    Ok(sorted(out))
}

fn sorted(mut entries: Vec<Entry>) -> Vec<Entry> {
    entries.sort_by(|a, b| {
        (&a.place, a.role.label(), &a.text).cmp(&(&b.place, b.role.label(), &b.text))
    });
    entries
}

/// Hex SHA-256 over the sorted entries, each part prefixed by its UTF-8 byte
/// length as u64 big-endian: a changed or moved text changes it.
pub(crate) fn digest(entries: &[Entry]) -> String {
    let parts = || {
        entries
            .iter()
            .flat_map(|e| [e.place.as_str(), e.role.label(), e.text.as_str()])
    };
    let lengths: Vec<[u8; 8]> = parts().map(|p| (p.len() as u64).to_be_bytes()).collect();
    crate::hashing::sha256_hex_chunks(
        parts()
            .zip(&lengths)
            .flat_map(|(part, len)| [len.as_slice(), part.as_bytes()]),
    )
}
