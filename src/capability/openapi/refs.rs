// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `OpenAPI` `$ref` resolution against the components section.
//!
//! Single responsibility: dereference schema `$ref` pointers into inline
//! definitions. Those of parameters and bodies are followed by `document`.

use std::collections::HashSet;

use serde_json::{Map, Value};

use super::model::OpenApiComponents;
use crate::yaml::{Error, Meter};

/// The most values and followed references one schema may have before parts of
/// it are left out. 99.3 % of 12,993 real operations stay below; the largest
/// others reach 100,000 and more, which no model can read. No setting: a user
/// could not judge it.
const MOST_NODES: usize = 2000;

/// The deepest nesting that a reader of the file surely takes, and the most
/// references that are followed one inside the other.
const MOST_LEVELS: usize = 100;

/// Writes the definitions that `$ref` names into `value`.
///
/// Only `#/components/schemas/<Name>` references, and `#/definitions/<Name>`
/// of Swagger 2, are followed. No `$ref` is left: where a definition is inside
/// itself, is not known or is too much, its type and description stand for it,
/// and `shortened` is set.
///
/// Of a schema that is too large the parts go first that the caller can leave
/// out, those behind the most references before others. Every node of the
/// result is charged to `spent` before it is copied.
pub(crate) fn resolve_schema_refs(
    value: &Value,
    components: &OpenApiComponents,
    spent: &mut Meter,
    shortened: &mut bool,
) -> Result<Value, Error> {
    let mut walk = Walk {
        components,
        // Definitions that only point on add no level, so the references need
        // an end of their own.
        optional: MOST_LEVELS,
        required: MOST_LEVELS,
        trail: Vec::new(),
        left: 0,
    };
    if !walk.fits(value) {
        // A schema that is itself a reference is at least opened.
        let least = usize::from(reference(value).is_some());
        walk.optional = least;
        let keeps_required = walk.fits(value);
        if !keeps_required {
            walk.required = least;
        }
        // The least form is taken even if too large: no reference is left to cut,
        // and cutting more would take the tool's inputs. `spent` still limits it.
        // Ends: with `MOST_LEVELS` for both it is known not to fit.
        loop {
            let known = (walk.optional, walk.required);
            walk.optional += 1;
            if !keeps_required {
                walk.required += 1;
            }
            if !walk.fits(value) {
                (walk.optional, walk.required) = known;
                break;
            }
        }
    }
    walk.copy(value, true, spent, shortened)
}

/// One that is no text leads nowhere, as an unknown one does.
fn reference(value: &Value) -> Option<&str> {
    Some(value.get("$ref")?.as_str().unwrap_or_default())
}

struct Walk<'a> {
    components: &'a OpenApiComponents,
    /// How many references are followed to a part that can be left out.
    optional: usize,
    /// The same for a part that is required all the way from the top.
    required: usize,
    /// The references around the current place.
    trail: Vec<&'a str>,
    /// The values and followed references that may still be counted.
    left: usize,
}

impl<'a> Walk<'a> {
    /// Whether the result is small enough. Counts no further than the limit: a
    /// short document can stand for millions of values. A followed reference
    /// counts too, though the result has none, so that each step is paid for.
    fn fits(&mut self, value: &'a Value) -> bool {
        self.left = MOST_NODES;
        self.trail.clear();
        let fits = self.count(value, true, 0).is_some();
        self.trail.clear();
        fits
    }

    fn count(&mut self, value: &'a Value, needed: bool, level: usize) -> Option<()> {
        self.left = self.left.checked_sub(1)?;
        if level > MOST_LEVELS {
            return None;
        }
        if let Some(name) = reference(value) {
            let Some(target) = self.follow(name, needed) else {
                // A type and a description.
                self.left = self.left.checked_sub(2)?;
                return Some(());
            };
            self.trail.push(name);
            self.count(target, needed, level)?;
            self.trail.pop();
            return Some(());
        }
        match value {
            Value::Object(map) => {
                let listed = required(map);
                // They are counted below. Too many are not even collected.
                if listed.len() > self.left {
                    return None;
                }
                let required = names(listed);
                map.iter().try_for_each(|(key, part)| {
                    if let Some(fields) = fields(key, part) {
                        self.left = self.left.checked_sub(1)?;
                        return fields.iter().try_for_each(|(name, field)| {
                            let needed = needed && required.contains(name.as_str());
                            self.count(field, needed, level + 2)
                        });
                    }
                    self.count(part, needed, level + 1)
                })
            }
            Value::Array(items) => items
                .iter()
                .try_for_each(|item| self.count(item, needed, level + 1)),
            _ => Some(()),
        }
    }

    fn copy(
        &mut self,
        value: &'a Value,
        needed: bool,
        spent: &mut Meter,
        shortened: &mut bool,
    ) -> Result<Value, Error> {
        if let Some(name) = reference(value) {
            let Some(target) = self.follow(name, needed) else {
                *shortened = true;
                return any(self.find(name), spent);
            };
            self.trail.push(name);
            let copied = self.copy(target, needed, spent, shortened);
            self.trail.pop();
            return copied;
        }
        spent.charge_node(value)?;
        match value {
            Value::Object(map) => {
                let mut out = Map::with_capacity(map.len());
                let required = names(required(map));
                for (key, part) in map {
                    let part = if let Some(fields) = fields(key, part) {
                        spent.charge_node(part)?;
                        let mut kept = Map::with_capacity(fields.len());
                        for (name, field) in fields {
                            let needed = needed && required.contains(name.as_str());
                            let field = self.copy(field, needed, spent, shortened)?;
                            kept.insert(name.clone(), field);
                        }
                        Value::Object(kept)
                    } else {
                        self.copy(part, needed, spent, shortened)?
                    };
                    out.insert(key.clone(), part);
                }
                Ok(Value::Object(out))
            }
            Value::Array(items) => items
                .iter()
                .map(|item| self.copy(item, needed, spent, shortened))
                .collect::<Result<_, _>>()
                .map(Value::Array),
            _ => Ok(value.clone()),
        }
    }

    /// The definition to write in place of `name`, unless it is left out here.
    fn follow(&self, name: &str, needed: bool) -> Option<&'a Value> {
        let most = if needed { self.required } else { self.optional };
        let target = self.find(name)?;
        (self.trail.len() < most && !self.trail.contains(&name)).then_some(target)
    }

    fn find(&self, reference: &str) -> Option<&'a Value> {
        let schemas = &self.components.schemas;
        let name = reference
            .strip_prefix("#/components/schemas/")
            .or_else(|| reference.strip_prefix("#/definitions/"))?;
        schemas.get(name).or_else(|| {
            // A `/` goes on into the definition; the name writes its own as `~1`.
            let (name, inside) = name.split_at(name.find('/').unwrap_or(name.len()));
            let name = name.replace("~1", "/").replace("~0", "~");
            schemas.get(&name)?.pointer(inside)
        })
    }
}

/// The fields of an object schema, when `key` holds them.
fn fields<'a>(key: &str, part: &'a Value) -> Option<&'a Map<String, Value>> {
    (key == "properties").then(|| part.as_object()).flatten()
}

fn required(schema: &Map<String, Value>) -> &[Value] {
    let listed = schema.get("required").and_then(Value::as_array);
    listed.map(Vec::as_slice).unwrap_or_default()
}

/// As a set: each field is looked up in it, and a document can list millions.
fn names(listed: &[Value]) -> HashSet<&str> {
    listed.iter().filter_map(Value::as_str).collect()
}

/// What stands for a definition that is left out: it takes any value of its type.
///
/// Only a text, or a list of types, is taken over: anything else there could be
/// as large as what is left out, and hold references.
fn any(target: Option<&Value>, spent: &mut Meter) -> Result<Value, Error> {
    let short = |said: &&Value| match said {
        Value::String(_) => true,
        // JSON Schema has seven types.
        Value::Array(all) => all.len() <= 7 && all.iter().all(Value::is_string),
        _ => false,
    };
    let mut out = Map::new();
    for key in ["type", "description"] {
        if let Some(said) = target.and_then(|target| target.get(key)).filter(short) {
            spent.charge_tree(said)?;
            out.insert(key.to_string(), said.clone());
        }
    }
    let out = Value::Object(out);
    spent.charge_node(&out)?;
    Ok(out)
}
