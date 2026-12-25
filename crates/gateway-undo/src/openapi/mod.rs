// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Proposing ways back for an API from its `OpenAPI` document.
//!
//! The document says which calls read, change, make and remove one item, and
//! which fields the read shows. Whether the product keeps to it is another
//! matter: every proposal is unproven until an undo was run and read back.

mod schema;

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};

use self::schema::{Op, entries, id_field, kind, may_be_null, property, read_op, shown_as, states};
use crate::rule::{CallTemplate, Effect, Find, Is, Restores, UndoBlock, UndoRule};

// The most listings inside an item that are read before it is removed.
const MOST_INSIDE: usize = 6;
/// Two calls that undo each other, and the fields that show which was last.
const PAIRS: [(&str, &str, &[&str]); 9] = [
    (
        "archive",
        "unarchive",
        &["archived", "is_archived", "isArchived"],
    ),
    ("lock", "unlock", &["locked", "is_locked", "isLocked"]),
    ("pin", "unpin", &["pinned", "is_pinned", "isPinned"]),
    ("star", "unstar", &["starred", "is_starred", "isStarred"]),
    ("enable", "disable", &["enabled", "is_enabled", "isEnabled"]),
    (
        "activate",
        "deactivate",
        &["active", "is_active", "isActive"],
    ),
    (
        "publish",
        "unpublish",
        &["published", "is_published", "isPublished"],
    ),
    ("mute", "unmute", &["muted", "is_muted", "isMuted"]),
    ("hide", "unhide", &["hidden", "is_hidden", "isHidden"]),
];

/// The way back proposed for one operation.
#[derive(Debug, Clone)]
pub struct Proposal {
    /// The HTTP method, in lower case.
    pub method: String,
    /// The path as the document writes it.
    pub path: String,
    /// The rules, or a plain "cannot" with why nothing could be derived.
    pub block: UndoBlock,
}

/// Propose a way back for every operation of `spec` that writes. `tool` gives
/// the name an operation (method in lower case, path) was imported under;
/// one that was not imported cannot serve an undo.
pub fn propose(spec: &Value, tool: &dyn Fn(&str, &str) -> Option<String>) -> Vec<Proposal> {
    let api = Api::of(spec, tool);
    let mut out = Vec::new();
    for ((path, method), op) in &api.ops {
        if matches!(method.as_str(), "get" | "head" | "options" | "trace") {
            continue;
        }
        let rules = api.rules(path, method, op).unwrap_or_else(|why| {
            vec![UndoRule {
                effect: Effect::Cannot,
                leaves: why,
                ..UndoRule::default()
            }]
        });
        out.push(Proposal {
            method: method.clone(),
            path: path.clone(),
            block: UndoBlock {
                requests: BTreeMap::new(),
                rules,
            },
        });
    }
    out
}

struct Api {
    ops: BTreeMap<(String, String), Op>,
}

/// One item's address: its path, and the parameter that names it in its
/// collection.
struct Item<'a> {
    collection: &'a str,
    id: String,
}

impl Api {
    fn of(spec: &Value, tool: &dyn Fn(&str, &str) -> Option<String>) -> Self {
        let mut ops = BTreeMap::new();
        let Some(paths) = spec.get("paths").and_then(Value::as_object) else {
            return Self { ops };
        };
        for (path, methods) in paths {
            let shared = methods.get("parameters").cloned().unwrap_or(json!([]));
            for (method, op) in methods.as_object().into_iter().flatten() {
                let method = method.to_ascii_lowercase();
                if !matches!(method.as_str(), "get" | "post" | "put" | "patch" | "delete") {
                    continue;
                }
                let name = tool(&method, path);
                ops.insert(
                    (path.clone(), method),
                    read_op(spec, path, op, &shared, name),
                );
            }
        }
        Self { ops }
    }

    fn get(&self, method: &str, path: &str) -> Option<&Op> {
        self.ops
            .get(&(path.to_owned(), method.to_owned()))
            .filter(|op| op.tool.is_some())
    }

    fn rules(&self, path: &str, method: &str, op: &Op) -> Result<Vec<UndoRule>, String> {
        if let Some(rule) = self.pair(path, method, op) {
            return Ok(vec![rule]);
        }
        let item = item_of(path);
        // Some APIs make things with a put on the collection.
        let makes = method == "post"
            || method == "put"
                && (self.items_of(path).next().is_some() || self.elsewhere(path, op).is_some());
        if item.is_none() && makes {
            return self.create(path, op).map(|rule| vec![rule]);
        }
        let read = self
            .get("get", path)
            .filter(|read| read.answer.get("properties").is_some() && read.must.is_empty());
        let (item, read) = match (item, read) {
            (Some(item), Some(read)) => (item, read),
            // One of a kind, such as the settings of a project.
            (None, Some(read)) if method != "delete" => {
                let mut rule = Self::update(method, op, read)?;
                rule.item.insert("path".into(), json!(path));
                return Ok(vec![rule]);
            }
            (Some(_), None) => {
                return Err(
                    "the API has no call that reads the item, so its earlier state cannot be kept"
                        .to_owned(),
                );
            }
            _ => return Err("the API document does not show what the call changes".to_owned()),
        };
        if method == "delete" {
            return self.delete(path, &item, op, read).map(|rule| vec![rule]);
        }
        let mut update = Self::update(method, op, read)?;
        let remove = self.get("delete", path).filter(|d| d.must.is_empty());
        // A put or post on an item that is not there makes it.
        if matches!(method, "put" | "post")
            && let Some(remove) = remove
        {
            let mut create = UndoRule {
                effect: Effect::Create,
                item: from_args(&op.names),
                read: Some(call(read, &op.names)),
                undo: Some(remove_call(remove, read, &op.names)),
                watch: self.inside(path, &op.names),
                ..UndoRule::default()
            };
            create.when.insert("before".into(), json!("absent"));
            update.when.insert("before".into(), json!("present"));
            return Ok(vec![usable(create)?, usable(update)?]);
        }
        Ok(vec![update])
    }

    fn update(method: &str, op: &Op, read: &Op) -> Result<UndoRule, String> {
        let mut changes = BTreeMap::new();
        for (field, schema) in &op.body {
            if versioned(field, read) {
                continue;
            }
            if let Some(shown) = shown_as(field, schema, &read.answer) {
                changes.insert(field.clone(), shown);
            }
        }
        if changes.is_empty() {
            return Err("reading the item shows none of the fields the call sets".to_owned());
        }
        if method != "patch"
            && let Some(hidden) = op
                .required
                .iter()
                .find(|f| !changes.contains_key(*f) && !versioned(f, read))
        {
            return Err(format!(
                "the call replaces the whole item, and reading it does not show `{hidden}`"
            ));
        }
        let hidden: Vec<&str> = op
            .body
            .keys()
            .filter(|f| {
                method != "patch"
                    && !changes.contains_key(*f)
                    && !versioned(f, read)
                    && !NOTES.contains(&f.as_str())
            })
            .map(String::as_str)
            .collect();
        let (restores, leaves) = if hidden.is_empty() {
            (Restores::All, String::new())
        } else {
            (
                Restores::Partly,
                format!(
                    "the call replaces the whole item, and reading it does not show `{}`",
                    hidden.join("`, `")
                ),
            )
        };
        let item = match from_args(&op.names) {
            // Filled in by the caller for the one of a kind.
            item if item.is_empty() => Map::from_iter([("path".to_owned(), json!("/"))]),
            item => item,
        };
        let mut arguments = by_item(&op.names);
        arguments.extend(version(op, read));
        usable(UndoRule {
            effect: Effect::Update,
            harmless: op
                .body
                .keys()
                .filter(|f| {
                    versioned(f, read) || NOTES.contains(&f.as_str()) && !changes.contains_key(*f)
                })
                .cloned()
                .collect(),
            restores,
            leaves,
            item,
            read: Some(call(read, &op.names)),
            cannot_empty: if method == "patch" {
                op.body
                    .iter()
                    .filter(|(f, of)| changes.contains_key(*f) && !may_be_null(of))
                    .map(|(f, _)| f.clone())
                    .collect()
            } else {
                Vec::new()
            },
            changes,
            // What a post on an item leaves out may be emptied: send it all.
            whole: method != "patch",
            undo: Some(CallTemplate {
                arguments,
                ..here(op)
            }),
            ..UndoRule::default()
        })
    }

    /// The call that makes an item in `collection`, and how its answer names
    /// it.
    fn create(&self, collection: &str, op: &Op) -> Result<UndoRule, String> {
        let Some((path, id)) = self
            .items_of(collection)
            .find(|(p, _)| self.get("get", p).is_some())
            .or_else(|| self.elsewhere(collection, op))
        else {
            return Err("the API has no call that reads what this one makes".to_owned());
        };
        let Some(read) = self.get("get", path).filter(|r| r.must.is_empty()) else {
            return Err("the API has no call that reads what this one makes".to_owned());
        };
        let names = &read.names;
        let from = if op.answer.get("properties").is_some() {
            &op.answer
        } else {
            &read.answer
        };
        let Some(key) = id_field(&id, read.by_name, collection, from) else {
            return Err("the answer does not say what was made".to_owned());
        };
        let outer = &names[..names.len() - 1];
        let mut item = from_args(outer);
        item.insert(id.clone(), json!(format!("{{result.{key}}}")));
        let find = self.find(collection, op, (&id, read.by_name), outer);
        let made_at = [
            "created_at",
            "createdAt",
            "created",
            "creation_date",
            "date_created",
            "createdDate",
        ]
        .iter()
        .find(|f| property(&read.answer, f).is_some())
        .map(|f| (*f).to_owned());
        if find.is_none() && made_at.is_none() {
            return Err(
                "nothing tells an item this call makes from one that was there before".to_owned(),
            );
        }
        let mut rule = UndoRule {
            effect: Effect::Create,
            item,
            read: Some(call(read, names)),
            find,
            made_at,
            ..UndoRule::default()
        };
        if let Some(remove) = self.get("delete", path).filter(|d| d.must.is_empty()) {
            rule.undo = Some(remove_call(remove, read, names));
            rule.watch = self.inside(path, names);
        } else if let Some(close) = ["patch", "put"]
            .iter()
            .find_map(|m| self.get(m, path))
            .filter(|c| {
                c.body.contains_key("state") && states(&read.answer).contains(&"closed".to_owned())
            })
        {
            let mut undo = call(close, names);
            undo.arguments.insert("state".into(), json!("closed"));
            rule.undo = Some(undo);
            rule.gone = Some(Is {
                path: "state".into(),
                is: json!("closed"),
            });
            rule.restores = Restores::Partly;
            "the API cannot delete it: it stays, closed".clone_into(&mut rule.leaves);
        } else {
            return Err("the API has no call that removes what this one makes".to_owned());
        }
        usable(rule)
    }

    /// The one item path outside the collection that reads what `make`
    /// makes: `/issues/{n}/comments` makes what `/issues/comments/{id}`
    /// reads. Same last word, same answer, no parameter the call lacks.
    fn elsewhere(&self, collection: &str, make: &Op) -> Option<(&str, String)> {
        let word = collection.rsplit('/').next()?;
        let shape = make.answer.get("properties")?;
        let mut found = self.ops.iter().filter_map(|((path, method), op)| {
            let item = item_of(path)?;
            (method == "get"
                && op.tool.is_some()
                && item.collection.rsplit('/').next() == Some(word)
                && op.answer.get("properties") == Some(shape)
                && op.names[..op.names.len() - 1]
                    .iter()
                    .all(|n| make.names.contains(n)))
            .then_some((path.as_str(), item.id))
        });
        let one = found.next()?;
        found.next().is_none().then_some(one)
    }

    fn delete(&self, path: &str, item: &Item<'_>, op: &Op, read: &Op) -> Result<UndoRule, String> {
        let make = self
            .get("post", item.collection)
            .or_else(|| self.get("put", item.collection));
        // A call on the item's own path makes it again under its own name: a
        // post beside the call that changes it, or a put with nothing else
        // to make one with.
        let own = self
            .get("post", path)
            .filter(|_| self.get("put", path).or(self.get("patch", path)).is_some())
            .or_else(|| self.get("put", path).filter(|_| make.is_none()));
        if let Some(own) = own
            && let Some(rule) = self.put_back(path, op, read, own)
        {
            return Ok(rule);
        }
        let Some(make) = make else {
            return Err("the API has no call that makes the item again".to_owned());
        };
        let outer = &op.names[..op.names.len() - 1];
        let mut arguments = by_item(outer);
        if let Some(name) = make.must.first() {
            return Err(format!(
                "making the item again needs `{name}`, which nothing says"
            ));
        }
        for (field, schema) in &make.body {
            if let Some(shown) = shown_as(field, schema, &read.answer) {
                arguments.insert(field.clone(), json!(format!("{{before.{shown}|omit}}")));
            } else if make.required.contains(field) {
                return Err(format!(
                    "making the item again needs `{field}`, which reading it does not show"
                ));
            }
        }
        if arguments.len() == outer.len() {
            return Err("reading the item shows nothing it could be made again from".to_owned());
        }
        let from = if make.answer.get("properties").is_some() {
            &make.answer
        } else {
            &read.answer
        };
        let Some(key) = id_field(&item.id, op.by_name, item.collection, from) else {
            return Err("nothing would say what the item made again is called".to_owned());
        };
        let mut recreated = by_item(outer);
        // A name the call itself chooses stays; an id the product gives does not.
        recreated.insert(item.id.clone(), json!(format!("{{result.{key}}}")));
        let find = self
            .find(item.collection, make, (&item.id, op.by_name), outer)
            .map(|mut find| {
                find.matching = find
                    .matching
                    .into_iter()
                    .filter_map(|(k, _)| {
                        let shown = shown_as(&k, make.body.get(&k)?, &read.answer)?;
                        Some((k, json!(format!("{{before.{shown}}}"))))
                    })
                    .collect();
                find.item.extend(by_item(outer));
                find.list.arguments = self
                    .get("get", item.collection)
                    .map(|list| call(list, outer).arguments)
                    .unwrap_or_default();
                find
            });
        usable(UndoRule {
            effect: Effect::Delete,
            restores: Restores::Partly,
            leaves: "the item gets a new id; what was inside it, and other items' links to it, are not made again".to_owned(),
            item: from_args(&op.names),
            read: Some(call(read, &op.names)),
            watch: self.inside(path, &op.names),
            undo: Some(CallTemplate {
                tool: make.tool.clone(),
                arguments,
                request: None,
            }),
            recreated,
            find: find.filter(|f| !f.matching.is_empty()),
            ..UndoRule::default()
        })
    }

    /// The rule of a delete whose item can be made again under its own name.
    fn put_back(&self, path: &str, op: &Op, read: &Op, make: &Op) -> Option<UndoRule> {
        if !make.must.is_empty() {
            return None;
        }
        let mut arguments = by_item(&op.names);
        let named = arguments.len();
        for (field, schema) in &make.body {
            if versioned(field, read) {
                continue;
            }
            if let Some(shown) = shown_as(field, schema, &read.answer) {
                arguments.insert(field.clone(), json!(format!("{{before.{shown}|omit}}")));
            } else if make.required.contains(field) {
                if !NOTES.contains(&field.as_str()) {
                    return None;
                }
                arguments.insert(field.clone(), json!("Undo"));
            }
        }
        if arguments.len() == named {
            return None;
        }
        usable(UndoRule {
            effect: Effect::Delete,
            restores: Restores::Partly,
            leaves: "what was inside the item, and what pointed at it, is not made again"
                .to_owned(),
            harmless: op
                .body
                .keys()
                .filter(|f| versioned(f, read) || NOTES.contains(&f.as_str()))
                .cloned()
                .collect(),
            item: from_args(&op.names),
            read: Some(call(read, &op.names)),
            watch: self.inside(path, &op.names),
            undo: Some(CallTemplate {
                arguments,
                ..here(make)
            }),
            recreated: by_item(&op.names),
            ..UndoRule::default()
        })
        .ok()
    }

    /// `…/lock` and `…/unlock`, or one path that is put and deleted.
    fn pair(&self, path: &str, method: &str, op: &Op) -> Option<UndoRule> {
        let (base, action) = path.rsplit_once('/')?;
        let read = self.get("get", base)?;
        for (on, off, fields) in PAIRS {
            let field = || fields.iter().find(|f| property(&read.answer, f).is_some());
            let (other, value) = if action == on && method != "delete" {
                let other = self
                    .get(method, &format!("{base}/{off}"))
                    .or_else(|| self.get("delete", path))?;
                (other, true)
            } else if action == off && method != "delete" {
                (self.get(method, &format!("{base}/{on}"))?, false)
            } else if action == on && method == "delete" {
                (
                    self.get("put", path).or_else(|| self.get("post", path))?,
                    false,
                )
            } else {
                continue;
            };
            if !other.required.is_empty() || !other.must.is_empty() || !op.required.is_empty() {
                return None;
            }
            // Turning it back on may take more than the switch: why it was
            // locked, until when.
            let extra: Vec<&str> = other.body.keys().map(String::as_str).collect();
            let (restores, leaves) = if extra.is_empty() {
                (Restores::All, String::new())
            } else {
                (
                    Restores::Partly,
                    format!("`{}` as given before is not known", extra.join("`, `")),
                )
            };
            return Some(UndoRule {
                effect: Effect::Update,
                item: from_args(&read.names),
                read: Some(call(read, &read.names)),
                sets: Map::from_iter([((*field()?).to_owned(), json!(value))]),
                undo: Some(call(other, &read.names)),
                restores,
                leaves,
                ..UndoRule::default()
            });
        }
        None
    }

    /// The operations on a path and below it, in path order.
    fn under<'a>(&'a self, path: &'a str) -> impl Iterator<Item = (&'a (String, String), &'a Op)> {
        self.ops
            .range((path.to_owned(), String::new())..)
            .take_while(move |((p, _), _)| p.starts_with(path))
    }

    /// The item paths right under a collection, with the parameter that
    /// names the item.
    fn items_of<'a>(&'a self, collection: &'a str) -> impl Iterator<Item = (&'a str, String)> {
        let mut last = "";
        self.under(collection).filter_map(move |((path, _), _)| {
            let item = item_of(path)?;
            let fresh = item.collection == collection.trim_end_matches('/') && path != last;
            last = path;
            fresh.then_some((path.as_str(), item.id))
        })
    }

    /// Listings that hang under the item: comments, files, members.
    fn inside(&self, path: &str, names: &[String]) -> Vec<CallTemplate> {
        self.under(path)
            .filter(|((p, method), op)| {
                method == "get"
                    && op.tool.is_some()
                    && op.must.is_empty()
                    && op.names == names
                    && p.strip_prefix(path)
                        .is_some_and(|rest| rest.matches('/').count() == 1)
                    && entries(&op.answer).is_some()
            })
            .map(|(_, op)| call(op, names))
            .take(MOST_INSIDE)
            .collect()
    }

    fn find(
        &self,
        collection: &str,
        make: &Op,
        (id, by_name): (&str, bool),
        outer: &[String],
    ) -> Option<Find> {
        let list = self.get("get", collection).filter(|l| l.must.is_empty())?;
        let (at, entry) = entries(&list.answer)?;
        let key = id_field(id, by_name, collection, &entry)?;
        let mut fields: Vec<&String> = make
            .body
            .iter()
            .filter(|(f, s)| {
                kind(s) == "string" && property(&entry, f).is_some_and(|p| kind(p) == "string")
            })
            .map(|(f, _)| f)
            .collect();
        // What tells one item from another first: the fields that must be
        // sent, then what a person would call it by.
        fields.sort_by_key(|f| {
            (
                !make.required.contains(f),
                !["title", "name", "subject", "summary", "label"].contains(&f.as_str()),
            )
        });
        let field = fields.first()?;
        let mut item = from_args(outer);
        item.insert(id.to_owned(), json!(format!("{{found.{key}}}")));
        Some(Find {
            // Read before the call, when only its arguments are known.
            list: CallTemplate {
                arguments: list
                    .names
                    .iter()
                    .zip(&make.names)
                    .map(|(theirs, ours)| (theirs.clone(), json!(format!("{{args.{ours}}}"))))
                    .collect(),
                ..here(list)
            },
            entries: at,
            matching: Map::from_iter([((*field).clone(), json!(format!("{{args.{field}}}")))]),
            item,
            whole: !list.query.iter().any(|q| {
                [
                    "page", "limit", "cursor", "offset", "per_page", "after", "size", "count",
                    "token", "max",
                ]
                .iter()
                .any(|p| q.to_ascii_lowercase().contains(p))
            }),
        })
    }
}

/// Fields that say which version of the item a call means. Sent back as the
/// item has it now, the product itself refuses when somebody was faster.
const VERSIONS: [&str; 8] = [
    "sha",
    "etag",
    "version",
    "revision",
    "resourceVersion",
    "resource_version",
    "lock_version",
    "lockVersion",
];
/// Fields that describe the change and leave the item alone.
const NOTES: [&str; 2] = ["message", "commit_message"];

fn versioned(field: &str, read: &Op) -> bool {
    VERSIONS.contains(&field) && property(&read.answer, field).is_some()
}

/// The version fields `op` takes, filled from the item as it is now.
fn version(op: &Op, read: &Op) -> Map<String, Value> {
    op.body
        .keys()
        .filter(|f| versioned(f, read))
        .map(|f| (f.clone(), json!(format!("{{now.{f}|omit}}"))))
        .collect()
}

/// The call that removes the item, with its version if the call takes one.
fn remove_call(remove: &Op, read: &Op, names: &[String]) -> CallTemplate {
    let mut out = call(remove, names);
    out.arguments.extend(version(remove, read));
    out
}

/// A proposal the rule checks refuse is no proposal.
fn usable(rule: UndoRule) -> Result<UndoRule, String> {
    let block = UndoBlock {
        requests: BTreeMap::new(),
        rules: vec![rule.clone()],
    };
    match block.problems().into_iter().next() {
        None => Ok(rule),
        Some(problem) => Err(format!("no complete way back could be derived ({problem})")),
    }
}

/// `/a/{x}/b/{y}`: collection `/a/{x}/b`, item `y`.
fn item_of(path: &str) -> Option<Item<'_>> {
    let (collection, last) = path.trim_end_matches('/').rsplit_once('/')?;
    let id = last.strip_prefix('{')?.strip_suffix('}')?;
    (!id.contains('{') && !collection.is_empty()).then(|| Item {
        collection,
        id: id.to_owned(),
    })
}

fn here(op: &Op) -> CallTemplate {
    CallTemplate {
        tool: op.tool.clone(),
        ..CallTemplate::default()
    }
}

/// A call whose path parameters are the item's, under the names the called
/// operation gives them.
fn call(op: &Op, item: &[String]) -> CallTemplate {
    let arguments = op
        .names
        .iter()
        .zip(item)
        .map(|(theirs, ours)| (theirs.clone(), json!(format!("{{item.{ours}}}"))))
        .collect();
    CallTemplate {
        arguments,
        ..here(op)
    }
}

fn from_args(names: &[String]) -> Map<String, Value> {
    names
        .iter()
        .map(|n| (n.clone(), json!(format!("{{args.{n}}}"))))
        .collect()
}

fn by_item(names: &[String]) -> Map<String, Value> {
    names
        .iter()
        .map(|n| (n.clone(), json!(format!("{{item.{n}}}"))))
        .collect()
}

#[cfg(test)]
mod tests;
