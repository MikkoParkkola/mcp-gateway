// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The `undo:` block: what one tool call changes, and the way back.
//!
//! A tool has a list of rules and the first whose `when` holds applies. No
//! rule that holds means "cannot be undone": the default is always no.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::template;

/// The way back declared for one tool.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct UndoBlock {
    /// Requests only an undo may send, by name: each replaces fields of the
    /// definition's own request. They are never listed as tools, and run
    /// under the definition's own name, so who may not call the tool may not
    /// send them.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub requests: BTreeMap<String, Map<String, Value>>,
    /// The cases, first match wins.
    pub rules: Vec<UndoRule>,
}

/// What a call does to the item it names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Effect {
    /// Changes nothing that stays: a read, or a change already in place.
    Nothing,
    /// Changes fields of an item that exists before and after.
    Update,
    /// Makes an item.
    Create,
    /// Removes an item.
    Delete,
    /// Changes something nothing here can take back.
    #[default]
    Cannot,
}

/// How much of the earlier state the way back restores.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Restores {
    /// All of it.
    #[default]
    All,
    /// All but what `leaves` says.
    Partly,
}

/// One case of a tool's effect, with its way back.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct UndoRule {
    /// What the call does.
    pub effect: Effect,
    /// When this rule applies: `args.<path>` to a value or a list of values
    /// (`null` = not given), or `before` to `present` or `absent`.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub when: BTreeMap<String, Value>,
    /// How much comes back.
    #[serde(skip_serializing_if = "is_all")]
    pub restores: Restores,
    /// In plain words: what does not come back, or why nothing can.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub leaves: String,
    /// Where and when this way back was run against the real product and the
    /// state compared. Absent: never, so it is offered as unproven.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proven: Option<String>,
    /// What names the item: each field filled from `args`, or from `result`
    /// for an item the call makes.
    #[serde(skip_serializing_if = "Map::is_empty")]
    pub item: Map<String, Value>,
    /// How to read the item back.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub read: Option<CallTemplate>,
    /// Further reads whose answer must not have changed: what lives inside
    /// the item and would go with it.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub watch: Vec<CallTemplate>,
    /// An item that reads this way counts as removed. `is: null` also holds
    /// when the answer has no such field.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gone: Option<Is>,
    /// Update: argument name to the path of its field in the item read back,
    /// with an optional `|default` to send when the field was empty.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub changes: BTreeMap<String, String>,
    /// Update: fields the call sets by itself or from several arguments, by
    /// path. May read `args` and `before`.
    #[serde(skip_serializing_if = "Map::is_empty")]
    pub sets: Map<String, Value>,
    /// Arguments that change nothing in the item.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub harmless: Vec<String>,
    /// Update: arguments the product is not known to take an empty value for.
    /// Setting one that was empty before cannot be undone.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub cannot_empty: Vec<String>,
    /// Fields of the item that are never compared.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ignore: Vec<String>,
    /// Update: the way back sends every field in `changes`, not only the
    /// changed ones (a call that replaces the whole item).
    #[serde(skip_serializing_if = "is_false")]
    pub whole: bool,
    /// The call that takes the change back.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub undo: Option<CallTemplate>,
    /// Delete: what names the item made again, filled from `result`.
    #[serde(skip_serializing_if = "Map::is_empty")]
    pub recreated: Map<String, Value>,
    /// How to look for an item whose id never came back.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub find: Option<Find>,
    /// Create: the path of the instant the product says it made the item.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub made_at: Option<String>,
    /// Create: the product never answers with an item that already existed.
    #[serde(skip_serializing_if = "is_false")]
    pub always_new: bool,
}

/// A call to make, with templates for its arguments.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CallTemplate {
    /// Another tool of the same server.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    /// One of the block's own `requests`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request: Option<String>,
    /// The arguments, as templates.
    #[serde(skip_serializing_if = "Map::is_empty")]
    pub arguments: Map<String, Value>,
}

/// A path that must hold a value.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Is {
    /// Where.
    pub path: String,
    /// What it holds.
    pub is: Value,
}

/// How to find an item by what the call put in it.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Find {
    /// The listing call. Newest first if the listing has pages.
    pub list: CallTemplate,
    /// Where the entries are in its answer; empty when the answer is the list.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub entries: String,
    /// Entry path to the value it must hold (a template over `args`).
    #[serde(rename = "match")]
    pub matching: Map<String, Value>,
    /// What names the item, filled from `found` and `args`.
    pub item: Map<String, Value>,
    /// The listing always holds every entry, so an entry it lacks does not
    /// exist.
    #[serde(skip_serializing_if = "is_false")]
    pub whole: bool,
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde calls these by reference
fn is_false(value: &bool) -> bool {
    !*value
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_all(value: &Restores) -> bool {
    *value == Restores::All
}

impl UndoBlock {
    /// Whether nothing is declared.
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty() && self.requests.is_empty()
    }

    /// Everything wrong with the block, in plain words. Empty when it may
    /// be used.
    pub fn problems(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.rules.is_empty() {
            out.push("`undo` has no rules".to_owned());
        }
        for (index, rule) in self.rules.iter().enumerate() {
            let mut found = Vec::new();
            rule.problems(&mut found);
            for call in rule.calls() {
                if let Some(name) = &call.request
                    && !self.requests.contains_key(name)
                {
                    found.push(format!("names the request `{name}`, which is not declared"));
                }
            }
            out.extend(
                found
                    .into_iter()
                    .map(|p| format!("undo rule {}: {p}", index + 1)),
            );
        }
        out
    }
}

impl UndoRule {
    /// Every call the rule may make.
    pub fn calls(&self) -> impl Iterator<Item = &CallTemplate> {
        self.read
            .iter()
            .chain(self.watch.iter())
            .chain(self.undo.iter())
            .chain(self.find.iter().map(|f| &f.list))
    }

    /// Whether the item is named by the call's arguments alone.
    pub fn named_by_args(&self) -> bool {
        !self.item.is_empty()
            && self
                .item
                .values()
                .flat_map(template::names)
                .all(|name| name.starts_with("args"))
    }

    fn problems(&self, out: &mut Vec<String>) {
        for key in self.when.keys() {
            if key != "before" && !key.starts_with("args.") {
                out.push(format!(
                    "`when` reads `args.<name>` or `before`, not `{key}`"
                ));
            }
        }
        if let Some(value) = self.when.get("before")
            && !matches!(value.as_str(), Some("present" | "absent"))
        {
            out.push("`when.before` is `present` or `absent`".to_owned());
        }
        if self.when.contains_key("before") && !self.named_by_args() {
            out.push("`when.before` needs an item named by `args`".to_owned());
        }
        match self.effect {
            Effect::Nothing => return,
            Effect::Cannot => {
                if self.leaves.trim().is_empty() {
                    out.push("`leaves` must say why nothing can be taken back".to_owned());
                }
                return;
            }
            Effect::Update | Effect::Create | Effect::Delete => {}
        }
        if self.restores == Restores::Partly && self.leaves.trim().is_empty() {
            out.push("`leaves` must say what does not come back".to_owned());
        }
        if self.item.is_empty() {
            out.push("`item` must name the item".to_owned());
        }
        for (name, call) in [("read", &self.read), ("undo", &self.undo)] {
            if call.is_none() {
                out.push(format!("`{name}` is missing"));
            }
        }
        for call in self.calls() {
            if call.tool.is_some() == call.request.is_some() {
                out.push("a call names one of `tool` and `request`".to_owned());
            }
        }
        match self.effect {
            Effect::Update => {
                if self.changes.is_empty() && self.sets.is_empty() {
                    out.push("an update needs `changes` or `sets`".to_owned());
                }
                if !self.named_by_args() {
                    out.push("an update's item is named by `args`".to_owned());
                }
            }
            Effect::Create => {
                // The listing is read before the call, when nothing has a
                // name yet.
                let early = |find: &Find| {
                    find.list
                        .arguments
                        .values()
                        .flat_map(template::names)
                        .any(|name| !name.starts_with("args"))
                };
                if self.find.as_ref().is_some_and(early) {
                    out.push("a create's `find.list` can use `args` only".to_owned());
                }
                if !self.named_by_args()
                    && self.find.is_none()
                    && self.made_at.is_none()
                    && !self.always_new
                {
                    out.push(
                        "a create must say how a new item is told from one that was there: \
                         `find`, `made_at` or `always_new`"
                            .to_owned(),
                    );
                }
            }
            Effect::Delete => {
                if self.recreated.is_empty() {
                    out.push(
                        "a delete needs `recreated`: what names the item made again".to_owned(),
                    );
                }
                if self.restores == Restores::All && !self.recreated_as_before() {
                    out.push(
                        "a delete that gives a new id restores `partly`; say so in `leaves`"
                            .to_owned(),
                    );
                }
            }
            Effect::Nothing | Effect::Cannot => {}
        }
        if let Some(find) = &self.find
            && (find.matching.is_empty() || find.item.is_empty())
        {
            out.push("`find` needs `match` and `item`".to_owned());
        }
    }

    /// Whether the item made again keeps its name: no field of `recreated`
    /// comes from the product's answer.
    fn recreated_as_before(&self) -> bool {
        self.recreated
            .values()
            .flat_map(template::names)
            .all(|name| !name.starts_with("result") && !name.starts_with("found"))
    }
}

/// Splits `path|default` into the path and the parsed default.
pub(crate) fn path_and_default(text: &str) -> (&str, Option<Value>) {
    match text.split_once('|') {
        Some((path, default)) => (
            path.trim(),
            Some(
                serde_json::from_str(default.trim())
                    .unwrap_or_else(|_| Value::String(default.trim().to_owned())),
            ),
        ),
        None => (text.trim(), None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn block(rule: &Value) -> UndoBlock {
        serde_json::from_value(json!({ "rules": [rule] })).expect("parses")
    }

    #[test]
    fn a_complete_update_has_no_problems() {
        let rule = json!({
            "effect": "update", "item": {"id": "{args.id}"},
            "read": {"tool": "get", "arguments": {"id": "{item.id}"}},
            "changes": {"title": "title"},
            "undo": {"tool": "edit", "arguments": {"id": "{item.id}"}}
        });
        assert_eq!(block(&rule).problems(), Vec::<String>::new());
    }

    #[test]
    fn a_no_must_say_why_and_an_unknown_field_is_refused() {
        assert_eq!(block(&json!({"effect": "cannot"})).problems().len(), 1);
        assert!(
            serde_json::from_value::<UndoBlock>(json!({"rules": [{"efect": "update"}]})).is_err()
        );
        assert_eq!(UndoBlock::default().problems().len(), 1);
    }

    #[test]
    fn a_create_must_tell_new_from_old_and_a_delete_a_new_id() {
        let create = json!({
            "effect": "create", "item": {"id": "{result.id}"},
            "read": {"tool": "get"}, "undo": {"tool": "delete"}
        });
        assert!(block(&create).problems()[0].contains("told from one that was there"));
        let delete = json!({
            "effect": "delete", "item": {"id": "{args.id}"}, "recreated": {"id": "{result.id}"},
            "read": {"tool": "get"}, "undo": {"request": "again"}
        });
        let problems = block(&delete).problems();
        assert!(
            problems.iter().any(|p| p.contains("new id")),
            "{problems:?}"
        );
        assert!(
            problems.iter().any(|p| p.contains("not declared")),
            "{problems:?}"
        );
    }
}
