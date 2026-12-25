// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What a tool returns and where it sends, as written in `gateway.yaml` or
//! shipped with the gateway, and the settings around it.

use std::borrow::Cow;
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::dest::{Approved, Kind};
use super::flow::Marks;

/// What the control does.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// Nothing is tracked and nothing is checked.
    #[default]
    Off,
    /// Calls that would be asked about are counted and logged, and pass.
    Record,
    /// Calls that need a yes wait for one, or are refused.
    Enforce,
}

/// Which calls share one history.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Link {
    /// All sessions of one caller. A new session does not start clean.
    #[default]
    Caller,
    /// One session. A caller that can open sessions can start clean.
    Session,
    /// Every caller of this gateway: one person with several keys.
    Everyone,
}

/// What a result can hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mark {
    /// Text somebody outside could have written.
    Outside,
    /// Data that is not public.
    Private,
}

/// Who can see what a call sends, when its arguments do not say.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reach {
    /// Only the service itself and the caller's own account in it.
    Service,
    /// Readers no argument names: a public page, a fixed audience.
    Others,
}

/// Which arguments refer to private data the caller need not have read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Carries {
    /// `true`: every call does, as sharing or forwarding does.
    Always(bool),
    /// These arguments do when given, as attachments do.
    When(Vec<String>),
}

impl Default for Carries {
    fn default() -> Self {
        Self::Always(false)
    }
}

/// What a group of tools returns, and where it sends.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Label {
    /// `server:tool`; `*` stands for any run of characters.
    pub tools: String,
    /// What the results can hold. An empty list says neither.
    pub returns: Vec<Mark>,
    /// The arguments that name a destination, and their kind. Nested ones are
    /// written with dots; lists are looked through.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub to: BTreeMap<String, Kind>,
    /// Free text a recipient's program may follow links in.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub text: Vec<String>,
    /// Arguments that neither name a destination nor hold followed links: one
    /// line each. An argument in none of these lists is asked about.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub other: Vec<String>,
    /// Which arguments bring private data along by reference.
    #[serde(default)]
    pub carries: Carries,
    /// Who sees the call when no destination argument is given. Defaults to
    /// `others` for a tool that has one, else `service`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub otherwise: Option<Reach>,
    /// Values of a `name` destination that mean the caller's own account, such
    /// as `primary` for a calendar.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub own: Vec<String>,
    /// What `name` destinations belong to in the `approved` list. Defaults to
    /// the server's name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub realm: Option<String>,
    /// Result fields that hold known good destinations, such as the addresses
    /// in the caller's own address book. Only for a field no outsider writes.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub known: BTreeMap<String, Kind>,
}

impl Label {
    /// The marks a result of this tool brings.
    #[must_use]
    pub fn marks(&self) -> Marks {
        Marks {
            outside: self.returns.contains(&Mark::Outside),
            private: self.returns.contains(&Mark::Private),
        }
    }

    /// Who sees a call that names no destination.
    #[must_use]
    pub fn reach(&self) -> Reach {
        self.otherwise.unwrap_or(if self.to.is_empty() {
            Reach::Service
        } else {
            Reach::Others
        })
    }
}

/// `security.data_exits`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DataExitsConfig {
    /// `off` (default), `record` or `enforce`.
    pub mode: Mode,
    /// Which calls share one history.
    pub link: Link,
    /// Ask the caller's user when a call needs a yes. `false` refuses it.
    pub ask: bool,
    /// How long one yes covers the very same call, in minutes.
    pub yes_lasts_minutes: u64,
    /// A yes also makes the call's destinations known good for this caller
    /// until the gateway restarts.
    pub remember_destinations: bool,
    /// Destinations private data may always go to.
    pub approved: Vec<String>,
    /// Labels for your own servers. Read before the shipped ones; the first
    /// match decides.
    pub labels: Vec<Label>,
    /// Where the callers' marks are kept across restarts. Two flags for each
    /// caller, never contents. Empty: in the data directory.
    pub state_file: String,
    /// A file your client's hook appends the destinations of your own prompts
    /// to. For a gateway one person uses.
    pub user_named_file: String,
}

impl Default for DataExitsConfig {
    fn default() -> Self {
        Self {
            mode: Mode::Off,
            link: Link::Caller,
            ask: true,
            yes_lasts_minutes: 10,
            remember_destinations: false,
            approved: Vec::new(),
            labels: Vec::new(),
            state_file: String::new(),
            user_named_file: String::new(),
        }
    }
}

impl DataExitsConfig {
    /// Whether nothing was set, so a written configuration can leave it out.
    #[must_use]
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// Refuse settings that cannot mean what they say, off or not.
    ///
    /// # Errors
    /// The key path and what is wrong with it.
    pub fn validate(&self) -> Result<(), String> {
        for (i, entry) in self.approved.iter().enumerate() {
            Approved::read(entry)
                .map_err(|why| format!("security.data_exits.approved[{i}] {why}"))?;
        }
        for (i, label) in self.labels.iter().enumerate() {
            let bad = |why: &str| Err(format!("security.data_exits.labels[{i}].{why}"));
            match label.tools.split_once(':') {
                None => return bad("tools needs server:tool"),
                Some((server, _)) if server.is_empty() || server.contains('*') => {
                    return bad("tools needs a server written out before the colon");
                }
                Some(_) => {}
            }
            if label.reach() == Reach::Service
                && label.to.is_empty()
                && !(label.text.is_empty() && label.other.is_empty())
            {
                return bad("text and other are read only with a `to` or `otherwise: others`");
            }
        }
        if self.yes_lasts_minutes == 0 {
            return Err("security.data_exits.yes_lasts_minutes must be at least 1".to_owned());
        }
        Ok(())
    }
}

/// Where a call's server comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// The gateway's own capability definitions: the shipped labels apply.
    Capability,
    /// A server the operator added.
    Server,
}

/// The labels in force, and the approved destinations.
#[derive(Debug, Clone, Default)]
pub struct ToolLabels {
    labels: Vec<Label>,
    approved: Vec<Approved>,
}

impl ToolLabels {
    /// The labels and destinations of `config`. An entry [`DataExitsConfig::validate`]
    /// refuses is dropped here, which only ever asks more.
    #[must_use]
    pub fn new(config: &DataExitsConfig) -> Self {
        Self {
            labels: config.labels.clone(),
            approved: config
                .approved
                .iter()
                .filter_map(|entry| Approved::read(entry).ok())
                .collect(),
        }
    }

    /// The label for one tool: the operator's first, then the shipped one.
    #[must_use]
    pub fn find(&self, source: Source, server: &str, tool: &str) -> Option<Cow<'_, Label>> {
        let name = format!("{server}:{tool}");
        self.labels
            .iter()
            .find(|label| matches(&label.tools, &name))
            .map(Cow::Borrowed)
            .or_else(|| {
                (source == Source::Capability)
                    .then(|| super::shipped(tool))
                    .flatten()
                    .map(Cow::Owned)
            })
    }

    /// Whether the operator labelled every tool of `server` with one line, or
    /// any of them: writing a label vouches for the server's descriptions.
    #[must_use]
    pub fn vouches_for(&self, server: &str) -> bool {
        self.labels.iter().any(|label| {
            label
                .tools
                .split_once(':')
                .is_some_and(|(s, _)| s == server)
        })
    }

    pub(super) fn approved(&self) -> &[Approved] {
        &self.approved
    }
}

/// `*` matches any run of characters; everything else is itself.
fn matches(pattern: &str, text: &str) -> bool {
    let mut parts = pattern.split('*');
    let first = parts.next().unwrap_or_default();
    let Some(mut rest) = text.strip_prefix(first) else {
        return false;
    };
    let mut parts: Vec<&str> = parts.collect();
    let Some(last) = parts.pop() else {
        return rest.is_empty();
    };
    for part in parts {
        match rest.find(part) {
            Some(at) => rest = &rest[at + part.len()..],
            None => return false,
        }
    }
    rest.ends_with(last)
}

/// Every scalar in `value`, with its dotted path. Lists are looked through.
/// A key that holds a dot could pose as a nested one, so its path is spoiled.
pub(super) fn leaves<'v>(value: &'v Value, path: &str, out: &mut Vec<(String, &'v Value)>) {
    match value {
        Value::Object(map) => {
            for (key, inner) in map {
                let key = key.replace('.', "\u{0}");
                let path = if path.is_empty() {
                    key
                } else {
                    format!("{path}.{key}")
                };
                leaves(inner, &path, out);
            }
        }
        Value::Array(items) => {
            for inner in items {
                leaves(inner, path, out);
            }
        }
        Value::Null => {}
        Value::String(s) if s.is_empty() => {}
        scalar => out.push((path.to_owned(), scalar)),
    }
}

/// `path` is `listed`, or lies under it.
pub(super) fn under(path: &str, listed: &str) -> bool {
    path.strip_prefix(listed)
        .is_some_and(|tail| tail.is_empty() || tail.starts_with('.'))
}
