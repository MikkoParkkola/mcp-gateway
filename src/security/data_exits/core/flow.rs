// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The rule itself: one call, the marks on its caller, and an answer.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::dest::{Destination, Kind, links_in};
use super::label::{Carries, Label, Reach, Source, ToolLabels, leaves, under};

/// What a caller has been shown so far. Marks are only ever added.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Marks {
    /// Text somebody outside could have written.
    pub outside: bool,
    /// Data that is not public.
    pub private: bool,
}

impl Marks {
    /// What is assumed when nothing is known.
    pub const UNKNOWN: Self = Self {
        outside: true,
        private: true,
    };

    /// Both sets of marks together.
    #[must_use]
    pub const fn and(self, other: Self) -> Self {
        Self {
            outside: self.outside || other.outside,
            private: self.private || other.private,
        }
    }
}

/// One call about to be sent.
#[derive(Debug, Clone, Copy)]
pub struct Call<'a> {
    /// Whether the gateway's own capabilities serve it.
    pub source: Source,
    /// The server.
    pub server: &'a str,
    /// The tool.
    pub tool: &'a str,
    /// The arguments as they will be sent.
    pub arguments: &'a Value,
    /// Text an outsider could have written reached every caller already, as
    /// the tool descriptions of a server nobody has vouched for do.
    pub outside_already: bool,
}

/// Why a call needs a yes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// It names a destination nothing vouches for.
    NewDestination,
    /// It publishes to readers no argument names.
    OpenAudience,
    /// It carries an argument its label does not mention, or a line break
    /// where the label promises a plain value.
    UnlistedArgument,
    /// Nobody has said what this tool does.
    UnlabelledTool,
}

impl Reason {
    /// The reason as a metric label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NewDestination => "new_destination",
            Self::OpenAudience => "open_audience",
            Self::UnlistedArgument => "unlisted_argument",
            Self::UnlabelledTool => "unlabelled_tool",
        }
    }
}

/// A call that needs a yes: why, and where it would send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ask {
    /// Why.
    pub reason: Reason,
    /// The destinations nothing vouches for, or the unlisted arguments' names.
    pub to: Vec<Destination>,
}

/// What the rule says about one call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// It may go.
    Pass,
    /// It needs a yes first.
    Ask(Ask),
}

/// What one call would send, and to whom, read from its label.
pub(super) struct Exit {
    /// Everything it names.
    pub(super) destinations: Vec<Destination>,
    /// Private data rides along by reference.
    pub(super) carries: bool,
    /// A reason to ask whatever the destinations are.
    pub(super) unclear: Option<Ask>,
}

impl Exit {
    /// Read `call` by its label.
    pub(super) fn of(call: &Call<'_>, label: Option<&Label>) -> Self {
        let itself = || Destination::Tool {
            server: call.server.to_owned(),
            tool: call.tool.to_owned(),
        };
        let Some(label) = label else {
            // It may send anywhere, and may attach what the caller never read.
            return Self {
                destinations: vec![],
                carries: true,
                unclear: Some(Ask {
                    reason: Reason::UnlabelledTool,
                    to: vec![itself()],
                }),
            };
        };
        if label.to.is_empty() && label.reach() == Reach::Service {
            return Self {
                destinations: vec![],
                carries: false,
                unclear: None,
            };
        }
        let mut found = Vec::new();
        leaves(call.arguments, "", &mut found);
        let mut exit = Self {
            destinations: vec![],
            carries: label.carries == Carries::Always(true),
            unclear: None,
        };
        let realm = label.realm.as_deref().unwrap_or(call.server);
        let mut named = false;
        let mut unlisted = Vec::new();
        for (path, leaf) in found {
            let listed = |names: &[String]| names.iter().any(|name| under(&path, name));
            if let Some(kind) = label.to.get(&path) {
                if *kind == Kind::Name
                    && leaf
                        .as_str()
                        .is_some_and(|v| label.own.iter().any(|own_name| own_name == v))
                {
                    continue;
                }
                // Only an argument that names a destination decides who sees
                // the call; a link in its text does not.
                named = true;
                exit.destinations.extend(read_leaf(*kind, realm, leaf));
            } else if matches!(&label.carries, Carries::When(list) if listed(list)) {
                exit.carries = true;
            } else if listed(&label.text) {
                if let Value::String(text) = leaf {
                    exit.destinations.extend(links_in(text));
                }
            } else if !listed(&label.other) || breaks_a_line(leaf) {
                unlisted.push(Destination::Unreadable(path));
            }
        }
        if !named && label.reach() == Reach::Others {
            exit.destinations.push(itself());
        }
        if !unlisted.is_empty() {
            exit.unclear = Some(Ask {
                reason: Reason::UnlistedArgument,
                to: unlisted,
            });
        } else if !named && label.reach() == Reach::Service {
            // Nothing leaves the caller's own account.
            exit.carries = false;
            exit.destinations.clear();
        }
        exit
    }
}

/// A line break in a subject or a title can start a header of its own, and a
/// header can name a destination no label sees.
fn breaks_a_line(leaf: &Value) -> bool {
    leaf.as_str()
        .is_some_and(|text| text.contains(['\r', '\n']))
}

/// The destinations one argument value names.
fn read_leaf(kind: Kind, server: &str, leaf: &Value) -> Vec<Destination> {
    match leaf {
        Value::String(text) => Destination::read(kind, server, text),
        other => Destination::read(kind, server, &other.to_string()),
    }
}

/// The rule. `known` answers whether this caller may already send private
/// data to a destination, beyond the operator's list.
pub(super) fn judge(
    labels: &ToolLabels,
    marks: Marks,
    exit: &Exit,
    known: &dyn Fn(&Destination) -> bool,
) -> Verdict {
    // With nothing private at hand there is nothing to lose; with no outside
    // text read, whoever chose the destination, it was no outsider.
    if !(marks.outside && (marks.private || exit.carries)) {
        return Verdict::Pass;
    }
    if let Some(ask) = &exit.unclear {
        let approved = ask.reason == Reason::UnlabelledTool
            && ask
                .to
                .iter()
                .all(|to| labels.approved().iter().any(|a| a.covers(to)));
        if !approved {
            return Verdict::Ask(ask.clone());
        }
    }
    let mut new: Vec<Destination> = exit
        .destinations
        .iter()
        .filter(|to| {
            matches!(to, Destination::Unreadable(_))
                || !(labels.approved().iter().any(|a| a.covers(to)) || known(to))
        })
        .cloned()
        .collect();
    if new.is_empty() {
        return Verdict::Pass;
    }
    new.sort();
    new.dedup();
    let reason = if new.iter().all(|to| matches!(to, Destination::Tool { .. })) {
        Reason::OpenAudience
    } else {
        Reason::NewDestination
    };
    Verdict::Ask(Ask { reason, to: new })
}
