// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What each caller has been shown, and what it may already do.
//!
//! Marks follow the caller, not the session: a caller that opens a second
//! session does not start clean. Nothing here is ever evicted to make room;
//! past a bound the answer becomes "assume the worst", which asks more.
//! Destinations are kept only as keyed hashes.

use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::hash::{BuildHasher, Hash};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::dest::Destination;
use super::flow::{Ask, Call, Exit, Marks, Verdict, judge};
use super::label::{Label, Link, ToolLabels, leaves};

/// Callers and sessions tracked one by one. Past it a new one is unknown.
const MAX_CALLERS: usize = 10_000;
/// Known destinations one caller may hold. Past it a new one is not kept.
const MAX_KNOWN: usize = 4_096;
/// Open yeses one caller may hold.
const MAX_YES: usize = 64;

/// Who is calling: every name the credential proved, and the session.
///
/// Marks are the union over the names, so a caller that shows its key on one
/// route and its sign-in on another does not split its history.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Who {
    /// The proven names. Empty: nobody proved anything, one shared caller.
    pub names: Vec<String>,
    /// The session, when the route has one.
    pub session: Option<String>,
}

impl Who {
    /// The whole identity as one text: what a yes and a known destination
    /// belong to, so nothing one person chose serves another.
    fn whole(&self, link: Link) -> String {
        match link {
            Link::Everyone => "everyone".to_owned(),
            Link::Caller => self.names.join("\n"),
            Link::Session => format!(
                "{}\n\n{}",
                self.names.join("\n"),
                self.session.as_deref().unwrap_or_default()
            ),
        }
    }

    fn names(&self, link: Link) -> Vec<&str> {
        if link == Link::Everyone || self.names.is_empty() {
            return vec!["everyone"];
        }
        self.names.iter().map(String::as_str).collect()
    }
}

/// The marks of one name.
#[derive(Debug, Default, Clone)]
struct History {
    /// Everything any call of this name was shown.
    all: Marks,
    /// What calls outside any session were shown.
    loose: Marks,
    /// Each session's own marks, read under [`Link::Session`] only.
    sessions: HashMap<String, Marks>,
}

/// What one identity may already do.
#[derive(Debug, Default)]
struct Standing {
    known: HashSet<(u64, u64)>,
    /// Calls somebody said yes to, and when the yes ends.
    yes: Vec<((u64, u64), u64)>,
}

/// The marks worth keeping across a restart: two flags per caller name, the
/// name itself hashed by the gateway before it gets here.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Saved {
    /// Marks by caller name.
    pub callers: BTreeMap<String, Marks>,
}

/// Every caller's history.
#[derive(Debug)]
pub struct Ledger {
    labels: ToolLabels,
    link: Link,
    histories: HashMap<String, History>,
    standings: HashMap<String, Standing>,
    /// What a caller nobody has seen is assumed to have been shown.
    newcomer: Marks,
    /// What [`Self::saved`] answers changed since it was last asked for.
    unsaved: bool,
    keys: (RandomState, RandomState),
}

impl Ledger {
    /// A ledger starting from what was saved. `None` means the history was
    /// lost: everyone then starts as if they had seen everything.
    #[must_use]
    pub fn new(labels: ToolLabels, link: Link, saved: Option<Saved>) -> Self {
        let newcomer = if saved.is_some() {
            Marks::default()
        } else {
            Marks::UNKNOWN
        };
        let histories = saved
            .unwrap_or_default()
            .callers
            .into_iter()
            .map(|(name, marks)| {
                let history = History {
                    all: marks,
                    // The sessions are gone, so what they were shown counts
                    // against every later one.
                    loose: marks,
                    sessions: HashMap::new(),
                };
                (name, history)
            })
            .collect();
        Self {
            labels,
            link,
            histories,
            standings: HashMap::new(),
            newcomer,
            unsaved: false,
            keys: (RandomState::new(), RandomState::new()),
        }
    }

    /// The labels in force.
    #[must_use]
    pub const fn labels(&self) -> &ToolLabels {
        &self.labels
    }

    /// What to keep across a restart.
    #[must_use]
    pub fn saved(&self) -> Saved {
        Saved {
            callers: self
                .histories
                .iter()
                .filter(|(_, h)| h.all != Marks::default())
                .map(|(name, h)| (name.clone(), h.all))
                .collect(),
        }
    }

    /// [`Self::saved`], when it differs from what was last kept.
    #[must_use]
    pub fn unsaved(&self) -> Option<Saved> {
        self.unsaved.then(|| self.saved())
    }

    /// The last [`Self::unsaved`] is safely kept.
    pub const fn kept(&mut self) {
        self.unsaved = false;
    }

    /// The marks `who` acts under now.
    #[must_use]
    pub fn marks(&self, who: &Who) -> Marks {
        who.names(self.link)
            .into_iter()
            .map(|name| match self.histories.get(name) {
                None => self.stranger(),
                Some(history) => match (self.link, who.session.as_ref()) {
                    (Link::Session, Some(session)) => history
                        .sessions
                        .get(session)
                        .copied()
                        .unwrap_or_default()
                        .and(history.loose),
                    _ => history.all,
                },
            })
            .fold(Marks::default(), Marks::and)
    }

    /// Marks of a name with no history.
    fn stranger(&self) -> Marks {
        if self.histories.len() >= MAX_CALLERS {
            Marks::UNKNOWN
        } else {
            self.newcomer
        }
    }

    /// Which of `calls`, made in this order, would need a yes? Each is judged
    /// as if the earlier ones had been answered. Changes nothing.
    #[must_use]
    pub fn peek(
        &self,
        who: &Who,
        calls: &[Call<'_>],
        now: u64,
        user_named: &dyn Fn(&Destination) -> bool,
    ) -> Vec<(usize, Ask)> {
        let mut marks = self.marks(who);
        let mut asks = Vec::new();
        for (at, call) in calls.iter().enumerate() {
            let label = self.labels.find(call.source, call.server, call.tool);
            let exit = Exit::of(call, label.as_deref());
            if let Verdict::Ask(ask) = self.check(who, marks, call, &exit, now, user_named) {
                asks.push((at, ask));
            }
            marks = marks.and(label.map_or(Marks::UNKNOWN, |label| label.marks()));
        }
        asks
    }

    /// `who` wrote `calls` down together. If no outsider had a say yet, their
    /// destinations are good, whatever the earlier ones bring back.
    pub fn planned(&mut self, who: &Who, calls: &[Call<'_>]) {
        if self.marks(who).outside || calls.iter().any(|call| call.outside_already) {
            return;
        }
        for call in calls {
            let label = self
                .labels
                .find(call.source, call.server, call.tool)
                .map(std::borrow::Cow::into_owned);
            self.know(who, &Exit::of(call, label.as_ref()).destinations);
        }
    }

    fn check(
        &self,
        who: &Who,
        marks: Marks,
        call: &Call<'_>,
        exit: &Exit,
        now: u64,
        user_named: &dyn Fn(&Destination) -> bool,
    ) -> Verdict {
        let marks = marks.and(Marks {
            outside: call.outside_already,
            private: false,
        });
        let standing = self.standings.get(&who.whole(self.link));
        if let Some(standing) = standing {
            let this = self.hash(&call_text(call));
            if standing
                .yes
                .iter()
                .any(|(at, ends)| *at == this && now < *ends)
            {
                return Verdict::Pass;
            }
        }
        judge(&self.labels, marks, exit, &|to| {
            standing.is_some_and(|s| s.known.contains(&self.hash(to))) || user_named(to)
        })
    }

    /// Decide `call`, and when it goes, note what the caller is about to be
    /// shown. One step, so two calls at once cannot both pass on old marks.
    ///
    /// `send_anyway` is record mode: the call goes whatever the verdict.
    pub fn admit(
        &mut self,
        who: &Who,
        call: &Call<'_>,
        now: u64,
        user_named: &dyn Fn(&Destination) -> bool,
        send_anyway: bool,
    ) -> Verdict {
        let label = self
            .labels
            .find(call.source, call.server, call.tool)
            .map(std::borrow::Cow::into_owned);
        let exit = Exit::of(call, label.as_ref());
        let verdict = self.check(who, self.marks(who), call, &exit, now, user_named);
        if verdict != Verdict::Pass && !send_anyway {
            return verdict;
        }
        // Chosen before any outsider had a say: this caller may keep using it.
        if !self.marks(who).outside && !call.outside_already {
            self.know(who, &exit.destinations);
        }
        self.show(who, label.as_ref().map_or(Marks::UNKNOWN, Label::marks));
        verdict
    }

    /// `who` is being handed a result of `call`, from the backend or from a
    /// store that answered for it.
    pub fn shown(&mut self, who: &Who, call: &Call<'_>, result: Option<&Value>) {
        let label = self
            .labels
            .find(call.source, call.server, call.tool)
            .map(std::borrow::Cow::into_owned);
        self.show(who, label.as_ref().map_or(Marks::UNKNOWN, Label::marks));
        if let (Some(label), Some(result)) = (label, result)
            && !label.known.is_empty()
        {
            let realm = label.realm.as_deref().unwrap_or(call.server);
            let mut found = Vec::new();
            leaves(result, "", &mut found);
            let known: Vec<Destination> = found
                .into_iter()
                .filter_map(|(path, leaf)| Some((*label.known.get(&path)?, leaf.as_str()?)))
                .flat_map(|(kind, text)| Destination::read(kind, realm, text))
                .collect();
            self.know(who, &known);
        }
    }

    /// Text or data reached `who` outside any tool label.
    pub fn show(&mut self, who: &Who, marks: Marks) {
        for name in who.names(self.link) {
            if !self.histories.contains_key(name) {
                let start = self.stranger();
                if self.histories.len() >= MAX_CALLERS {
                    // Read back as unknown; nothing is lost by not adding it.
                    continue;
                }
                self.histories.insert(
                    name.to_owned(),
                    History {
                        all: start,
                        loose: start,
                        sessions: HashMap::new(),
                    },
                );
            }
            let Some(history) = self.histories.get_mut(name) else {
                continue;
            };
            let all = history.all.and(marks);
            self.unsaved |= all != history.all;
            history.all = all;
            match (self.link, who.session.as_ref()) {
                (Link::Session, Some(session)) => {
                    if history.sessions.len() >= MAX_CALLERS
                        && !history.sessions.contains_key(session)
                    {
                        // Too many sessions to tell apart: they become one.
                        history.loose = history.all;
                        history.sessions.clear();
                    }
                    let own = history.sessions.entry(session.clone()).or_default();
                    *own = own.and(marks);
                }
                _ => history.loose = history.loose.and(marks),
            }
        }
    }

    /// These destinations are good for `who` from now on. An open audience
    /// never is: everybody reads it, an attacker among them.
    fn know(&mut self, who: &Who, destinations: &[Destination]) {
        let good: Vec<(u64, u64)> = destinations
            .iter()
            .filter(|to| !matches!(to, Destination::Unreadable(_) | Destination::Tool { .. }))
            .map(|to| self.hash(to))
            .collect();
        if let Some(standing) = self.standing(who) {
            for to in good {
                if standing.known.len() < MAX_KNOWN {
                    standing.known.insert(to);
                }
            }
        }
    }

    /// Somebody who may say so said yes to this very call, until `ends`.
    pub fn say_yes(&mut self, who: &Who, call: &Call<'_>, now: u64, ends: u64, remember: bool) {
        if remember {
            let label = self
                .labels
                .find(call.source, call.server, call.tool)
                .map(std::borrow::Cow::into_owned);
            self.know(who, &Exit::of(call, label.as_ref()).destinations);
        }
        let this = self.hash(&call_text(call));
        if let Some(standing) = self.standing(who) {
            standing.yes.retain(|(at, end)| now < *end && *at != this);
            if standing.yes.len() >= MAX_YES {
                standing.yes.remove(0);
            }
            standing.yes.push((this, ends));
        }
    }

    fn standing(&mut self, who: &Who) -> Option<&mut Standing> {
        let whole = who.whole(self.link);
        if self.standings.len() >= MAX_CALLERS && !self.standings.contains_key(&whole) {
            return None;
        }
        Some(self.standings.entry(whole).or_default())
    }

    /// 128 keyed bits; the keys are random for each process and never leave it.
    fn hash<T: Hash + ?Sized>(&self, value: &T) -> (u64, u64) {
        (self.keys.0.hash_one(value), self.keys.1.hash_one(value))
    }
}

/// One call, spelled so that no two different calls share a spelling.
fn call_text(call: &Call<'_>) -> String {
    let mut text = String::new();
    for part in [call.server, call.tool] {
        text.push_str(&part.len().to_string());
        text.push(':');
        text.push_str(part);
    }
    // `serde_json` writes a map in one order, or in the order it was sent;
    // either way two different values never print alike.
    text.push_str(&call.arguments.to_string());
    text
}
