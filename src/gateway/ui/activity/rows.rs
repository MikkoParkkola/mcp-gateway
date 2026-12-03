// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What an Activity row is. One function per kind builds it by naming its
//! fields, never by copying the entry, so a field a writer adds later is not
//! served until it is named here. Filters and the Developer scope read the
//! entry the same way.

use chrono::{DateTime, FixedOffset};
use serde::Deserialize;
use serde_json::{Map, Value};

use super::answer::{Effect, Joined, Searched};
use super::reader::{Line, Which};
use crate::control_plane::UiDecisionRecord;
use crate::gateway::authz::BackendGrant;
use crate::security::decision_record::{Decision, read};
use std::cell::{OnceCell, RefCell};
use std::path::{Path, PathBuf};

use crate::security::transparency_log::signature::{Judged, judge};
use crate::security::transparency_log::sigstart::{self, Anchor, Checked, LinePos};

/// How one request checks rows: the running logger's secret and key, each
/// log's signing anchor (loaded at most once per request), and the chunks of
/// pre-signing files already hashed.
pub(super) struct Check<'a> {
    secret: Option<&'a [u8]>,
    inv: (PathBuf, OnceCell<Anchor>),
    gov: Option<(PathBuf, OnceCell<Anchor>)>,
    checked: RefCell<Checked>,
    /// The first legacy fault each log showed (invocation, governance): the
    /// log-wide report names it once a row met it.
    legacy_faults: RefCell<[Option<&'static str>; 2]>,
}

fn slot(which: Which) -> usize {
    match which {
        Which::Invocation => 0,
        Which::Governance => 1,
    }
}

impl<'a> Check<'a> {
    /// Load the anchors of `inv` and `gov` under `secret`, now: a request
    /// judges every row against the anchor as it stood when it began.
    pub(super) fn new(secret: Option<&'a [u8]>, inv: &Path, gov: Option<&Path>) -> Self {
        let load = |p: &Path| (p.to_path_buf(), OnceCell::from(sigstart::load(p, secret)));
        Self {
            secret,
            inv: load(inv),
            gov: gov.map(load),
            checked: RefCell::default(),
            legacy_faults: RefCell::default(),
        }
    }

    /// One log only: the live stream reads one log per source. Its anchor is
    /// loaded when a record first needs placing: a signed record that
    /// verifies never consults it, so a live frame for one reads nothing.
    pub(super) fn one(secret: Option<&'a [u8]>, which: Which, path: &Path) -> Self {
        let lazy = (path.to_path_buf(), OnceCell::new());
        let (inv, gov) = match which {
            Which::Invocation => (lazy, None),
            Which::Governance => ((PathBuf::new(), OnceCell::from(Anchor::Absent)), Some(lazy)),
        };
        Self {
            secret,
            inv,
            gov,
            checked: RefCell::default(),
            legacy_faults: RefCell::default(),
        }
    }

    /// Whether this request has loaded every anchor it holds.
    #[cfg(test)]
    pub(super) fn anchor_loaded(&self) -> bool {
        self.inv.1.get().is_some() && self.gov.as_ref().is_none_or(|g| g.1.get().is_some())
    }

    /// Rows judged as if every unsigned record predated signing: for rows
    /// tests that build entries by hand, with no log on disk.
    #[cfg(test)]
    pub(super) fn bare(secret: Option<&'a [u8]>) -> Self {
        Self {
            secret,
            inv: (PathBuf::new(), OnceCell::from(Anchor::NoSecret)),
            gov: None,
            checked: RefCell::default(),
            legacy_faults: RefCell::default(),
        }
    }

    /// Whether this gateway holds a log secret, so an unsigned record is one
    /// it could have verified and cannot vouch for.
    pub(super) fn has_secret(&self) -> bool {
        self.secret.is_some()
    }

    fn log(&self, which: Which) -> Option<(&Path, &Anchor)> {
        let (path, anchor) = match which {
            Which::Invocation => Some(&self.inv),
            Which::Governance => self.gov.as_ref(),
        }?;
        Some((
            path,
            anchor.get_or_init(|| sigstart::load(path, self.secret)),
        ))
    }

    /// The log-wide anchor state, as the exports and receipts report it;
    /// `none` for a log this gateway does not keep (no governance log).
    pub(super) fn report(&self, which: Which) -> &'static str {
        let anchor = self.log(which).map_or("none", |(_, a)| a.report());
        match (anchor, self.legacy_faults.borrow()[slot(which)]) {
            ("ok", Some(fault)) => fault,
            _ => anchor,
        }
    }

    /// Judge `line` against its log's anchor.
    pub(super) fn judge(&self, line: &Line) -> Judged {
        judge(&line.entry, self.secret, || {
            let Some((path, anchor)) = self.log(line.log) else {
                return sigstart::Placed::Invalid("sigstart_missing");
            };
            let pos = match line.span {
                Some((offset, len)) => LinePos::At {
                    segment: line.segment,
                    offset,
                    len,
                },
                None => LinePos::Newest,
            };
            let placed = anchor.place(path, pos, &line.entry, &mut self.checked.borrow_mut());
            if let sigstart::Placed::Invalid(why) = placed
                && why.starts_with("legacy_")
            {
                self.legacy_faults.borrow_mut()[slot(line.log)].get_or_insert(why);
            }
            placed
        })
    }
}

/// The kinds Activity lists. Other records (identity-propagation mints and
/// refusals, event lifecycle, segment housekeeping) carry free text U2 has
/// no rule for, and are not listed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    Call,
    Config,
    AdminAction,
    /// A call an identity grant refused that has no invocation record of its
    /// own: read from its grant decision record, listed as a blocked call.
    Refusal,
    /// A settings save whose outcome no `admin_action` in the read carries:
    /// its intent record is that save's one row.
    ConfigSave,
}

impl Kind {
    /// A call, or a refused call read from its grant decision: the kinds that
    /// name a server, a tool and a caller.
    pub(super) const fn is_call(self) -> bool {
        matches!(self, Self::Call | Self::Refusal)
    }

    fn as_str(self) -> &'static str {
        match self {
            // A refusal is a blocked call; only its source record differs.
            Self::Call | Self::Refusal => "call",
            Self::Config => "config",
            Self::AdminAction => "admin_action",
            Self::ConfigSave => "config_save",
        }
    }
}

/// A call's outcome as the feed groups it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FeedOutcome {
    Ok,
    Failed,
    Blocked,
}

impl FeedOutcome {
    fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Failed => "failed",
            Self::Blocked => "blocked",
        }
    }
}

fn str_field<'a>(entry: &'a Value, key: &str) -> Option<&'a str> {
    entry.get(key).and_then(Value::as_str)
}

pub(super) fn kind_of(line: &Line) -> Option<Kind> {
    let e = &line.entry;
    match line.log {
        Which::Governance => {
            (str_field(e, "kind") == Some("control_plane_audit")).then_some(Kind::Config)
        }
        // A grant decision is a row only when it is a denial whose writer
        // recorded that the call got no invocation record of its own. A
        // record without the field (written before it existed) counts as
        // recorded, so no call is ever listed twice.
        Which::Invocation
            if str_field(e, "kind") == Some(crate::decisions::GRANT_DECISION_KIND) =>
        {
            (str_field(e, "outcome") == Some("denied")
                && e.get("invocation_recorded") == Some(&Value::Bool(false)))
            .then_some(Kind::Refusal)
        }
        Which::Invocation => match str_field(e, "event") {
            Some("admin_action") => Some(Kind::AdminAction),
            // A save's intent: a row only while no outcome in the read pairs
            // it, which the read's `Joiner` decides before access and filters.
            Some("config_save_intent") => Some(Kind::ConfigSave),
            Some(_) => None,
            // A call record is the one kind with a request hash and no
            // event, action or type marker.
            None => (e.get("request_hash").is_some()
                && e.get("action").is_none()
                && e.get("type").is_none())
            .then_some(Kind::Call),
        },
    }
}

fn feed_outcome(entry: &Value) -> Option<FeedOutcome> {
    let word = str_field(entry, "outcome")?;
    // The counters' rule: a rule's refusal is blocked; an invalid call fails.
    if crate::security::audit::AuditOutcome::is_blocked_label(word) {
        return Some(FeedOutcome::Blocked);
    }
    match word {
        "ok" => Some(FeedOutcome::Ok),
        "tool_error" | "error" | "invalid" => Some(FeedOutcome::Failed),
        _ => None,
    }
}

/// A row's id: `<counter>-<16 hex of entry_hash>`, `g`-prefixed for the
/// governance log, so the receipt knows which log to seek.
pub(super) fn row_id(line: &Line) -> Option<String> {
    let counter = line.entry.get("counter")?.as_u64()?;
    let hash = str_field(&line.entry, "entry_hash")?.strip_prefix("sha256:")?;
    let prefix = hash.get(..16)?;
    Some(match line.log {
        Which::Invocation => format!("{counter}-{prefix}"),
        Which::Governance => format!("g{counter}-{prefix}"),
    })
}

fn copy(row: &mut Map<String, Value>, entry: &Value, keys: &[&str]) {
    for key in keys {
        if let Some(v) = entry.get(*key) {
            row.insert((*key).to_string(), v.clone());
        }
    }
}

/// A governance record's outcome: "declined" when its `ui_decision` body is a
/// decline, "change" for every other record. A decline (`is_decline`) has its
/// decision word absent or "decline", no grant rows and no expiry.
/// Nothing of the body is shown. A body that does not read stays "change";
/// the store names it where it reads the log.
fn config_outcome(entry: &Value) -> &'static str {
    let declined = entry
        .get("ui_decision")
        .and_then(|body| UiDecisionRecord::deserialize(body).ok())
        .is_some_and(|record| record.is_decline());
    if declined { "declined" } else { "change" }
}

/// The row for `line`, or `None` for a kind Activity does not list.
pub(super) fn row(line: &Line, check: &Check<'_>, joined: &Joined) -> Option<Value> {
    let kind = kind_of(line)?;
    let e = &line.entry;
    let mut row = Map::new();
    row.insert("id".into(), row_id(line)?.into());
    row.insert("kind".into(), kind.as_str().into());
    copy(
        &mut row,
        e,
        &["counter", "timestamp", "prev_entry_hash", "entry_hash"],
    );
    let judged = check.judge(line);
    row.insert(
        "signature".into(),
        serde_json::to_value(judged.state).unwrap_or(Value::Null),
    );
    if let Some(why) = judged.integrity {
        row.insert("integrity".into(), why.into());
    }
    if judged.unanchored {
        row.insert("unanchored".into(), true.into());
    }
    match kind {
        Kind::Call => {
            copy(
                &mut row,
                e,
                &[
                    "error_code",
                    "server",
                    "tool",
                    "route",
                    "trace_id",
                    "request_hash",
                    "response_hash",
                ],
            );
            if let Some(o) = feed_outcome(e) {
                row.insert("outcome".into(), o.as_str().into());
            }
            let mut who = Map::new();
            if let Some(w) = e.get("who") {
                copy(
                    &mut who,
                    w,
                    &["credential_kind", "account", "authority", "subject"],
                );
            }
            row.insert("who".into(), who.into());
            let decision = read::decision_evidence(e);
            row.insert("findings".into(), findings_value(decision.as_ref()));
            if decision.is_some_and(|d| d.request_findings_truncated) {
                row.insert("findings_truncated".into(), true.into());
            }
            joined.write_into(&mut row);
        }
        Kind::Refusal => {
            copy(&mut row, e, &["server", "tool", "trace_id"]);
            row.insert("outcome".into(), FeedOutcome::Blocked.as_str().into());
            let mut decision = Map::new();
            copy(
                &mut decision,
                e,
                &["reason", "scope", "capability", "grant_id"],
            );
            row.insert("decision".into(), decision.into());
            row.insert("who".into(), named_who(e));
        }
        Kind::Config => {
            copy(&mut row, e, &["action", "actor_id", "target_id"]);
            row.insert("outcome".into(), config_outcome(e).into());
        }
        Kind::AdminAction => {
            // A capability editor's record also says what changed; the file
            // hashes stay in the log.
            copy(
                &mut row,
                e,
                &[
                    "surface",
                    "route",
                    "method",
                    "http_status",
                    "tool",
                    "action",
                    "capability",
                    "pin",
                ],
            );
            row.insert("outcome".into(), "change".into());
            row.insert("who".into(), named_who(e));
            save_members(&mut row, line, kind);
        }
        Kind::ConfigSave => save_members(&mut row, line, kind),
    }
    Some(row.into())
}

/// Who acted, by name only: the account and the identity it signed in with,
/// never the key's principal or kind. Present, maybe empty, on every row
/// that has it, so the screen never has to ask whether the key exists.
fn named_who(e: &Value) -> Value {
    let mut who = Map::new();
    if let Some(w) = e.get("who") {
        copy(&mut who, w, &["account", "authority", "subject"]);
    }
    who.into()
}

/// A settings save's members on its row. An admin action's record also says
/// how the save ended and the intent it pairs with (every other admin action
/// has neither); a `config_save` row is the intent's own named members, with
/// `outcome` naming the row's class as for an admin action. How an unfinished
/// save ended is the listing read's `save_outcome`, never the line's.
fn save_members(row: &mut Map<String, Value>, line: &Line, kind: Kind) {
    let e = &line.entry;
    if kind == Kind::ConfigSave {
        copy(row, e, &["fields", "outside_change"]);
        if let Some(id) = save_intent_id(line, kind) {
            row.insert("intent_id".into(), id.into());
        }
        row.insert("outcome".into(), "change".into());
        if e.get("who").is_some() {
            row.insert("who".into(), named_who(e));
        }
        return;
    }
    if let Some(word) = str_field(e, "save_outcome") {
        row.insert("save_outcome".into(), served_outcome(word).into());
    }
    copy(row, e, &["intent_id"]);
}

/// A save's outcome word as a row serves it: the writer's `indeterminate`
/// reads as `unknown`, so no row can show an undetermined save as done.
fn served_outcome(word: &str) -> &str {
    if word == "indeterminate" {
        "unknown"
    } else {
        word
    }
}

/// The one id that pairs a settings save's two records: the intent line's
/// own entry hash, which the writer puts on the save's `admin_action` as
/// `intent_id`. `None` for every other kind, and for a save refused before
/// any intent existed.
pub(super) fn save_intent_id(line: &Line, kind: Kind) -> Option<&str> {
    match kind {
        Kind::AdminAction => str_field(&line.entry, "intent_id"),
        Kind::ConfigSave => str_field(&line.entry, "entry_hash"),
        Kind::Call | Kind::Config | Kind::Refusal => None,
    }
}

/// A call's request-side findings, from its decision record alone: the
/// reader's line when there is no list to show, else the list. A record with
/// no decision predates them. The row and the receipt's decision both read
/// findings here, so the two always agree.
pub(super) fn findings_value(decision: Option<&Decision>) -> Value {
    let Some(decision) = decision else {
        return read::NOT_RECORDED_BY_VERSION.into();
    };
    read::findings_line(decision).map_or_else(
        || serde_json::to_value(&decision.request_findings).unwrap_or(Value::Null),
        Value::from,
    )
}

/// The list's filters, AND-ed. `None` is no filter on that field.
#[derive(Debug, Default, Clone)]
pub(super) struct Filter {
    pub(super) outcome: Option<FeedOutcome>,
    pub(super) server: Option<String>,
    pub(super) caller: Option<String>,
    pub(super) q: Option<String>,
    /// Exact `decision.rule_id`; a record with no readable decision has none.
    pub(super) rule: Option<String>,
    pub(super) from: Option<DateTime<FixedOffset>>,
    pub(super) to: Option<DateTime<FixedOffset>>,
    pub(super) effect: Option<Effect>,
    /// `outcome=cleaned`: a call whose answer was annotated or rewritten.
    pub(super) cleaned: bool,
}

impl Filter {
    /// Whether `line` (of `kind`) passes every filter.
    pub(super) fn matches(&self, line: &Line, kind: Kind, joined: &Joined) -> bool {
        let e = &line.entry;
        let who_account = || e.get("who").and_then(|w| str_field(w, "account"));
        if let Some(want) = self.outcome
            && (!kind.is_call() || feed_outcome(e) != Some(want))
        {
            return false;
        }
        if let Some(want) = self.effect
            && (kind != Kind::Call || joined.effect() != want)
        {
            return false;
        }
        if self.cleaned && (kind != Kind::Call || !joined.effect().is_cleaned()) {
            return false;
        }
        if let Some(server) = &self.server {
            let have = match kind {
                Kind::Call | Kind::Refusal => str_field(e, "server"),
                Kind::Config => str_field(e, "target_id"),
                Kind::AdminAction | Kind::ConfigSave => None,
            };
            if have != Some(server.as_str()) {
                return false;
            }
        }
        if let Some(caller) = &self.caller {
            let have = match kind {
                Kind::Call | Kind::Refusal | Kind::AdminAction | Kind::ConfigSave => who_account(),
                Kind::Config => str_field(e, "actor_id"),
            };
            if have != Some(caller.as_str()) {
                return false;
            }
        }
        if let Some(q) = &self.q {
            let tool = str_field(e, "tool");
            // A capability save has no tool; its capability is what it names.
            let capability = || {
                kind == Kind::AdminAction
                    && str_field(e, "capability").is_some_and(|c| c.contains(q.as_str()))
            };
            let hit = tool.is_some_and(|t| t.contains(q.as_str()))
                || capability()
                || (kind.is_call() && str_field(e, "trace_id") == Some(q.as_str()));
            if !hit {
                return false;
            }
        }
        if let Some(rule) = &self.rule
            && !read::matches_rule(e, rule)
        {
            return false;
        }
        if self.from.is_some() || self.to.is_some() {
            // An untimed row is outside every time range.
            let Some(t) =
                str_field(e, "timestamp").and_then(|t| DateTime::parse_from_rfc3339(t).ok())
            else {
                return false;
            };
            if self.from.is_some_and(|from| t < from) || self.to.is_some_and(|to| t > to) {
                return false;
            }
        }
        true
    }
}

/// A Developer's own rows: calls whose verified `(authority, subject)` is the
/// caller's. Never `who.principal`, which changes on every token refresh; a
/// row with no verified subject, and every config or admin row, is no one's.
/// What non-call kinds pass where a join is asked for.
pub(super) const NOT_A_CALL: Joined = Joined::NoRecord(Searched::NotACall);

pub(super) fn owned_by(line: &Line, kind: Kind, issuer: &str, subject: &str) -> bool {
    kind.is_call()
        && line.entry.get("who").is_some_and(|w| {
            str_field(w, "authority") == Some(issuer) && str_field(w, "subject") == Some(subject)
        })
}

/// Whether a row lies inside the backend scope `backends`. Fail closed: only
/// a call names its backend (`server`). Config rows are grant and policy
/// changes and admin actions are gateway-wide, so neither is in any scope.
pub(super) fn in_scope(line: &Line, kind: Kind, backends: &[String]) -> bool {
    kind.is_call()
        && str_field(&line.entry, "server")
            .is_some_and(|server| BackendGrant::of_list(backends).admits(server))
}

#[cfg(tp5)]
#[cfg(test)]
#[path = "rows_tests.rs"]
mod tests;
