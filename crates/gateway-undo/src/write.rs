// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Before a write: mark it and keep what taking it back would need.

use std::collections::BTreeMap;

use serde_json::{Map, Value};

use crate::answer::Sight;
use crate::door::Door;
use crate::journal::{Ended, Journal, Owner, Record, Standing, Touched};
use crate::keep;
use crate::look::{self, Home};
use crate::mark::{Mark, Promise, sentence};
use crate::rule::{Effect, Restores, UndoBlock, UndoRule, path_and_default};
use crate::template::{self, Known};
use crate::value;

/// How far the product's clock may be behind the gateway's.
pub(crate) const CLOCK_SLACK_SECS: i64 = 60;

/// A call about to be sent.
pub struct Write<'a> {
    /// The server.
    pub server: &'a str,
    /// The tool.
    pub tool: &'a str,
    /// The arguments, as they will be sent.
    pub args: &'a Value,
    /// Whose call it is.
    pub owner: Owner,
    /// The gateway's trace id.
    pub trace: &'a str,
    /// The way back declared for the tool.
    pub block: Option<&'a UndoBlock>,
    /// The tool is declared to change nothing.
    pub read_only: bool,
}

/// A marked call: its record, when it may change something, and its mark.
#[derive(Debug)]
pub struct Prepared {
    /// The record in the journal. `None`: nothing to keep.
    pub seq: Option<u64>,
    /// The mark.
    pub mark: Mark,
}

/// What a write turned out to be.
#[derive(Debug, Clone)]
pub struct Written {
    /// The record's id, for undoing it.
    pub id: String,
    /// The mark, corrected by what was seen after the write.
    pub mark: Mark,
}

/// Mark `write` and keep what taking it back would need. Nothing is sent
/// but reads.
pub async fn before(journal: &Journal, door: &dyn Door, write: Write<'_>) -> Prepared {
    if write.read_only {
        return Prepared {
            seq: None,
            mark: Mark::new(Promise::NothingToUndo, "This only reads."),
        };
    }
    let mut draft = Draft::new(&write, door, journal.limits().max_item_bytes);
    let mark = draft.judge(journal).await;
    if mark.promise == Promise::NothingToUndo {
        return Prepared { seq: None, mark };
    }
    let mut record = draft.record;
    record.mark = mark.clone();
    if mark.promise == Promise::No {
        // Nothing would ever read it: keep no contents.
        record.before = None;
        record.watched = Vec::new();
        record.touched = BTreeMap::new();
        record.listed = None;
        record.args = Value::Null;
    }
    let seq = journal.add(record, door.now_ms());
    Prepared {
        seq: Some(seq),
        mark,
    }
}

struct Draft<'a> {
    write: &'a Write<'a>,
    door: &'a dyn Door,
    home: Home<'a>,
    record: Record,
    max_bytes: usize,
}

impl<'a> Draft<'a> {
    fn new(write: &'a Write<'a>, door: &'a dyn Door, max_bytes: usize) -> Self {
        let now = door.now_ms();
        Self {
            write,
            door,
            home: Home {
                server: write.server,
                tool: write.tool,
            },
            record: Record {
                id: String::new(),
                seq: 0,
                sent_ms: now,
                ended_ms: now,
                server: write.server.to_owned(),
                tool: write.tool.to_owned(),
                owner: write.owner.clone(),
                trace: write.trace.to_owned(),
                mark: Mark::no("not judged yet"),
                ended: Ended::Running,
                standing: Standing::Stands,
                rule: None,
                args: keep::kept(write.args, &|text| door.is_secret(text)),
                item: None,
                before: None,
                after: None,
                watched: Vec::new(),
                hidden: false,
                touched: BTreeMap::new(),
                listed: None,
                trouble: None,
                bytes: 0,
            },
            max_bytes,
        }
    }

    async fn judge(&mut self, journal: &Journal) -> Mark {
        let Some(block) = self.write.block else {
            return Mark::no("no way back is known for this tool");
        };
        if let Some(problem) = block.problems().first() {
            return Mark::no(format!(
                "the way back declared for this tool is not complete ({problem})"
            ));
        }
        let (rule, seen) = match self.pick(block).await {
            Ok(Some(found)) => found,
            Ok(None) => return Mark::no("no way back is known for this kind of call"),
            Err(why) => return Mark::no(why),
        };
        match rule.effect {
            Effect::Nothing => {
                let words = if rule.leaves.is_empty() {
                    "This changes nothing."
                } else {
                    &rule.leaves
                };
                return Mark::new(Promise::NothingToUndo, words);
            }
            Effect::Cannot => return Mark::no(&rule.leaves),
            Effect::Update | Effect::Create | Effect::Delete => {}
        }
        match self.prepare(&rule, seen).await {
            Ok(what) => {
                self.record.rule = Some(rule.clone());
                let key = proof_key(&self.record, &rule);
                if journal.evidence(&odd_key(&key)).1 >= ODD_LIMIT {
                    return Mark::no(
                        "this product stores what is sent in another form, so a change to it could not be told apart",
                    );
                }
                promise(&rule, &what, journal.evidence(&key))
            }
            Err(why) => Mark::no(why),
        }
    }

    /// The first rule whose `when` holds, and the item read to decide it.
    async fn pick(&self, block: &UndoBlock) -> Result<Option<(UndoRule, Option<Sight>)>, String> {
        let known = Known::new().with("args", self.write.args);
        for rule in &block.rules {
            let by_args = rule
                .when
                .iter()
                .filter(|(k, _)| *k != "before")
                .all(|(path, want)| {
                    let path = path.strip_prefix("args.").unwrap_or(path);
                    let got = value::at(self.write.args, path).unwrap_or(Value::Null);
                    match want {
                        Value::Array(any) => any.iter().any(|w| value::same(w, &got, false)),
                        one => value::same(one, &got, false),
                    }
                });
            if !by_args {
                continue;
            }
            let Some(want) = rule.when.get("before").and_then(Value::as_str) else {
                return Ok(Some((rule.clone(), None)));
            };
            let item = template::fill_map(&rule.item, &known).map_err(|m| m.to_string())?;
            let known = known.clone().with("item", &Value::Object(item));
            let sight = look::item(self.door, self.home, rule, &known).await;
            match &sight {
                Sight::Unknown(why) | Sight::Hidden(why) => {
                    return Err(format!("the item could not be read first: {why}"));
                }
                Sight::Here(_) if want == "present" => {
                    return Ok(Some((rule.clone(), Some(sight))));
                }
                Sight::Absent if want == "absent" => return Ok(Some((rule.clone(), Some(sight)))),
                _ => {}
            }
        }
        Ok(None)
    }

    /// Read and check everything the way back needs. The words say what it
    /// will do.
    async fn prepare(&mut self, rule: &UndoRule, seen: Option<Sight>) -> Result<String, String> {
        let known = Known::new().with("args", self.write.args);
        if rule.named_by_args() {
            let item = template::fill_map(&rule.item, &known).map_err(|m| m.to_string())?;
            if item.values().any(value::empty) {
                return Err("the call does not name an item".to_owned());
            }
            self.record.item = Some(item);
        }
        let item = self.record.item.clone().map_or(Value::Null, Value::Object);
        let known = known.with("item", &item);
        // Before the promise: who may not send the way back is not promised it.
        if let Some(undo) = &rule.undo {
            let call = crate::door::ToolCall {
                server: self.home.server.to_owned(),
                tool: undo
                    .tool
                    .clone()
                    .unwrap_or_else(|| self.home.tool.to_owned()),
                request: undo.request.clone(),
                arguments: template::fill_map(&undo.arguments, &known)
                    .map_or_else(|_| Value::Object(Map::new()), Value::Object),
            };
            self.door.may(&call)?;
        }
        match rule.effect {
            Effect::Create => self.prepare_create(rule, &known, seen).await,
            Effect::Update => {
                let before = self.read_first(rule, &known, seen).await?;
                self.prepare_update(rule, &known, &before)
            }
            Effect::Delete => {
                let before = self.read_first(rule, &known, seen).await?;
                self.prepare_delete(rule, &known, &before).await
            }
            Effect::Nothing | Effect::Cannot => Ok(String::new()),
        }
    }

    async fn read_first(
        &mut self,
        rule: &UndoRule,
        known: &Known,
        seen: Option<Sight>,
    ) -> Result<Value, String> {
        let sight = match seen {
            Some(sight) => sight,
            None => look::item(self.door, self.home, rule, known).await,
        };
        match sight {
            Sight::Here(before) if before.is_null() => {
                Err("the item's earlier state reads as nothing".to_owned())
            }
            Sight::Here(before) => {
                let kept = keep::kept(&before, &|text| self.door.is_secret(text));
                self.record.before = Some(kept.clone());
                Ok(kept)
            }
            Sight::Absent => {
                Err("the item is not there, so there is no earlier state to go back to".to_owned())
            }
            Sight::Unknown(why) | Sight::Hidden(why) => {
                Err(format!("the item's earlier state could not be read: {why}"))
            }
        }
    }

    fn prepare_update(
        &mut self,
        rule: &UndoRule,
        known: &Known,
        before: &Value,
    ) -> Result<String, String> {
        let args = self.write.args.as_object().cloned().unwrap_or_default();
        let uncovered: Vec<String> = args.keys().filter(|a| !covers(rule, a)).cloned().collect();
        if !uncovered.is_empty() {
            return Err(format!(
                "nothing says how to put {} back",
                look::listed(&uncovered)
            ));
        }
        let mut touched = BTreeMap::new();
        for (argument, spec) in &rule.changes {
            let sent = args.get(argument);
            if sent.is_none() && !rule.whole {
                continue;
            }
            let (path, default) = path_and_default(spec);
            let was = value::at(before, path);
            // A whole-item call may leave a field unnamed that this item does
            // not have.
            if sent.is_some() && was.is_none() && default.is_none() {
                return Err(format!(
                    "`{argument}` cannot be read back, so it could not be put back"
                ));
            }
            let was = was.unwrap_or(Value::Null);
            if was.is_null()
                && default.is_none()
                && sent.is_some_and(|sent| !value::empty(sent))
                && rule.cannot_empty.contains(argument)
            {
                return Err(format!(
                    "`{argument}` was empty, and nothing says it can be emptied again"
                ));
            }
            if keep::has_withheld(&was) {
                return Err(format!(
                    "`{argument}` held a secret, and secrets are not kept"
                ));
            }
            // A field of a whole-item call that was not given: left as it
            // was or emptied, which only the product knows. Seen afterwards.
            if let Some(sent) = sent {
                touched.insert(
                    argument.clone(),
                    Touched {
                        argument: Some(argument.clone()),
                        path: path.to_owned(),
                        default,
                        before: was,
                        sent: keep::kept(sent, &|text| self.door.is_secret(text)),
                    },
                );
            }
        }
        // A new name moves the item: the read would look under the old one.
        let item = self.record.item.clone().unwrap_or_default();
        if let Some((argument, _)) = touched.iter().find(|(_, t)| {
            let last = t.path.rsplit('.').next().unwrap_or("");
            t.before.is_string()
                && t.before != t.sent
                && item.values().any(|v| *v == t.before)
                && ["name", "title", "slug", "key", "path", "id", "login"]
                    .iter()
                    .any(|n| last.ends_with(n))
        }) {
            return Err(format!(
                "`{argument}` is what the item is called by, so it would no longer be found"
            ));
        }
        let seen = known.clone().with("before", before);
        for (path, sent) in template::fill_map(&rule.sets, &seen).map_err(|m| m.to_string())? {
            let was = value::at(before, &path).unwrap_or(Value::Null);
            touched.insert(
                path.clone(),
                Touched {
                    argument: None,
                    path,
                    default: None,
                    before: was,
                    sent,
                },
            );
        }
        if touched.is_empty() {
            return Err("the call names nothing to change".to_owned());
        }
        fillable(
            rule,
            &known.clone().with("before", before).with("now", before),
        )?;
        let fields: Vec<String> = touched.keys().cloned().collect();
        self.record.touched = touched;
        self.record.after = None;
        self.fits()?;
        Ok(format!("puts {} back as it was", look::listed(&fields)))
    }

    async fn prepare_create(
        &mut self,
        rule: &UndoRule,
        known: &Known,
        seen: Option<Sight>,
    ) -> Result<String, String> {
        if rule.named_by_args() {
            let sight = match seen {
                Some(sight) => sight,
                None => look::item(self.door, self.home, rule, known).await,
            };
            match sight {
                Sight::Absent => {}
                Sight::Here(_) => {
                    return Err(
                        "the item is there already, and this call would change it".to_owned()
                    );
                }
                Sight::Unknown(why) | Sight::Hidden(why) => {
                    return Err(format!("the item could not be looked for first: {why}"));
                }
            }
        }
        if let Some(find) = &rule.find {
            let listed = look::listing(self.door, self.home, find, known)
                .await
                .map_err(|why| format!("the items there before could not be listed: {why}"))?;
            self.record.listed = Some(listed.into_iter().map(|e| e.key).collect());
        }
        self.fits()?;
        Ok("removes what the call makes".to_owned())
    }

    async fn prepare_delete(
        &mut self,
        rule: &UndoRule,
        known: &Known,
        before: &Value,
    ) -> Result<String, String> {
        let needs = rule
            .undo
            .iter()
            .flat_map(|c| c.arguments.values())
            .flat_map(template::names);
        for path in needs {
            if let Some(path) = path.strip_prefix("before.")
                && value::at(before, path)
                    .as_ref()
                    .is_some_and(keep::has_withheld)
            {
                return Err(format!("`{path}` held a secret, and secrets are not kept"));
            }
        }
        fillable(
            rule,
            &known.clone().with("before", before).with("now", before),
        )?;
        let watched = look::inside(self.door, self.home, rule, known).await?;
        let inside = look::entries_inside(&watched);
        self.record.watched = Vec::new();
        self.fits()?;
        Ok(if inside == 0 {
            "makes the item again from what it held".to_owned()
        } else {
            format!(
                "makes the item again from what it held, without the {inside} entries inside it"
            )
        })
    }

    fn fits(&mut self) -> Result<(), String> {
        self.record.weigh();
        if self.record.bytes > self.max_bytes {
            return Err("the item's earlier state is too large to keep".to_owned());
        }
        Ok(())
    }
}

/// Whether the way back can be filled from what is known before the call.
fn fillable(rule: &UndoRule, known: &Known) -> Result<(), String> {
    let Some(undo) = &rule.undo else {
        return Err("the rule has no way back".to_owned());
    };
    template::fill_map(&undo.arguments, known)
        .map(|_| ())
        .map_err(|m| format!("the way back needs {m}"))
}

/// Whether an argument's effect is known: it names the item, is one of the
/// changes, or is declared harmless.
fn covers(rule: &UndoRule, argument: &str) -> bool {
    rule.changes.contains_key(argument)
        || rule.harmless.iter().any(|h| h == argument)
        || rule.item.values().flat_map(template::names).any(|name| {
            name.strip_prefix("args.")
                .is_some_and(|n| n.split(['.', '[']).next() == Some(argument))
        })
}

/// One way back for one kind of change: the tool, the rule's own text, and
/// for an update which fields and whether each was empty before.
pub(crate) fn proof_key(record: &Record, rule: &UndoRule) -> String {
    let fields: Vec<String> = record
        .touched
        .iter()
        .map(|(name, t)| format!("{name}{}", if value::empty(&t.before) { "?" } else { "" }))
        .collect();
    let rule = serde_json::to_value(rule).map_or_else(|_| String::new(), |v| value::canonical(&v));
    format!(
        "{}\n{}\n{rule}\n{}",
        record.server,
        record.tool,
        fields.join(",")
    )
}

/// Counts apart from the undo's own evidence.
pub(crate) fn odd_key(proof: &str) -> String {
    format!("odd\n{proof}")
}

/// Once may be another person's change at that instant; twice is the product.
const ODD_LIMIT: u32 = 2;

/// The promise a prepared rule may make.
fn promise(rule: &UndoRule, what: &str, (worked, failed): (u32, u32)) -> Mark {
    if failed > 0 {
        return Mark::no("an earlier undo of the same kind did not bring the state back");
    }
    let stays = if rule.leaves.is_empty() {
        String::new()
    } else {
        format!(" What stays: {}", sentence(&rule.leaves))
    };
    if rule.proven.is_none() && worked == 0 {
        return Mark::new(
            Promise::Unproven,
            format!(
                "May be undoable, but this way back has never been tried. An undo {what}.{stays}"
            ),
        );
    }
    match rule.restores {
        Restores::All if !what.contains("without the") => Mark::new(
            Promise::Yes,
            format!("Can be undone: an undo {what}.{stays}"),
        ),
        _ => Mark::new(
            Promise::Partly,
            format!("Can be undone in part: an undo {what}.{stays}"),
        ),
    }
}
