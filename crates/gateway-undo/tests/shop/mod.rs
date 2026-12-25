// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A small made-up product with awkward habits, and a door to it.
//!
//! For finding bugs. Nothing measured here is a result about a real product.

#![allow(dead_code)] // each test file uses its own part

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use gateway_undo::{
    Asker, Door, Journal, Later, Limits, Owner, Purpose, Reply, ToolCall, UndoBlock, Write,
};
use serde_json::{Map, Value, json};

/// Runs a future whose every step is ready at once.
pub fn run<T>(future: impl Future<Output = T>) -> T {
    let mut future = std::pin::pin!(future);
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("the fake door never waits"),
    }
}

/// What goes wrong with the next write.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fault {
    /// Nothing.
    None,
    /// It acts and the answer is lost.
    LostAfter,
    /// It never arrives, and no answer comes.
    LostBefore,
    /// No answer comes, and it acts some seconds later.
    Late,
    /// It acts and answers that it failed.
    ErrorAfter,
    /// It answers that it worked and does nothing.
    Lie,
    /// Between the write and anybody's next look, a person edits the item.
    PersonRightAfter,
}

/// The product.
#[derive(Default)]
pub struct Shop {
    pub items: BTreeMap<i64, Map<String, Value>>,
    pub notes: BTreeMap<i64, (i64, String)>,
    next: i64,
    pub now_ms: u64,
    pub fault: Option<Fault>,
    late: Vec<(u64, ToolCall)>,
    pub landed_ms: u64,
    /// Fields an edit takes and drops without a word.
    pub deaf: Vec<&'static str>,
    /// Fields an edit empties when it is not given them.
    pub empties: Vec<&'static str>,
    /// Writes are answered `204 No Content`, as the gateway shows it.
    pub quiet: bool,
    pub forbidden: Vec<&'static str>,
    pub sent: Vec<String>,
}

impl Shop {
    pub fn stamp(&self) -> Value {
        // 2026-12-25 plus the clock.
        let s = self.now_ms / 1000;
        json!(format!(
            "2026-12-25T{:02}:{:02}:{:02}Z",
            s / 3600 % 24,
            s / 60 % 60,
            s % 60
        ))
    }

    pub fn make(&mut self, fields: &Value) -> i64 {
        self.next += 1;
        let id = self.next;
        let mut item = json!({
            "id": id, "title": "", "body": null, "labels": [], "state": "open", "closed_at": null,
            "created_at": self.stamp(), "updated_at": self.stamp()
        })
        .as_object()
        .cloned()
        .unwrap();
        for (k, v) in fields.as_object().unwrap() {
            if k != "id" && k != "created_at" && item.contains_key(k) {
                item.insert(k.clone(), v.clone());
            }
        }
        self.items.insert(id, item);
        id
    }

    pub fn set(&mut self, id: i64, fields: &Value) -> bool {
        let stamp = self.stamp();
        let deaf = self.deaf.clone();
        let Some(item) = self.items.get_mut(&id) else {
            return false;
        };
        for (k, v) in fields.as_object().unwrap() {
            if k != "id" && item.contains_key(k) && !deaf.contains(&k.as_str()) {
                item.insert(k.clone(), v.clone());
            }
        }
        for field in self.empties.iter().filter(|f| fields.get(**f).is_none()) {
            item.insert((*field).to_owned(), Value::Null);
        }
        let closed = item["state"] == "closed";
        if closed && item["closed_at"].is_null() {
            item.insert("closed_at".into(), stamp.clone());
        } else if !closed {
            item.insert("closed_at".into(), Value::Null);
        }
        item.insert("updated_at".into(), stamp);
        true
    }

    fn act(&mut self, call: &ToolCall) -> Result<Value, String> {
        let args = &call.arguments;
        let id = args.get("id").and_then(Value::as_i64).unwrap_or(-1);
        let missing = || format!("404: item {id} not found");
        match call.tool.as_str() {
            "get" => self
                .items
                .get(&id)
                .map(|i| Value::Object(i.clone()))
                .ok_or_else(missing),
            "list" => Ok(self
                .items
                .values()
                .rev()
                .map(|i| Value::Object(i.clone()))
                .collect()),
            "create" => {
                let id = self.make(args);
                Ok(Value::Object(self.items[&id].clone()))
            }
            "edit" => self
                .set(id, args)
                .then(|| Value::Object(self.items[&id].clone()))
                .ok_or_else(missing),
            "delete" => {
                self.notes.retain(|_, (of, _)| *of != id);
                self.items
                    .remove(&id)
                    .map(|_| json!("deleted"))
                    .ok_or_else(missing)
            }
            "notes" => Ok(self
                .notes
                .iter()
                .filter(|(_, (of, _))| *of == id)
                .map(|(n, (_, text))| json!({"id": n, "text": text}))
                .collect()),
            "add_note" => {
                if !self.items.contains_key(&id) {
                    return Err(missing());
                }
                self.next += 1;
                self.notes.insert(
                    self.next,
                    (id, args["text"].as_str().unwrap_or("").to_owned()),
                );
                self.set(id, &json!({}));
                Ok(json!({"note_id": self.next, "created_at": self.stamp()}))
            }
            "get_note" => {
                let n = args["note_id"].as_i64().unwrap_or(-1);
                self.notes
                    .get(&n)
                    .map(|(of, text)| json!({"note_id": n, "of": of, "text": text}))
                    .ok_or_else(|| "404 note not found".to_owned())
            }
            "delete_note" => {
                let n = args["note_id"].as_i64().unwrap_or(-1);
                let (of, _) = self.notes.remove(&n).ok_or("404 note not found")?;
                self.set(of, &json!({}));
                Ok(Value::Null)
            }
            other => Err(format!("unknown tool {other}")),
        }
    }

    /// The items a call yet to land will touch.
    pub fn landing(&self) -> Vec<i64> {
        self.late
            .iter()
            .filter_map(|(_, call)| call.arguments.get("id").and_then(Value::as_i64))
            .collect()
    }

    fn land_late(&mut self) {
        let now = self.now_ms;
        let (due, rest) = std::mem::take(&mut self.late)
            .into_iter()
            .partition(|(at, _)| *at <= now);
        self.late = rest;
        for (at, call) in due {
            // Stamped when it lands, not when somebody next looks.
            self.now_ms = at;
            let _ = self.act(&call);
            self.landed_ms = at;
        }
        self.now_ms = now;
    }

    /// The state a person sees: contents by title, no ids, no times.
    pub fn view(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .items
            .iter()
            .map(|(id, i)| {
                let mut notes: Vec<&str> = self
                    .notes
                    .values()
                    .filter(|(of, _)| of == id)
                    .map(|(_, t)| t.as_str())
                    .collect();
                notes.sort_unstable();
                format!(
                    "{}|{}|{}|{}|{}|{notes:?}",
                    i["title"],
                    i["body"],
                    i["labels"],
                    i["state"],
                    i["closed_at"].is_null()
                )
            })
            .collect();
        out.sort();
        out
    }
}

/// A door to the shop.
pub struct ShopDoor(pub Mutex<Shop>);

impl ShopDoor {
    pub fn new() -> Self {
        Self(Mutex::new(Shop {
            now_ms: 36_000_000,
            ..Shop::default()
        }))
    }

    pub fn shop<R>(&self, f: impl FnOnce(&mut Shop) -> R) -> R {
        f(&mut self.0.lock().unwrap())
    }

    pub fn tick(&self, ms: u64) {
        self.shop(|s| {
            s.now_ms += ms;
            s.land_late();
        });
    }

    pub fn send(&self, call: &ToolCall) -> Reply {
        self.tick(7);
        self.shop(|s| {
            s.sent.push(call.tool.clone());
            let reads = matches!(call.tool.as_str(), "get" | "list" | "notes" | "get_note");
            let fault = if reads {
                Fault::None
            } else {
                s.fault.take().unwrap_or(Fault::None)
            };
            let answer = |r: Result<Value, String>| match r {
                Ok(v) => {
                    Reply::Answer(json!({"content": [{"type": "text", "text": v.to_string()}]}))
                }
                Err(message) => Reply::Error {
                    message,
                    status: None,
                },
            };
            match fault {
                Fault::None => {
                    let quiet =
                        s.quiet && ["create", "edit", "delete"].contains(&call.tool.as_str());
                    answer(
                        s.act(call)
                            .map(|said| if quiet { json!({"status": 204}) } else { said }),
                    )
                }
                Fault::LostAfter => {
                    let _ = s.act(call);
                    Reply::Lost("timed out".into())
                }
                Fault::LostBefore => Reply::Lost("timed out".into()),
                Fault::Late => {
                    s.late.push((s.now_ms + 4_000, call.clone()));
                    Reply::Lost("timed out".into())
                }
                Fault::ErrorAfter => {
                    let _ = s.act(call);
                    Reply::Error {
                        message: "validation failed after saving".into(),
                        status: Some(422),
                    }
                }
                Fault::Lie => answer(Ok(json!({"id": call.arguments.get("id"), "ok": true}))),
                Fault::PersonRightAfter => {
                    let out = s.act(call);
                    if let Some(id) = call.arguments.get("id").and_then(Value::as_i64) {
                        s.set(id, &json!({"title": "a person was here"}));
                    }
                    answer(out)
                }
            }
        })
    }
}

impl Door for ShopDoor {
    fn call(&self, call: ToolCall, _purpose: Purpose) -> Later<'_, Reply> {
        let reply = if self.shop(|s| s.forbidden.contains(&call.tool.as_str())) {
            Reply::NotSent("you may not call this tool".into())
        } else {
            self.send(&call)
        };
        Box::pin(std::future::ready(reply))
    }

    fn may(&self, call: &ToolCall) -> Result<(), String> {
        if self.shop(|s| s.forbidden.contains(&call.tool.as_str())) {
            Err(format!("you may not call `{}`", call.tool))
        } else {
            Ok(())
        }
    }

    fn wait(&self, time: Duration) -> Later<'_, ()> {
        self.tick(u64::try_from(time.as_millis()).unwrap());
        Box::pin(std::future::ready(()))
    }

    fn now_ms(&self) -> u64 {
        // The shop's day starts where its stamps do.
        1_798_156_800_000 + self.shop(|s| s.now_ms)
    }
}

/// The shop's ways back, as an operator would declare them.
pub fn blocks() -> BTreeMap<&'static str, UndoBlock> {
    let id = json!({"id": "{item.id}"});
    let read = json!({"tool": "get", "arguments": id});
    let find = json!({
        "list": {"tool": "list"}, "whole": true, "item": {"id": "{found.id}"},
        "match": {"title": "{args.title}"}
    });
    let block = |rule: Value| -> UndoBlock {
        let block: UndoBlock = serde_json::from_value(json!({"rules": [rule]})).unwrap();
        assert_eq!(block.problems(), Vec::<String>::new());
        block
    };
    BTreeMap::from([
        (
            "edit",
            block(json!({
                "effect": "update", "proven": "test", "item": {"id": "{args.id}"}, "read": read,
                "changes": {"title": "title", "body": "body", "labels": "labels", "state": "state"},
                "undo": {"tool": "edit", "arguments": id}
            })),
        ),
        (
            "create",
            block(json!({
                "effect": "create", "proven": "test", "item": {"id": "{result.id}"}, "read": read,
                "watch": [{"tool": "notes", "arguments": id}],
                "undo": {"tool": "delete", "arguments": id}, "find": find
            })),
        ),
        (
            "delete",
            block(json!({
                "effect": "delete", "proven": "test", "restores": "partly", "leaves": "a new id; its notes are lost",
                "item": {"id": "{args.id}"}, "read": read, "watch": [{"tool": "notes", "arguments": id}],
                // The old id and birth go along, as derived ways back send
                // them; the shop gives the new item its own.
                "undo": {"tool": "create", "arguments": {"id": "{before.id}", "title": "{before.title}", "body": "{before.body}",
                         "labels": "{before.labels}", "state": "{before.state}",
                         "created_at": "{before.created_at}"}},
                "recreated": {"id": "{result.id}"},
                "find": {"list": {"tool": "list"}, "whole": true, "item": {"id": "{found.id}"},
                         "match": {"title": "{before.title}"}},
                "ignore": ["closed_at"]
            })),
        ),
        (
            "add_note",
            block(json!({
                "effect": "create", "proven": "test", "made_at": "created_at", "always_new": true,
                "item": {"note_id": "{result.note_id}"},
                "read": {"tool": "get_note", "arguments": {"note_id": "{item.note_id}"}},
                "undo": {"tool": "delete_note", "arguments": {"note_id": "{item.note_id}"}}
            })),
        ),
    ])
}

pub fn owner(session: &str) -> Owner {
    Owner {
        principal: "p1".into(),
        name: "agent-a".into(),
        agent: None,
        session: Some(session.into()),
        personal: false,
    }
}

pub fn asker() -> Asker {
    Asker {
        principal: "p1".into(),
        admin: false,
    }
}

pub fn journal() -> Journal {
    Journal::new(Limits::default(), "t")
}

/// The agent makes one call through the gateway.
pub fn agent(
    journal: &Journal,
    door: &ShopDoor,
    blocks: &BTreeMap<&'static str, UndoBlock>,
    tool: &str,
    args: &Value,
    fault: Fault,
) -> (gateway_undo::Mark, Reply, Option<gateway_undo::Written>) {
    let write = Write {
        server: "shop",
        tool,
        args,
        owner: owner("s1"),
        trace: "trace",
        block: blocks.get(tool),
        read_only: false,
    };
    let prepared = run(gateway_undo::before(journal, door, write));
    let mark = prepared.mark.clone();
    door.shop(|s| s.fault = Some(fault));
    let reply = door.send(&ToolCall {
        server: "shop".into(),
        tool: tool.to_owned(),
        request: None,
        arguments: args.clone(),
    });
    door.shop(|s| s.fault = None);
    let written = run(gateway_undo::after(journal, door, prepared, &reply));
    (mark, reply, written)
}
