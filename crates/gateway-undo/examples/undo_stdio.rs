// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The planner as a line-by-line program, so that a test script can stand in
//! for the gateway and drive it against a real product.
//!
//! One JSON object per line in, one out. Commands: `spec` (derive rules from
//! an `OpenAPI` file), `rules` (set one tool's rules), `before`, `after`,
//! `undo`. While a command runs, the program asks for calls and waits:
//! `{"call": {...}}` is answered with `{"answer"|"error"|"lost"|"not_sent"}`,
//! and `{"wait": ms}` with anything. A `done` line ends the command.

use std::collections::BTreeMap;
use std::future::Future;
use std::io::{BufRead, Write as _};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use gateway_undo::{
    Asker, Door, Journal, Later, Limits, Options, Owner, Prepared, Purpose, Reply, Selection,
    ToolCall, UndoBlock, Write, after, before, openapi, undo,
};
use serde_json::{Value, json};

fn say(value: &Value) {
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{value}");
    let _ = out.flush();
}

fn hear() -> Option<Value> {
    let mut line = String::new();
    match std::io::stdin().lock().read_line(&mut line) {
        Ok(n) if n > 0 => serde_json::from_str(&line).ok(),
        _ => None,
    }
}

fn reply(value: &Value) -> Reply {
    if let Some(answer) = value.get("answer") {
        return Reply::Answer(answer.clone());
    }
    let text = |key: &str| value.get(key).and_then(Value::as_str).map(str::to_owned);
    if let Some(message) = text("error") {
        let status = value.get("status").and_then(Value::as_u64);
        return Reply::Error {
            message,
            status: status.and_then(|s| u16::try_from(s).ok()),
        };
    }
    text("not_sent").map_or_else(
        || Reply::Lost(text("lost").unwrap_or_default()),
        Reply::NotSent,
    )
}

struct Script;

impl Door for Script {
    fn call(&self, call: ToolCall, purpose: Purpose) -> Later<'_, Reply> {
        say(
            &json!({"call": {"tool": call.tool, "request": call.request, "arguments": call.arguments,
            "undo": purpose == Purpose::Undo}}),
        );
        let heard = hear().map_or_else(|| Reply::Lost("the script ended".into()), |v| reply(&v));
        Box::pin(std::future::ready(heard))
    }

    fn may(&self, _: &ToolCall) -> Result<(), String> {
        Ok(())
    }

    fn wait(&self, time: Duration) -> Later<'_, ()> {
        if !time.is_zero() {
            say(&json!({"wait": u64::try_from(time.as_millis()).unwrap_or(0)}));
            let _ = hear();
        }
        Box::pin(std::future::ready(()))
    }

    #[allow(clippy::disallowed_methods)] // a test tool, on the real clock
    fn now_ms(&self) -> u64 {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        u64::try_from(now.as_millis()).unwrap_or(0)
    }
}

fn run<T>(future: impl Future<Output = T>) -> Option<T> {
    let mut future = std::pin::pin!(future);
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(value) => Some(value),
        Poll::Pending => None,
    }
}

fn text(command: &Value, key: &str) -> String {
    command
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

fn main() {
    let journal = Journal::new(
        Limits {
            max_records: 100_000,
            ..Limits::default()
        },
        "x",
    );
    let mut blocks: BTreeMap<String, UndoBlock> = BTreeMap::new();
    let mut sent: BTreeMap<u64, Prepared> = BTreeMap::new();
    let mut count = 0_u64;
    let asker = Asker {
        principal: "p".into(),
        admin: false,
    };
    while let Some(command) = hear() {
        let done = match text(&command, "cmd").as_str() {
            "spec" => {
                let read = std::fs::read_to_string(text(&command, "path")).unwrap_or_default();
                let spec: Value = serde_json::from_str(&read).unwrap_or_default();
                for p in openapi::propose(&spec, &|m, p| Some(format!("{m} {p}"))) {
                    blocks.insert(format!("{} {}", p.method, p.path), p.block);
                }
                json!({"tools": blocks.len()})
            }
            "rules" => match serde_json::from_value::<UndoBlock>(command["block"].clone()) {
                Ok(block) => {
                    let problems = block.problems();
                    blocks.insert(text(&command, "tool"), block);
                    json!({"problems": problems})
                }
                Err(e) => json!({"problems": [e.to_string()]}),
            },
            "before" => {
                let tool = text(&command, "tool");
                let write = Write {
                    server: "product",
                    tool: &tool,
                    args: &command["arguments"],
                    owner: Owner {
                        principal: "p".into(),
                        name: "agent".into(),
                        agent: None,
                        session: Some(text(&command, "session")),
                        personal: false,
                    },
                    trace: "",
                    block: blocks.get(&tool),
                    read_only: false,
                };
                let Some(prepared) = run(before(&journal, &Script, write)) else {
                    return;
                };
                count += 1;
                let key = count;
                let mark = serde_json::to_value(&prepared.mark).unwrap_or_default();
                sent.insert(key, prepared);
                json!({"n": key, "mark": mark})
            }
            "after" => {
                let Some(prepared) = command["n"].as_u64().and_then(|n| sent.remove(&n)) else {
                    say(&json!({"done": {"error": "no such call"}}));
                    continue;
                };
                let answer = reply(&command["reply"]);
                let Some(written) = run(after(&journal, &Script, prepared, &answer)) else {
                    return;
                };
                written.map_or(json!({}), |w| json!({"id": w.id, "mark": w.mark}))
            }
            "undo" => {
                let selection = match command.get("call").and_then(Value::as_str) {
                    Some(id) => Selection::Call(id.to_owned()),
                    None => Selection::Session(text(&command, "session")),
                };
                let on = |key: &str| command.get(key) == Some(&json!(true));
                let options = Options {
                    dry_run: on("dry_run"),
                    try_unproven: on("try_unproven"),
                    leave_rest: on("leave_rest"),
                };
                let Some(report) = run(undo(&journal, &Script, &selection, &asker, options)) else {
                    return;
                };
                serde_json::to_value(&report).unwrap_or_default()
            }
            other => json!({"error": format!("unknown command `{other}`")}),
        };
        say(&json!({"done": done}));
    }
}
