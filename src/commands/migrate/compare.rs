// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Asks the old gateway and this one the same questions, side by side.
//!
//! Both are asked what they offer to each person. A tool is called only when both gateways offer it to that person,
//! the old gateway's server marks it read-only (`annotations.readOnlyHint`), this gateway's does too, and it needs
//! no arguments; every other tool is counted as not called.

use std::collections::{BTreeMap, HashMap};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use gateway_migrate::names::matched;
use serde_json::{Value, json};

use super::Moving;
use crate::cli::migrate::MigrateArgs;
use crate::cli::output::OutputFormat;
use crate::commands::{CliExit, fail, verdict};
use crate::transport::{HttpTransport, Transport};

const PATIENCE: Duration = Duration::from_secs(30);
/// Tools called for each person at most.
const MOST_CALLS: usize = 50;

/// What came of asking as one person.
#[derive(Default, serde::Serialize)]
struct Answers {
    person: String,
    offered_by_both: usize,
    /// Offered here and not there: access nobody meant to give.
    only_here: Vec<String>,
    /// Offered there and not here.
    only_there: Vec<String>,
    called: usize,
    /// Tools both answered, and not alike.
    unlike: Vec<String>,
    /// Offered by both, and not called because nobody can be sure it only reads.
    not_called: usize,
}

impl Answers {
    /// Nobody gained, every answer is the same, and there was something to compare: a gateway that offers nothing at
    /// all where the old one did is not alike.
    fn alike(&self) -> bool {
        self.only_here.is_empty()
            && self.unlike.is_empty()
            && (self.offered_by_both > 0 || self.only_there.is_empty())
    }
}

struct Offer {
    name: String,
    /// Marked read-only and callable with no arguments.
    safe: bool,
}

fn offers(list: &Value) -> Vec<Offer> {
    list.get("tools")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|t| {
            let reads = t.pointer("/annotations/readOnlyHint") == Some(&Value::Bool(true))
                && t.pointer("/annotations/destructiveHint") != Some(&Value::Bool(true));
            let needs = ["/inputSchema/required", "/input_schema/required"]
                .iter()
                .any(|p| {
                    t.pointer(p)
                        .and_then(Value::as_array)
                        .is_some_and(|r| !r.is_empty())
                });
            Some(Offer {
                name: t.get("name")?.as_str()?.to_owned(),
                safe: reads && !needs,
            })
        })
        .collect()
}

struct Side {
    http: Arc<HttpTransport>,
}

impl Side {
    async fn open(url: &str, key: &str) -> Result<Self, String> {
        let mut headers = HashMap::new();
        if !key.is_empty() {
            headers.insert("Authorization".to_owned(), format!("Bearer {key}"));
        }
        let say = |e: crate::Error| format!("{url}: {e}");
        let http = HttpTransport::new(
            url,
            headers,
            PATIENCE,
            !url.trim_end_matches('/').ends_with("/sse"),
        )
        .map_err(say)?;
        http.initialize().await.map_err(say)?;
        Ok(Self { http })
    }

    async fn ask(&self, method: &str, params: Value) -> Result<Value, String> {
        let answer = self
            .http
            .request(method, Some(params))
            .await
            .map_err(|e| e.to_string())?;
        match (answer.result, answer.error) {
            (Some(result), _) => Ok(result),
            (None, Some(error)) => Err(error.message),
            (None, None) => Err("an empty answer".to_owned()),
        }
    }

    async fn everything(&self) -> Result<Vec<Offer>, String> {
        let mut out = Vec::new();
        let mut cursor: Option<String> = None;
        for _ in 0..200 {
            let params = cursor
                .take()
                .map_or_else(|| json!({}), |c| json!({ "cursor": c }));
            let page = self.ask("tools/list", params).await?;
            out.extend(offers(&page));
            match page.get("nextCursor").and_then(Value::as_str) {
                Some(next) => cursor = Some(next.to_owned()),
                None => break,
            }
        }
        Ok(out)
    }

    /// What this gateway offers of `server`; a server out of the caller's
    /// reach is answered as one that does not exist.
    async fn here(&self, server: &str) -> Vec<Offer> {
        let args = json!({ "name": "gateway_list_tools", "arguments": { "server": server } });
        let Ok(result) = self.ask("tools/call", args).await else {
            return Vec::new();
        };
        content(&result).map(|v| offers(&v)).unwrap_or_default()
    }
}

/// The structured part of a tool's answer, or its text as data.
fn content(result: &Value) -> Option<Value> {
    if let Some(v) = result.get("structuredContent") {
        return Some(v.clone());
    }
    serde_json::from_str(result.pointer("/content/0/text")?.as_str()?).ok()
}

/// The texts of an answer, whatever wraps them.
fn texts(result: &Value, out: &mut Vec<String>) {
    match result {
        Value::Object(map) => {
            if let Some(Value::String(text)) = map.get("text") {
                // This gateway hands a server's answer on inside its own.
                match serde_json::from_str::<Value>(text) {
                    Ok(inner) if inner.get("content").is_some() => texts(&inner["content"], out),
                    _ => out.push(text.clone()),
                }
            } else if let Some(content) = map.get("content") {
                texts(content, out);
            }
        }
        Value::Array(list) => list.iter().for_each(|v| texts(v, out)),
        _ => {}
    }
}

fn alike(old: &Value, new: &Value) -> bool {
    let (mut a, mut b) = (Vec::new(), Vec::new());
    texts(old, &mut a);
    texts(new, &mut b);
    a == b
}

/// `NAME=OLD` or `NAME=OLD,NEW`, each the name of a variable.
fn person(spec: &str) -> Result<(String, String, String), String> {
    let (name, vars) = spec
        .split_once('=')
        .ok_or("--as takes NAME=VARIABLE, where the variable holds that person's key")?;
    let (old, new) = vars.split_once(',').unwrap_or((vars, vars));
    let get = |var: &str| std::env::var(var).map_err(|_| format!("the variable {var} is not set"));
    Ok((name.to_owned(), get(old)?, get(new)?))
}

async fn ask_as(
    moving: &Moving,
    old_url: &str,
    new_url: &str,
    (name, old_key, new_key): (String, String, String),
) -> Result<Answers, String> {
    let old = Side::open(old_url, &old_key).await?;
    let new = Side::open(new_url, &new_key).await?;
    let there = old
        .everything()
        .await
        .map_err(|e| format!("{old_url}: {e}"))?;
    let mut here: Vec<(String, Vec<String>)> = Vec::new();
    let mut safe_here: BTreeMap<(String, String), bool> = BTreeMap::new();
    let mut new_names: BTreeMap<String, &String> = BTreeMap::new();
    for server in &moving.old.servers {
        let Some(new_name) = moving.plan.names.get(&server.id) else {
            continue;
        };
        let offers = new.here(new_name).await;
        for o in &offers {
            safe_here.insert((server.name.clone(), o.name.clone()), o.safe);
        }
        new_names.insert(server.name.clone(), new_name);
        here.push((
            server.name.clone(),
            offers.into_iter().map(|o| o.name).collect(),
        ));
    }
    let names: Vec<String> = there.iter().map(|o| o.name.clone()).collect();
    let m = matched(moving.old.product, &names, &here);
    let mut out = Answers {
        person: name,
        offered_by_both: m.both.len(),
        only_here: m.new_only.iter().map(|(s, t)| format!("{s}:{t}")).collect(),
        only_there: m.old_only,
        ..Answers::default()
    };
    for (shown, server, tool) in m.both {
        let safe = there.iter().any(|o| o.name == shown && o.safe)
            && safe_here.get(&(server.clone(), tool.clone())) == Some(&true);
        if !safe || out.called == MOST_CALLS {
            out.not_called += 1;
            continue;
        }
        out.called += 1;
        let a = old
            .ask("tools/call", json!({ "name": shown, "arguments": {} }))
            .await;
        let invoke = json!({ "server": new_names.get(&server), "tool": tool, "arguments": {} });
        let b = new
            .ask(
                "tools/call",
                json!({ "name": "gateway_invoke", "arguments": invoke }),
            )
            .await;
        if !matches!((&a, &b), (Ok(a), Ok(b)) if alike(a, b)) {
            out.unlike.push(format!("{server}:{tool}"));
        }
    }
    Ok(out)
}

/// Run `migrate --compare`.
pub(super) async fn run(args: &MigrateArgs, old_url: &str, moving: &Moving) -> ExitCode {
    if args.people.is_empty() {
        return fail(
            CliExit::Usage,
            "--compare needs someone to ask as",
            "Name a person and the variable that holds their key: --as NAME=VARIABLE",
        );
    }
    let mut all = Vec::new();
    for spec in &args.people {
        let answers = match person(spec) {
            Ok(who) => ask_as(moving, old_url, &args.with, who).await,
            Err(e) => Err(e),
        };
        match answers {
            Ok(a) => all.push(a),
            Err(e) => return fail(CliExit::LocalFailure, &e, "Nothing was changed."),
        }
    }
    let alike = all.iter().all(Answers::alike);
    match args.format {
        OutputFormat::Json => super::print_json(
            &json!({ "schema_version": "mcp-gateway.migrate-compare.v1", "alike": alike, "people": all }),
        ),
        OutputFormat::Table | OutputFormat::Plain => super::print_text(&words(&all)),
    }
    verdict(u8::from(!alike))
}

fn words(all: &[Answers]) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    for a in all {
        let _ = writeln!(
            out,
            "{}: {} tools offered by both; {} called on both, {} answered differently; {} not called, because they are not marked read-only or need arguments",
            a.person,
            a.offered_by_both,
            a.called,
            a.unlike.len(),
            a.not_called
        );
        for (title, list) in [
            ("offered here and not by the old gateway", &a.only_here),
            ("offered by the old gateway and not here", &a.only_there),
            ("answered differently", &a.unlike),
        ] {
            if !list.is_empty() {
                let _ = writeln!(out, "  {title}: {}", list.join(", "));
            }
        }
    }
    out
}

#[cfg(test)]
#[path = "compare_tests.rs"]
mod tests;
