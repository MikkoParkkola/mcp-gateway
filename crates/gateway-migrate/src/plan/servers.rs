// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The servers of the old gateway as entries under `backends:`.

use serde_json::{Map, Value, json};

use super::{Work, put, tidy};
use crate::compile::{both_lists, callable};
use crate::dest::{BUILT_IN_DENIES, strings};
use crate::expr::{Expr, Point, Truth};
use crate::model::{Fate, Server, Transport};
use crate::values::{Piece, Template};

/// Headers whose value is never a secret.
const OPEN_HEADERS: &[&str] = &[
    "accept",
    "accept-language",
    "content-type",
    "user-agent",
    "mcp-protocol-version",
];

/// What an entry is made of, and why it must be off for now.
struct Entry {
    body: Map<String, Value>,
    /// Variables it needs that are not set.
    unset: bool,
}

/// Whether the gateway would refuse to start with `body` switched on: a
/// credential over `http://` to a host off this machine
/// (`reject_cleartext_credentials` in `src/config/validation.rs`).
fn clear_wire(body: &Map<String, Value>) -> bool {
    let Some(rest) = body
        .get("url")
        .and_then(Value::as_str)
        .and_then(|u| u.strip_prefix("http://"))
    else {
        return false;
    };
    let host = rest.split(['/', '?']).next().unwrap_or_default();
    let here = ["localhost", "127.", "[::1]"]
        .iter()
        .any(|h| host.starts_with(h));
    !here && (body.contains_key("headers") || body.contains_key("oauth") || rest.contains('?'))
}

impl Work<'_> {
    pub(super) fn servers(&mut self) {
        let old = self.old;
        for server in &old.servers {
            self.server(server);
        }
        for ((id, tool), price) in &old.prices {
            if self.names.contains_key(id) {
                put(
                    &mut self.delta,
                    &["cost_governance", "tool_costs", tool],
                    &json!(price),
                );
            }
        }
    }

    fn server(&mut self, server: &Server) {
        let label = format!("server {:?} ({})", server.name, server.at);
        let wanted = tidy(&server.name);
        let Some(mut entry) = self.entry(server, &wanted, &label) else {
            return;
        };
        let name = self.free_name(&wanted, &entry.body, &label);
        self.names.insert(server.id.clone(), name.clone());
        let there = self.dest.backend(&name).is_some();
        self.rules(server, &name, &label, &mut entry, there);
        if there {
            self.switch_on(&name, &entry.body);
            return;
        }
        put(
            &mut self.delta,
            &["backends", &name],
            &Value::Object(entry.body),
        );
    }

    /// An earlier run wrote this server and left it off for want of a
    /// variable; now nothing is missing and nobody has touched it since.
    fn switch_on(&mut self, name: &str, body: &Map<String, Value>) {
        let Some(Value::Object(there)) = self.dest.backend(name) else {
            return;
        };
        let mut waiting = body.clone();
        waiting.insert("enabled".into(), json!(false));
        if !body.contains_key("enabled") && *there == waiting {
            put(
                &mut self.delta,
                &["backends", name, "enabled"],
                &json!(true),
            );
        }
    }

    /// The entry for `server` without its rules; `None` when it cannot be
    /// written at all.
    fn entry(&mut self, server: &Server, name: &str, label: &str) -> Option<Entry> {
        let mut body = Map::new();
        let mut unset = false;
        if !server.description.trim().is_empty() {
            let line: String = server
                .description
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            body.insert(
                "description".into(),
                json!(
                    crate::values::masked(&line)
                        .chars()
                        .take(200)
                        .collect::<String>()
                ),
            );
        }
        let mut env = server.env.clone();
        match &server.transport {
            Transport::Stdio { argv, cwd } => {
                let command = self.command(argv, &mut env, name, server);
                body.insert("command".into(), json!(command));
                if let Some(cwd) = cwd {
                    body.insert("cwd".into(), json!(cwd));
                }
            }
            Transport::Http { url, streamable } => {
                let Some(url) = self.url(url) else {
                    self.note(
                        Fate::NotCarried,
                        label,
                        "its address holds a secret or an unset variable, and an address here is written as it is",
                        "set the variable and run the move again, or add the server by hand with the secret in a header",
                    );
                    return None;
                };
                body.insert("url".into(), json!(url));
                if let Some(streamable) = streamable {
                    body.insert("streamable_http".into(), json!(streamable));
                }
            }
        }
        for (field, map, headers) in [("env", &env, false), ("headers", &server.headers, true)] {
            let mut out = Map::new();
            for (key, value) in map {
                let value = if headers && !OPEN_HEADERS.contains(&key.to_ascii_lowercase().as_str())
                {
                    hidden(value)
                } else {
                    value.clone()
                };
                let at = format!("{}, {field} {key}", server.at);
                let (text, set) = self.refer.text(name, key, &value, &at, headers);
                unset |= !set;
                out.insert(key.clone(), json!(text));
            }
            if !out.is_empty() {
                body.insert(field.into(), Value::Object(out));
            }
        }
        if let Some(secs) = server.timeout_secs.filter(|s| *s > 0) {
            body.insert("timeout".into(), json!(format!("{secs}s")));
        }
        if let Some(oauth) = &server.oauth {
            let mut out = Map::from_iter([("enabled".to_owned(), json!(true))]);
            if !oauth.scopes.is_empty() {
                out.insert("scopes".into(), json!(oauth.scopes));
            }
            for (key, value) in [
                ("client_id", &oauth.client_id),
                ("client_secret", &oauth.client_secret),
            ] {
                let Some(value) = value else { continue };
                let at = format!("{}, oauth {key}", server.at);
                let (text, set) = self.refer.text(name, key, value, &at, false);
                unset |= !set;
                out.insert(key.into(), json!(text));
            }
            body.insert("oauth".into(), Value::Object(out));
        }
        Some(Entry { body, unset })
    }

    /// An address with its variables filled in; `None` when one is not set or
    /// the result could carry a secret.
    fn url(&self, url: &Template) -> Option<String> {
        let mut out = String::new();
        for piece in &url.0 {
            match piece {
                Piece::Text(t) => out.push_str(t),
                Piece::Var(v) => out.push_str(&(self.given.env)(v)?.harmless_in_url()?),
                Piece::Hidden(_) => return None,
            }
        }
        crate::values::harmless_url(&out).then_some(out)
    }

    /// The command line. A variable or secret in it is passed through the
    /// environment, so no process list or file shows it.
    fn command(
        &mut self,
        argv: &[Template],
        env: &mut std::collections::BTreeMap<String, Template>,
        name: &str,
        server: &Server,
    ) -> String {
        let plain: Option<Vec<String>> = argv.iter().map(Template::plain).collect();
        if let Some(words) = plain {
            return words.iter().map(|w| quote(w)).collect::<Vec<_>>().join(" ");
        }
        let mut script = String::from("exec");
        for (i, word) in argv.iter().enumerate() {
            script.push(' ');
            for piece in &word.0 {
                match piece {
                    Piece::Text(t) => script.push_str(&quote(t)),
                    Piece::Var(v) => {
                        env.entry(v.clone())
                            .or_insert_with(|| Template::var(v.clone()));
                        script.extend(["\"$", v, "\""]);
                    }
                    Piece::Hidden(s) => {
                        let at = format!("{}, argument {i}", server.at);
                        let (var, _) = self.refer.hide(name, &format!("arg_{i}"), s, &at);
                        env.insert(var.clone(), Template::var(var.clone()));
                        script.extend(["\"$", &var, "\""]);
                    }
                }
            }
        }
        format!("sh -c {}", quote(&script))
    }

    /// A name no other server has, or the name under which this very server
    /// is already there.
    fn free_name(&mut self, wanted: &str, body: &Map<String, Value>, label: &str) -> String {
        let same = |there: &Value| {
            ["command", "url", "http_url"].iter().any(|k| {
                there
                    .get(*k)
                    .is_some_and(|v| body.get("command").or_else(|| body.get("url")) == Some(v))
            })
        };
        let mut name = wanted.to_owned();
        let mut n = 2;
        loop {
            let mine =
                self.names.values().any(|x| *x == name) || self.dest.capabilities_name() == name;
            let free =
                !mine && !self.dest.promised(&name) && self.dest.backend(&name).is_none_or(same);
            if free {
                break;
            }
            name = format!("{wanted}-{n}");
            n += 1;
        }
        if name != wanted {
            self.note(
                Fate::Changed,
                label,
                &format!("the name {wanted:?} is already used here, by a server or in a rule, so this one is {name:?}"),
                "nothing, or rename it under backends: and in the rules that name it",
            );
        }
        name
    }

    /// The rule every caller of the server is held to, and whether it is on.
    fn rules(&mut self, server: &Server, name: &str, label: &str, entry: &mut Entry, there: bool) {
        // With nobody to give keys to, the rule of the open door belongs to
        // the server itself.
        let rule = if self.old.people.is_empty() {
            let open = self
                .old
                .open
                .get(&server.id)
                .cloned()
                .unwrap_or(Expr::Never);
            Expr::all([server.rule.clone(), open])
        } else {
            server.rule.clone()
        };
        let lists = both_lists(&rule, &server.tools);
        let mut off: Vec<String> = server.keep_off.clone();
        if lists.is_nothing() {
            // Switched off, and shut besides: whoever switches it on must
            // first say which tools are meant.
            let shut = format!("{name}:*");
            self.note(
                Fate::NeedsYou,
                label,
                "written, but switched off: no tool of it is allowed by a rule that can be written here",
                &format!("list its tools under backends.{name}.allowed_tools, take {shut:?} out of security.tool_policy.deny, and set backends.{name}.enabled: true"),
            );
            if !there {
                put(
                    &mut self.delta,
                    &["security", "tool_policy", "deny"],
                    &json!([shut]),
                );
            }
        } else if let Some(allow) = &lists.allow {
            entry.body.insert("allowed_tools".into(), json!(allow));
        }
        if !lists.is_nothing() && !there {
            for tool in &lists.deny {
                put(
                    &mut self.delta,
                    &["security", "tool_policy", "deny"],
                    &json!([format!("{name}:{tool}")]),
                );
            }
            self.lift_built_in(server, name, &rule);
        }
        if clear_wire(&entry.body) {
            off.push("it would carry a credential over http:// to another machine, where anyone on the way can read it; use an https:// address, or accept that with allow_cleartext_credentials: true".to_owned());
        }
        for why in &off {
            self.note(
                Fate::NeedsYou,
                label,
                &format!("written, but switched off: {why}"),
                &format!("when you accept this, set backends.{name}.enabled: true"),
            );
        }
        if entry.unset {
            self.note(
                Fate::NeedsYou,
                label,
                "written, but switched off: a variable it needs is not set",
                "set the variables listed below and run the move again, or set enabled: true yourself",
            );
        }
        if !server.enabled {
            self.note(
                Fate::Changed,
                label,
                "it was switched off in the old gateway, and stays so",
                &format!("nothing, or set backends.{name}.enabled: true"),
            );
        }
        if entry.unset || !off.is_empty() || !server.enabled || lists.is_nothing() {
            entry.body.insert("enabled".into(), json!(false));
        }
        self.cannot_call(server, &rule, label);
    }

    /// Tools with a name the built-in policy refuses, which the old rules
    /// named one by one: keep them allowed, for this server alone.
    fn lift_built_in(&mut self, server: &Server, name: &str, rule: &Expr) {
        let policy_denies = self.dest.policy_list("deny");
        for tool in BUILT_IN_DENIES {
            let point = Point::Name((*tool).to_owned());
            let mut callers = self
                .old
                .people
                .iter()
                .filter_map(|p| p.access.get(&server.id));
            let someone = callers.any(|e| e.at(&point) != Truth::No)
                || self
                    .old
                    .open
                    .get(&server.id)
                    .is_some_and(|e| e.at(&point) != Truth::No);
            let named = matches!(rule, Expr::Exact(n) if n == tool)
                || matches!(rule, Expr::Any(items) if items.contains(&Expr::Exact((*tool).to_owned())))
                || (server.tools.contains(*tool) && rule.at(&point) == Truth::Yes);
            if !(named && someone)
                || policy_denies
                    .iter()
                    .any(|d| d.trim_end_matches('*') == *tool)
            {
                continue;
            }
            put(
                &mut self.delta,
                &["security", "tool_policy", "allow"],
                &json!([format!("{name}:{tool}")]),
            );
            self.note(
                Fate::Changed,
                &format!("tool {tool:?} of {name}"),
                "tools with this name are refused here unless named; the old gateway allowed it, so it is named",
                &format!("to refuse it, remove \"{name}:{tool}\" from security.tool_policy.allow"),
            );
        }
    }

    fn cannot_call(&mut self, server: &Server, rule: &Expr, label: &str) {
        let odd: Vec<&String> = server
            .tools
            .iter()
            .filter(|t| !callable(t) && rule.at(&Point::Name((*t).clone())) == Truth::Yes)
            .collect();
        if !odd.is_empty() {
            self.note(
                Fate::Stricter,
                label,
                &format!("mcp-gateway calls only tools named with letters, digits, _ and -, so {odd:?} cannot be called"),
                "rename the tools on the server",
            );
        }
    }
}

impl<'a> crate::dest::Dest<'a> {
    /// A list of `security.tool_policy`.
    pub(super) fn policy_list(self, key: &str) -> Vec<&'a str> {
        self.pointer("/security/tool_policy")
            .and_then(|p| strings(p.get(key)))
            .unwrap_or_default()
    }
}

/// `value` with its text taken for a secret, scheme words aside.
fn hidden(value: &Template) -> Template {
    let text = value.plain();
    match text {
        Some(text) if !text.is_empty() => {
            // A literal header: only the scheme word may be shown.
            crate::values::literal("secret", &text)
        }
        _ => value.clone(),
    }
}

/// `word` as one word of a POSIX command line.
pub(super) fn quote(word: &str) -> String {
    let bare = !word.is_empty()
        && word
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_-./:=@%+,".contains(c));
    if bare {
        word.to_owned()
    } else {
        format!("'{}'", word.replace('\'', "'\\''"))
    }
}
