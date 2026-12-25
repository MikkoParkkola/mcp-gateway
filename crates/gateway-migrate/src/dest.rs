// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Who may call what in a finished `gateway.yaml`, read from the file's own
//! tree. The check compares the old gateway with this, never with what the
//! plan meant to write.
//!
//! The rules restated here are mcp-gateway's own: `src/config/pattern_grammar.rs`
//! (an exact name or a trailing `prefix*`, on the tool or on `server:tool`),
//! `src/gateway/auth.rs` (a key's lists, a denial winning),
//! `src/security/policy.rs` (the allow list winning over the deny list) and
//! `src/key_server/policy.rs` (the first matching rule alone). A test in the
//! main crate holds this reading to the running code.

use serde_json::Value;

use crate::expr::Expr;
use crate::model::Who;

/// Tool names `security.tool_policy` refuses unless told otherwise.
pub const BUILT_IN_DENIES: &[&str] = &[
    "write_file",
    "delete_file",
    "move_file",
    "create_directory",
    "run_command",
    "execute_command",
    "shell_exec",
    "run_script",
    "eval",
    "drop_table",
    "drop_database",
    "truncate_table",
    "kill_process",
    "shutdown",
    "reboot",
];

/// A finished configuration.
#[derive(Debug, Clone, Copy)]
pub struct Dest<'a> {
    root: &'a Value,
}

/// Strings of a list; an absent list is `None`.
pub fn strings(v: Option<&Value>) -> Option<Vec<&str>> {
    v?.as_array()
        .map(|a| a.iter().filter_map(Value::as_str).collect())
}

/// The tools of `server` that `patterns` match.
fn matched(patterns: &[&str], server: &str) -> Expr {
    let own = format!("{server}:");
    Expr::any(patterns.iter().flat_map(|p| {
        let mut out = Vec::new();
        if let Some(prefix) = p.strip_suffix('*') {
            out.push(Expr::Prefix(prefix.to_owned()));
            if own.starts_with(prefix) {
                out.push(Expr::Always);
            } else if let Some(rest) = prefix.strip_prefix(&own) {
                out.push(Expr::Prefix(rest.to_owned()));
            }
        } else {
            out.push(Expr::Exact((*p).to_owned()));
            if let Some(rest) = p.strip_prefix(&own) {
                out.push(Expr::Exact(rest.to_owned()));
            }
        }
        out
    }))
}

impl<'a> Dest<'a> {
    /// Read `root`, the file's tree.
    pub const fn new(root: &'a Value) -> Self {
        Self { root }
    }

    fn at(self, path: &str) -> Option<&'a Value> {
        self.root.pointer(path)
    }

    /// The value at `path`, a JSON pointer.
    pub fn pointer(self, path: &str) -> Option<&'a Value> {
        self.at(path)
    }

    /// Whether callers must show who they are.
    pub fn auth_on(self) -> bool {
        self.at("/auth/enabled").and_then(Value::as_bool) == Some(true)
    }

    /// The entries of `auth.public_paths` that let a caller without a key call
    /// tools, as `tools_are_public` in `src/gateway/server/support.rs` tells
    /// them.
    pub fn public_doors(self) -> Vec<&'a str> {
        strings(self.at("/auth/public_paths"))
            .unwrap_or_default()
            .into_iter()
            .filter(|p| "/mcp".starts_with(p) || p.starts_with("/mcp/"))
            .collect()
    }

    /// Whether a caller without a key reaches the tools.
    pub fn open(self) -> bool {
        !self.auth_on() || !self.public_doors().is_empty()
    }

    /// The switch at `path`, a JSON pointer.
    pub fn flag(self, path: &str) -> Option<bool> {
        self.at(path).and_then(Value::as_bool)
    }

    /// Whether the key server already knows the provider `issuer`.
    pub fn provider(self, issuer: &str) -> bool {
        self.at("/key_server/oidc")
            .and_then(Value::as_array)
            .is_some_and(|all| {
                all.iter()
                    .any(|p| p.get("issuer").and_then(Value::as_str) == Some(issuer))
            })
    }

    /// Names of the servers.
    pub fn backends(self) -> Vec<&'a str> {
        self.at("/backends")
            .and_then(Value::as_object)
            .map(|b| b.keys().map(String::as_str).collect())
            .unwrap_or_default()
    }

    /// The API keys.
    pub fn keys(self) -> &'a [Value] {
        self.at("/auth/api_keys")
            .and_then(Value::as_array)
            .map_or(&[], Vec::as_slice)
    }

    /// The server entry `name`.
    pub fn backend(self, name: &str) -> Option<&'a Value> {
        self.root.get("backends")?.get(name)
    }

    /// Whether a key or a sign-in rule already names a server `name` that is
    /// not there: whoever holds it would reach a new server of that name.
    pub fn promised(self, name: &str) -> bool {
        let rules = self
            .at("/key_server/policies")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|r| r.pointer("/scopes/backends"));
        self.backend(name).is_none()
            && self
                .keys()
                .iter()
                .filter_map(|k| k.get("backends"))
                .chain(rules)
                .filter_map(Value::as_array)
                .flatten()
                .any(|b| b.as_str() == Some(name))
    }

    /// The name the capability tools go by as a server.
    pub fn capabilities_name(self) -> &'a str {
        self.at("/capabilities/name")
            .and_then(Value::as_str)
            .unwrap_or("gateway")
    }

    /// The tools of `server` that every caller of it is held to, taking the
    /// server as switched on: a person may switch it on tomorrow.
    pub fn server_rule(self, server: &str) -> Expr {
        let Some(backend) = self.backend(server) else {
            return Expr::Never;
        };
        let own = match strings(backend.get("allowed_tools")) {
            Some(list) => matched(&list, server),
            None => Expr::Always,
        };
        Expr::all([own, self.policy(server)])
    }

    fn policy(self, server: &str) -> Expr {
        let policy = self.at("/security/tool_policy");
        let get = |key: &str| policy.and_then(|p| p.get(key));
        if get("enabled").and_then(Value::as_bool) == Some(false) {
            return Expr::Always;
        }
        let allow = matched(&strings(get("allow")).unwrap_or_default(), server);
        let mut denied = strings(get("deny")).unwrap_or_default();
        if get("use_default_deny").and_then(Value::as_bool) != Some(false) {
            denied.extend(BUILT_IN_DENIES);
        }
        let deny = matched(&denied, server);
        let rest = if get("default_action").and_then(Value::as_str) == Some("deny") {
            Expr::Never
        } else {
            deny.negate()
        };
        Expr::any([allow, rest])
    }

    /// The tools of `server` that `key` may call, before the server's own
    /// rule.
    pub fn key_rule(key: &Value, server: &str) -> Expr {
        let backends = strings(key.get("backends")).unwrap_or_default();
        if !backends.iter().any(|b| *b == "*" || *b == server) {
            return Expr::Never;
        }
        let allowed =
            strings(key.get("allowed_tools")).map_or(Expr::Always, |list| matched(&list, server));
        let denied =
            strings(key.get("denied_tools")).map_or(Expr::Never, |list| matched(&list, server));
        Expr::all([allowed, denied.negate()])
    }

    /// The key whose digest is `digest`.
    pub fn key_by_digest(self, digest: &str) -> Option<&'a Value> {
        let want = format!("sha256:{digest}");
        self.keys().iter().find(|k| {
            ["key_sha256", "previous_key_sha256"]
                .iter()
                .any(|f| k.get(*f).and_then(Value::as_str) == Some(want.as_str()))
        })
    }

    /// The key named `name`.
    pub fn key_by_name(self, name: &str) -> Option<&'a Value> {
        self.keys()
            .iter()
            .find(|k| k.get("name").and_then(Value::as_str) == Some(name))
    }

    /// The sign-in rules, in order.
    pub fn sign_in_rules(self) -> &'a [Value] {
        if self.at("/key_server/enabled").and_then(Value::as_bool) != Some(true) {
            return &[];
        }
        self.at("/key_server/policies")
            .and_then(Value::as_array)
            .map_or(&[], Vec::as_slice)
    }

    /// The first sign-in rule that matches a person of `issuer` with the
    /// attributes in `who`.
    pub fn sign_in_rule(self, issuer: &str, who: &[Who]) -> Option<&'a Value> {
        self.sign_in_rules().iter().find(|rule| {
            let Some(m) = rule.get("match") else {
                return false;
            };
            let text = |k: &str| m.get(k).and_then(Value::as_str);
            text("issuer") == Some(issuer)
                && text("group").is_none_or(|g| who.contains(&Who::Group(g.to_owned())))
                && text("email").is_none_or(|e| {
                    who.iter()
                        .any(|w| matches!(w, Who::Email(a) if a.eq_ignore_ascii_case(e)))
                })
                && text("domain").is_none_or(|d| {
                    who.iter().any(|w| {
                        matches!(w, Who::Email(a)
                            if a.rsplit('@').next().is_some_and(|x| x.eq_ignore_ascii_case(d)))
                    })
                })
        })
    }

    /// The tools of `server` a sign-in rule grants, before the server's own.
    pub fn sign_in_grant(rule: &Value, server: &str) -> Expr {
        let Some(scopes) = rule.get("scopes") else {
            return Expr::Never;
        };
        let backends = strings(scopes.get("backends")).unwrap_or_default();
        if !backends.iter().any(|b| *b == "*" || *b == server) {
            return Expr::Never;
        }
        match strings(scopes.get("tools")) {
            Some(list) if !list.is_empty() => matched(&list, server),
            _ => Expr::Always,
        }
    }
}

/// In a delta, `{"$only": [...]}` in place of a list keeps these entries of
/// it and drops the rest.
pub const ONLY: &str = "$only";

/// `base` with `delta` laid over it: mappings merge, lists grow at the end,
/// anything else is replaced.
pub fn merge(base: &mut Value, delta: &Value) {
    match (base, delta) {
        (Value::Object(base), Value::Object(delta)) => {
            for (k, v) in delta {
                match base.get_mut(k) {
                    Some(old) => merge(old, v),
                    None => {
                        base.insert(k.clone(), v.clone());
                    }
                }
            }
        }
        (Value::Array(base), Value::Object(delta)) if delta.contains_key(ONLY) => {
            base.retain(|v| delta[ONLY].as_array().is_some_and(|only| only.contains(v)));
        }
        (Value::Array(base), Value::Array(delta)) => base.extend(delta.iter().cloned()),
        (base, delta) => *base = delta.clone(),
    }
}
