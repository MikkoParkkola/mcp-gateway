// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Turns secrets into the names of variables that hold them.

use std::collections::BTreeMap;

use crate::values::{Piece, Secret, Template};

/// The scheme words a header may carry in front of a reference
/// (`SCHEME_PREFIXES` in `src/config/secret_ref.rs`).
const SCHEMES: &[&str] = &["Bearer ", "Basic ", "Token ", "Bot "];

/// Letters, digits and `_`, in capitals.
pub fn var_word(text: &str) -> String {
    let mut out: String = text
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect();
    while out.contains("__") {
        out = out.replace("__", "_");
    }
    out.trim_matches('_').to_owned()
}

/// Hands out variable names and remembers which are not set.
pub struct Refer<'a> {
    env: &'a dyn Fn(&str) -> Option<Secret>,
    /// The digest of the secret each name was handed out for.
    given: BTreeMap<String, String>,
    missing: BTreeMap<String, String>,
}

impl<'a> Refer<'a> {
    /// Look variables up with `env`.
    pub fn new(env: &'a dyn Fn(&str) -> Option<Secret>) -> Self {
        Self {
            env,
            given: BTreeMap::new(),
            missing: BTreeMap::new(),
        }
    }

    /// Every variable handed out that is not set, with where its value stands.
    pub fn missing(self) -> BTreeMap<String, String> {
        self.missing
    }

    /// A variable the old file already named. Returns whether it is set.
    pub fn named(&mut self, var: &str, at: &str) -> bool {
        let set = (self.env)(var).is_some_and(|v| !v.is_empty());
        if !set {
            self.missing.entry(var.to_owned()).or_insert_with(|| {
                format!("a variable the old gateway reads for {at}; set the same value here")
            });
        }
        set
    }

    /// A variable for `secret`, the value of `key` of `server`. Returns its
    /// name and whether it already holds that value.
    pub fn hide(&mut self, server: &str, key: &str, secret: &Secret, at: &str) -> (String, bool) {
        let digest = secret.digest();
        let long = format!("{}_{}", var_word(server), var_word(key));
        let mut name = long.clone();
        let mut n = 2;
        while self.given.get(&name).is_some_and(|d| *d != digest) {
            name = format!("{long}_{n}");
            n += 1;
        }
        if name.starts_with(|c: char| c.is_ascii_digit()) {
            name.insert_str(0, "MCP_");
        }
        self.given.insert(name.clone(), digest.clone());
        let set = (self.env)(&name).is_some_and(|v| v.digest() == digest);
        if !set {
            self.missing
                .entry(name.clone())
                .or_insert_with(|| format!("the value the old file holds at {at}"));
        }
        (name, set)
    }

    /// `value` as gateway.yaml writes it, and whether every variable in it is
    /// set. `scheme_only` holds it to one scheme word before one reference,
    /// as a header must be.
    pub fn text(
        &mut self,
        server: &str,
        key: &str,
        value: &Template,
        at: &str,
        scheme_only: bool,
    ) -> (String, bool) {
        if let Some(text) = value.plain()
            && !text.contains("${")
            && !["env:", "file:", "keychain:"]
                .iter()
                .any(|s| text.starts_with(s))
            && !text.contains("{keychain.")
        {
            return (text, true);
        }
        let shape = match value.0.as_slice() {
            [Piece::Text(scheme), Piece::Var(_) | Piece::Hidden(_)] => {
                SCHEMES.contains(&scheme.as_str())
            }
            [Piece::Var(_) | Piece::Hidden(_)] => true,
            _ => false,
        };
        let mixed_ok = !scheme_only
            && value.0.iter().all(|p| match p {
                Piece::Text(t) => !t.contains("${"),
                Piece::Var(_) => true,
                Piece::Hidden(_) => false,
            });
        if !shape && !mixed_ok {
            // Text around the secret: the whole value goes in one variable.
            let name = format!("{}_{}", var_word(server), var_word(key));
            let set = (self.env)(&name).is_some_and(|v| !v.is_empty());
            if !set {
                self.missing.entry(name.clone()).or_insert_with(|| {
                    format!(
                        "the whole value ({}) the old file builds at {at}",
                        value.shown()
                    )
                });
            }
            return (format!("${{{name}}}"), set);
        }
        let mut all_set = true;
        let mut out = String::new();
        for piece in &value.0 {
            match piece {
                Piece::Text(t) => out.push_str(t),
                Piece::Var(v) => {
                    all_set &= self.named(v, at);
                    out.extend(["${", v, "}"]);
                }
                Piece::Hidden(s) => {
                    let (name, set) = self.hide(server, key, s, at);
                    all_set &= set;
                    out.extend(["${", &name, "}"]);
                }
            }
        }
        (out, all_set)
    }
}
