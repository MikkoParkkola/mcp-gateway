// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Values out of the old files, with secrets kept apart from text.
//!
//! A [`Secret`] cannot be printed: it has no `Display`, and its `Debug` is a
//! fixed word. Whether a literal is a secret is decided with the scales
//! tipped: what is not plainly harmless is one, since a wrong "secret" costs
//! a variable to set and a wrong "harmless" writes a password in clear.

use std::fmt;

use sha2::{Digest, Sha256};

/// A value that must not reach a screen, a log or a file.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(String);

impl Secret {
    /// Keep `value` apart.
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Its SHA-256, 64 lowercase hex digits.
    pub fn digest(&self) -> String {
        use fmt::Write as _;
        Sha256::digest(self.0.as_bytes())
            .iter()
            .fold(String::with_capacity(64), |mut out, byte| {
                let _ = write!(out, "{byte:02x}");
                out
            })
    }

    /// The value, when it may stand in an address in clear.
    pub fn harmless_in_url(&self) -> Option<String> {
        let part = self.0.trim();
        let plain = if part.contains("://") {
            harmless_url(part)
        } else {
            part.chars()
                .all(|c| c.is_ascii_alphanumeric() || "-._:/".contains(c))
                && part.split(['/', ':']).all(|p| !tokenish(p))
        };
        plain.then(|| part.to_owned())
    }

    /// Its length in bytes.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether it is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(..)")
    }
}

/// Part of a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Piece {
    /// Harmless text.
    Text(String),
    /// The value of a variable of the environment.
    Var(String),
    /// Text that must not be shown.
    Hidden(Secret),
}

/// A value: text, variables and secrets in a row.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Template(pub Vec<Piece>);

impl Template {
    /// Harmless text.
    pub fn text(text: impl Into<String>) -> Self {
        Self(vec![Piece::Text(text.into())])
    }

    /// One variable.
    pub fn var(name: impl Into<String>) -> Self {
        Self(vec![Piece::Var(name.into())])
    }

    /// One secret.
    pub fn hidden(value: impl Into<String>) -> Self {
        Self(vec![Piece::Hidden(Secret::new(value))])
    }

    /// The text, when it is all harmless text.
    pub fn plain(&self) -> Option<String> {
        self.0
            .iter()
            .map(|piece| match piece {
                Piece::Text(t) => Some(t.as_str()),
                Piece::Var(_) | Piece::Hidden(_) => None,
            })
            .collect()
    }

    /// `text` before the value.
    #[must_use]
    pub fn after(mut self, text: &str) -> Self {
        self.0.insert(0, Piece::Text(text.to_owned()));
        self
    }

    /// The value with secrets and variables blotted out, for a report.
    pub fn shown(&self) -> String {
        self.0
            .iter()
            .map(|piece| match piece {
                Piece::Text(t) => t.clone(),
                Piece::Var(v) => format!("${{{v}}}"),
                Piece::Hidden(_) => "[hidden]".to_owned(),
            })
            .collect()
    }
}

/// How a product writes "take this from the environment".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refs {
    /// `${NAME}`, `${NAME:-default}` and `$NAME`.
    Shell,
    /// `${NAME}` alone.
    Braces,
    /// `os.environ/NAME` as the whole value, and `${NAME}`.
    OsEnviron,
    /// `{vault://env/name}` as the whole value, and decK's
    /// `${{ env "NAME" }}`.
    Kong,
    /// None: the text is the text.
    Literal,
}

fn is_name(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Read `raw`, the value of the setting `key`, telling variables and secrets
/// from harmless text.
pub fn read(key: &str, raw: &str, refs: Refs) -> Template {
    match refs {
        Refs::OsEnviron => {
            if let Some(name) = raw.trim().strip_prefix("os.environ/")
                && is_name(name)
            {
                return Template::var(name);
            }
        }
        Refs::Kong => {
            if let Some(name) = kong_vault(raw).or_else(|| deck_env(raw)) {
                return Template::var(name);
            }
        }
        Refs::Literal => return literal(key, raw),
        Refs::Shell | Refs::Braces => {}
    }
    let mut pieces = Vec::new();
    let mut rest = raw;
    let mut held = String::new();
    while let Some(at) = rest.find('$') {
        let (before, tail) = rest.split_at(at);
        held.push_str(before);
        let found = match tail[1..].strip_prefix('{') {
            Some(inner) => inner.find('}').and_then(|end| {
                let name = inner[..end].split(":-").next().unwrap_or_default();
                is_name(name).then(|| (name.to_owned(), &inner[end + 1..]))
            }),
            None if refs == Refs::Shell => {
                let inner = &tail[1..];
                let end = inner
                    .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                    .unwrap_or(inner.len());
                is_name(&inner[..end]).then(|| (inner[..end].to_owned(), &inner[end..]))
            }
            None => None,
        };
        if let Some((name, after)) = found {
            push_literal(&mut pieces, key, &held);
            held.clear();
            pieces.push(Piece::Var(name));
            rest = after;
        } else {
            held.push('$');
            rest = &tail[1..];
        }
    }
    held.push_str(rest);
    push_literal(&mut pieces, key, &held);
    if pieces.is_empty() {
        pieces.push(Piece::Text(String::new()));
    }
    Template(pieces)
}

fn kong_vault(raw: &str) -> Option<String> {
    let name = raw
        .trim()
        .strip_prefix("{vault://env/")?
        .strip_suffix('}')?;
    let name = name.replace('-', "_").to_ascii_uppercase();
    is_name(&name).then_some(name)
}

fn deck_env(raw: &str) -> Option<String> {
    let name = raw.trim().strip_prefix("${{")?.strip_suffix("}}")?.trim();
    let name = name.strip_prefix("env")?.trim().trim_matches(['"', '\'']);
    is_name(name).then(|| name.to_owned())
}

/// The value of `key` with nothing in it to look up.
pub fn literal(key: &str, raw: &str) -> Template {
    let mut pieces = Vec::new();
    push_literal(&mut pieces, key, raw);
    if pieces.is_empty() {
        pieces.push(Piece::Text(String::new()));
    }
    Template(pieces)
}

/// Text next to a variable (`Bearer `) stays text; anything else must be
/// plainly harmless.
fn push_literal(pieces: &mut Vec<Piece>, key: &str, text: &str) {
    if text.is_empty() {
        return;
    }
    let scheme = ["Bearer ", "Basic ", "Token ", "token ", "bearer "]
        .into_iter()
        .find(|s| text.starts_with(s));
    let (head, body) = scheme.map_or(("", text), |s| text.split_at(s.len()));
    if !head.is_empty() {
        pieces.push(Piece::Text(head.to_owned()));
    }
    if body.is_empty() {
        return;
    }
    pieces.push(if harmless(key, body) {
        Piece::Text(body.to_owned())
    } else {
        Piece::Hidden(Secret::new(body))
    });
}

/// Words in a setting's name that mean its value is a secret.
const SECRET_WORDS: &[&str] = &[
    "token",
    "key",
    "secret",
    "pass",
    "pwd",
    "auth",
    "cred",
    "cookie",
    "session",
    "private",
    "signature",
    "dsn",
    "conn",
    "webhook",
    "bearer",
    "salt",
    "seed",
    "pat",
    "pin",
    "license",
    "pw",
    "psk",
    "otp",
    "jwt",
];

/// Whether `key` names a secret.
pub fn secret_name(key: &str) -> bool {
    let key = key.to_ascii_lowercase();
    SECRET_WORDS.iter().any(|word| match *word {
        // Short words count only as a word of their own: `path` is not `pat`.
        "pat" | "pin" | "salt" | "seed" | "conn" | "pw" | "psk" | "otp" | "jwt" => key
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|part| part == *word),
        word => key.contains(word),
    })
}

/// Whether the value of `key` may be written in clear.
pub fn harmless(key: &str, value: &str) -> bool {
    let value = value.trim();
    if value.is_empty()
        || matches!(
            value,
            "true" | "false" | "yes" | "no" | "on" | "off" | "none"
        )
        || (value.len() <= 4 && value.bytes().all(|b| b.is_ascii_digit()))
    {
        return true;
    }
    if secret_name(key) {
        return false;
    }
    if value.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return value.len() <= 6 || value.contains('.');
    }
    if value.contains("://") {
        return harmless_url(value);
    }
    if value.starts_with(['/', '~']) || value.starts_with("./") {
        return value.split('/').all(|part| !tokenish(part));
    }
    // Three words and more under a name that says nothing may be a passphrase.
    let env = key.bytes().any(|b| b.is_ascii_uppercase()) && !key.starts_with('-');
    if env && !value.contains(['.', '/', ':', ',']) && value.split([' ', '-', '_']).count() > 2 {
        return false;
    }
    value.len() <= 64
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || " _-.,:/@".contains(c))
        && value.split([' ', ',', '/', ':', '@', '.']).all(wordish)
}

/// An address with no user, no query and no part that looks like a key.
pub fn harmless_url(url: &str) -> bool {
    let Some((_, rest)) = url.split_once("://") else {
        return false;
    };
    let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
    !rest.contains(['?', '#', '@', ' ', '$', '{'])
        && !host.is_empty()
        && host.split('.').all(|part| part.len() < 40)
        && path.split('/').all(|part| !tokenish(part))
}

/// A path part that may be a key: long, or a known start, or letters and
/// digits mixed at length.
pub fn tokenish(part: &str) -> bool {
    const STARTS: &[&str] = &[
        "ghp_",
        "gho_",
        "ghs_",
        "github_pat_",
        "sk-",
        "sk_",
        "pk-",
        "pk_",
        "xox",
        "AKIA",
        "ASIA",
        "eyJ",
        "glpat-",
        "AIza",
        "ya29.",
        "hf_",
        "npm_",
        "SG.",
        "whsec_",
        "rk_",
        "lin_api_",
    ];
    if STARTS.iter().any(|s| part.starts_with(s)) {
        return true;
    }
    part.split(['-', '_', '.', '='])
        .any(|run| run.len() >= 12 && !wordish(run))
        || (part.len() >= 32 && part.bytes().filter(u8::is_ascii_digit).count() >= 6)
}

/// `text` with every part that may be a key taken out, for a line a person
/// reads.
pub fn masked(text: &str) -> String {
    let part = |c: char| c.is_ascii_alphanumeric() || "_-+/=~".contains(c);
    let mut out = String::new();
    let mut rest = text;
    while let Some(start) = rest.find(part) {
        let (before, from) = rest.split_at(start);
        let (word, after) = from.split_at(from.find(|c| !part(c)).unwrap_or(from.len()));
        out.push_str(before);
        let plain = |p: &str| p.bytes().all(|b| b.is_ascii_lowercase() || b == b'-');
        out.push_str(if word.split('/').any(|p| tokenish(p) && !plain(p)) {
            "(hidden)"
        } else {
            word
        });
        rest = after;
    }
    out.push_str(rest);
    out
}

/// A plain word, or words joined with `-` and `_`: no digit amid letters, and
/// no long unbroken run.
fn wordish(word: &str) -> bool {
    !["sk-", "sk_", "ghp_", "xox"]
        .iter()
        .any(|s| word.starts_with(s))
        && word.split(['-', '_']).all(|run| {
            let digits = run.bytes().filter(u8::is_ascii_digit).count();
            let letters = run.bytes().filter(u8::is_ascii_alphabetic).count();
            let version = run
                .strip_prefix('v')
                .is_some_and(|v| v.len() <= 3 && v.bytes().all(|b| b.is_ascii_digit()));
            run.len() <= 16
                && (digits == 0 || (letters == 0 && digits <= 4) || version)
                && !mixed_case(run)
        })
}

/// More than one switch from lower to upper case: `aBcDeF`, not `gitHub`.
fn mixed_case(run: &str) -> bool {
    let bytes = run.as_bytes();
    bytes
        .windows(2)
        .filter(|w| w[0].is_ascii_lowercase() && w[1].is_ascii_uppercase())
        .count()
        > 2
}
