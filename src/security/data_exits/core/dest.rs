// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Destinations: where a call would send something, read strictly.
//!
//! Every reader here fails towards "unreadable", which is never known good.
//! A lenient reader would let `"ok@example.com" <x@evil.test>` pass as the
//! approved address while the backend sends to the other one.

use serde::{Deserialize, Serialize};
use std::fmt;

/// What sort of destination an argument names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// An email address, or a comma-separated list of them.
    Email,
    /// A web address. With no scheme, a host and path.
    Url,
    /// A bank account number.
    Account,
    /// A name only its own server understands: a channel, a user, a file id.
    Name,
}

/// One destination a call names, normalised.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Destination {
    /// A lower-cased plain address.
    Email(String),
    /// A web address, split where approval looks at it.
    Url(Url),
    /// Letters and digits only, upper-cased.
    Account(String),
    /// A name, tied to the server that gives it meaning.
    Name {
        /// The server the name belongs to.
        server: String,
        /// The name exactly as sent.
        name: String,
    },
    /// The tool itself: it publishes, or nothing says where it sends.
    Tool {
        /// The server.
        server: String,
        /// The tool.
        tool: String,
    },
    /// Text that could not be read as its kind. Never known good.
    Unreadable(String),
}

/// A web address, lower-cased where case does not matter.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Url {
    /// `http` was written out.
    pub insecure: bool,
    /// Host, with its port when one was written.
    pub host: String,
    /// Everything from the first `/`, `?` or `#`.
    pub rest: String,
}

impl Destination {
    /// Read `text` as `kind` for `server`. One text can name several.
    #[must_use]
    pub fn read(kind: Kind, server: &str, text: &str) -> Vec<Self> {
        let unreadable = || vec![Self::Unreadable(text.to_owned())];
        if text.chars().any(char::is_control) {
            return unreadable();
        }
        match kind {
            Kind::Email => {
                let parts: Option<Vec<Self>> = text
                    .split([',', ';'])
                    .map(|part| email(part.trim()).map(Self::Email))
                    .collect();
                parts.unwrap_or_else(unreadable)
            }
            Kind::Url => Url::read(text).map_or_else(unreadable, |url| vec![Self::Url(url)]),
            Kind::Account => {
                let plain: String = text.chars().filter(|c| !matches!(c, ' ' | '-')).collect();
                if plain.len() >= 4 && plain.bytes().all(|b| b.is_ascii_alphanumeric()) {
                    vec![Self::Account(plain.to_ascii_uppercase())]
                } else {
                    unreadable()
                }
            }
            Kind::Name => vec![Self::Name {
                server: server.to_owned(),
                name: text.to_owned(),
            }],
        }
    }
}

impl fmt::Display for Destination {
    /// For a question or a refusal: short, on one line.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::Email(v) | Self::Account(v) => v.clone(),
            Self::Url(u) => format!("{}{}", u.host, u.rest),
            Self::Name { server, name } => format!("{name} (on {server})"),
            Self::Tool { server, tool } => format!("whoever {server}:{tool} reaches"),
            Self::Unreadable(v) => format!("'{v}', which the gateway cannot read"),
        };
        for (i, c) in text.chars().enumerate() {
            if i == 160 {
                return f.write_str("...");
            }
            // A direction mark or a line break could make the question lie.
            let hidden = c.is_control() || is_format_mark(c);
            write!(f, "{}", if hidden { '?' } else { c })?;
        }
        Ok(())
    }
}

/// Invisible characters that reorder or hide text.
fn is_format_mark(c: char) -> bool {
    matches!(c, '\u{00AD}' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{206F}' | '\u{FEFF}')
}

/// A plain ASCII address and nothing else: no display name, quotes or route.
fn email(text: &str) -> Option<String> {
    let (local, domain) = text.split_once('@')?;
    let local_ok = !local.is_empty()
        && local
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b));
    (local_ok && host_name(domain)).then(|| text.to_ascii_lowercase())
}

/// Dotted labels of letters, digits and inner hyphens.
fn host_name(host: &str) -> bool {
    host.len() <= 253
        && host.contains('.')
        && host.split('.').all(|label| {
            !label.is_empty()
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

impl Url {
    /// Read a web address. Sign-in text before the host, a backslash, a space
    /// or anything outside ASCII is refused: clients disagree on what those
    /// mean, and a disagreement is a way out.
    #[must_use]
    pub fn read(text: &str) -> Option<Self> {
        if !text.bytes().all(|b| b.is_ascii_graphic() && b != b'\\') {
            return None;
        }
        let lower = text.to_ascii_lowercase();
        let (insecure, start) = if lower.starts_with("https://") {
            (false, 8)
        } else if lower.starts_with("http://") {
            (true, 7)
        } else if text.contains("://") {
            return None;
        } else {
            (false, 0)
        };
        let after = &text[start..];
        let end = after.find(['/', '?', '#']).unwrap_or(after.len());
        let (host, rest) = after.split_at(end);
        let (name, port) = host
            .split_once(':')
            .map_or((host, None), |(n, p)| (n, Some(p)));
        let port_ok = port
            .is_none_or(|p| !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit()));
        (host_name(name) && port_ok).then(|| Self {
            insecure,
            host: host.to_ascii_lowercase(),
            rest: if rest == "/" {
                String::new()
            } else {
                rest.to_owned()
            },
        })
    }
}

/// One `approved` entry: private data may go here without a question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Approved {
    /// `email:ann@example.com`.
    Email(String),
    /// `email:*@example.com`: every address at exactly this domain.
    EmailDomain(String),
    /// `url:https://example.com/path`: this host, at or under this path.
    Url(Url),
    /// `account:FI21...`.
    Account(String),
    /// `name:server:text`, or `name:server:*` for every name on the server.
    Name {
        /// The server.
        server: String,
        /// The name; `None` for all of them.
        name: Option<String>,
    },
    /// `tool:server:name`: wherever this tool sends.
    Tool {
        /// The server.
        server: String,
        /// The tool.
        tool: String,
    },
}

impl Approved {
    /// Read one entry of the `approved` list.
    ///
    /// # Errors
    /// What is wrong with the entry, without repeating it.
    pub fn read(entry: &str) -> Result<Self, &'static str> {
        let (kind, value) = entry
            .split_once(':')
            .ok_or("needs a kind first, such as email:ann@example.com")?;
        let pair = |value: &str| {
            value
                .split_once(':')
                .filter(|(server, rest)| !server.is_empty() && !rest.is_empty())
                .map(|(server, rest)| (server.to_owned(), rest.to_owned()))
        };
        match kind {
            "email" => match value.strip_prefix("*@") {
                Some(domain) if host_name(domain) => {
                    Ok(Self::EmailDomain(domain.to_ascii_lowercase()))
                }
                Some(_) => Err("needs a domain after *@"),
                None => email(value)
                    .map(Self::Email)
                    .ok_or("is not a plain email address or *@domain"),
            },
            "url" => Url::read(value)
                .filter(|u| !u.rest.contains(['?', '#', '%']) && !u.rest.contains(".."))
                .map(Self::Url)
                .ok_or("is not a host with an optional path"),
            "account" => match Destination::read(Kind::Account, "", value).pop() {
                Some(Destination::Account(v)) => Ok(Self::Account(v)),
                _ => Err("is not an account number"),
            },
            "name" => pair(value)
                .map(|(server, name)| Self::Name {
                    server,
                    name: (name != "*").then_some(name),
                })
                .ok_or("needs name:server:text"),
            "tool" => pair(value)
                .map(|(server, tool)| Self::Tool { server, tool })
                .ok_or("needs tool:server:name"),
            _ => Err("starts with an unknown kind; use email, url, account, name or tool"),
        }
    }

    /// Whether `dest` is covered.
    #[must_use]
    pub fn covers(&self, dest: &Destination) -> bool {
        match (self, dest) {
            (Self::Email(a), Destination::Email(d))
            | (Self::Account(a), Destination::Account(d)) => a == d,
            (Self::EmailDomain(a), Destination::Email(d)) => {
                d.split_once('@').is_some_and(|(_, domain)| domain == a)
            }
            (Self::Url(a), Destination::Url(d)) => a.covers(d),
            (Self::Name { server: s, name: a }, Destination::Name { server, name }) => {
                s == server && a.as_ref().is_none_or(|a| a == name)
            }
            (Self::Tool { server: s, tool: t }, Destination::Tool { server, tool }) => {
                s == server && t == tool
            }
            _ => false,
        }
    }
}

impl Url {
    /// `other` is on this host, at or under this path.
    fn covers(&self, other: &Self) -> bool {
        if self.host != other.host || (other.insecure && !self.insecure) {
            return false;
        }
        let base = self.rest.trim_end_matches('/');
        if base.is_empty() {
            return true;
        }
        let path = other.rest.split(['?', '#']).next().unwrap_or_default();
        // An encoded dot or slash can climb out of the approved path.
        let lower = path.to_ascii_lowercase();
        let climbs = path.contains("..") || lower.contains("%2e") || lower.contains("%2f");
        !climbs
            && path
                .strip_prefix(base)
                .is_some_and(|tail| tail.is_empty() || tail.starts_with('/'))
    }
}

/// Every web address in running text that a reader's program would fetch or
/// offer: with a scheme, starting `//` or `www.`, or as a link target.
#[must_use]
pub fn links_in(text: &str) -> Vec<Destination> {
    let mut found = Vec::new();
    let lower = text.to_ascii_lowercase();
    let mut at = 0;
    while let Some((offset, skip)) = next_link(&lower[at..]) {
        let start = at + offset;
        let tail = &text[start + skip..];
        let end = tail
            .find(|c: char| {
                c.is_whitespace()
                    || matches!(c, '"' | '\'' | '<' | '>' | '`' | '|' | ')' | ']' | '}')
            })
            .unwrap_or(tail.len());
        let link = tail[..end].trim_end_matches(['.', ',', ';', ':', '!', '?']);
        // `//` inside a scheme was consumed with it; a bare `//` in prose or
        // code with no host after it is not an address.
        match Url::read(link) {
            Some(url) => found.push(Destination::Url(url)),
            None if skip == 0 => found.push(Destination::Unreadable(link.to_owned())),
            None => {}
        }
        at = start + skip + end.max(1);
        while at < text.len() && !text.is_char_boundary(at) {
            at += 1;
        }
        if at >= text.len() {
            break;
        }
    }
    found
}

/// The next address start in lower-cased text: its offset, and how much of it
/// is a marker rather than part of the address.
fn next_link(lower: &str) -> Option<(usize, usize)> {
    [
        ("http://", 0),
        ("https://", 0),
        ("ftp://", 0),
        ("www.", 0),
        ("//", 2),
    ]
    .into_iter()
    .filter_map(|(marker, skip)| lower.find(marker).map(|i| (i, skip)))
    .min_by_key(|(i, skip)| (*i, *skip))
}
