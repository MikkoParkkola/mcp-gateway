// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Readers of the eight gateways' own files.
//!
//! Each reader's documentation names the source or documentation it follows,
//! at the commit or date it was read. Files a reader cannot make sense of
//! stop the move with a reason; they are never half read.

use serde_json::Value;

use crate::ParseYaml;
use crate::model::{Fate, OldGateway, Product, Proof};
use crate::values::Secret;

mod agentgateway;
mod buckets;
mod cel;
mod contextforge;
mod docker;
mod docker_run;
mod dump;
mod inserts;
mod kong;
mod litellm;
mod litellm_keys;
mod metamcp;
mod obot;
mod obot_vmcp;
mod portkey;

/// One file of the old gateway.
#[derive(Clone)]
pub struct File {
    /// Its path as a person would name it.
    pub name: String,
    /// Its text.
    pub text: String,
}

/// Everything a reader may look at.
pub struct Source<'a> {
    /// The files.
    pub files: &'a [File],
    /// Reads YAML and JSON.
    pub parse: ParseYaml<'a>,
    /// The value of an environment variable, when it is set.
    pub env: &'a dyn Fn(&str) -> Option<Secret>,
    /// Today, RFC 3339 in UTC, to tell which keys have ended.
    pub now: &'a str,
}

/// One parsed file.
pub struct Doc<'a> {
    /// Its name.
    pub name: &'a str,
    /// Its tree.
    pub tree: Value,
}

/// Read the files of `product`. The error says what is wrong and in which
/// file, and never quotes a value.
pub fn read(product: Product, source: &Source<'_>) -> Result<OldGateway, String> {
    if source.files.is_empty() {
        return Err("there is no .yaml, .yml, .json or .sql file to read".to_owned());
    }
    let mut old = match product {
        Product::Docker => docker::read(source),
        Product::MetaMcp => metamcp::read(source),
        Product::ContextForge => contextforge::read(source),
        Product::LiteLlm => litellm::read(source),
        Product::AgentGateway => agentgateway::read(source),
        Product::Obot => obot::read(source),
        Product::Kong => kong::read(source),
        Product::Portkey => portkey::read(source),
    }?;
    if old.servers.is_empty() && old.servers_left == 0 {
        return Err(format!(
            "these files describe no MCP server of {}; check that they are its files",
            product.title()
        ));
    }
    below_one_call(&mut old);
    old.servers
        .sort_by(|a, b| (&a.name, &a.id).cmp(&(&b.name, &b.id)));
    old.people
        .sort_by(|a, b| (&a.name, &a.at).cmp(&(&b.name, &b.at)));
    Ok(old)
}

/// Less than one call a minute cannot be written: a limit of 0 means no
/// limit here. Whoever has one gets no server.
fn below_one_call(old: &mut OldGateway) {
    for i in 0..old.people.len() {
        let p = &mut old.people[i];
        if p.per_minute != Some(0) {
            continue;
        }
        p.per_minute = None;
        let left = std::mem::take(&mut p.access).len();
        let what = format!("{} ({})", p.name, p.at);
        old.rules_left += left;
        old.note(
            Fate::NotCarried,
            what,
            "its limit, or its share of one, is below one call a minute, which cannot be written here",
            "add the key yourself with the limit you want",
        );
    }
}

impl Source<'_> {
    /// Every YAML and JSON file, parsed. A file that does not parse stops
    /// the move: half a rule book is worse than none.
    pub(crate) fn docs(&self) -> Result<Vec<Doc<'_>>, String> {
        self.files
            .iter()
            .filter(|f| !is_dump(f))
            .map(|f| {
                (self.parse)(&f.text)
                    .map(|tree| Doc {
                        name: &f.name,
                        tree,
                    })
                    .map_err(|e| {
                        // What the YAML reader calls a value with a tag.
                        let tag = "invalid type: enum, expected any valid JSON value";
                        let e = e.replace(
                            tag,
                            "a tag (a word that starts with !) stands before a value, and this version does not know what it means;",
                        );
                        format!("{} cannot be read: {e}", f.name)
                    })
            })
            .collect()
    }

    /// How a person holding the key `secret` proves it here: with the same
    /// key, unless it is too short to stand as a digest in a file.
    pub(crate) fn proof_of(secret: &Secret) -> Proof {
        // The gateway's own `hash-key` refuses shorter ones: a digest of a
        // guessable key gives the key away.
        if secret.len() < 20 {
            Proof::NeedsNewKey(
                "the old key is shorter than 20 characters, so its digest could be guessed"
                    .to_owned(),
            )
        } else {
            Proof::KeyDigest(secret.digest())
        }
    }

    /// The proof of a key the old files name by variable.
    pub(crate) fn proof_of_var(&self, var: &str) -> Proof {
        (self.env)(var).map_or_else(
            || {
                Proof::NeedsNewKey(format!(
                    "the old key stands in the variable {var}, which is not set here"
                ))
            },
            |secret| Self::proof_of(&secret),
        )
    }

    /// Whether a credential that ends at `end` has ended.
    pub(crate) fn ended(&self, end: &str) -> bool {
        match (instant(end), instant(self.now)) {
            (Some(end), Some(now)) => end <= now,
            // An end nobody can read has passed.
            _ => true,
        }
    }
}

fn is_dump(f: &File) -> bool {
    std::path::Path::new(&f.name)
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("sql"))
}

/// An instant written as RFC 3339 or as `PostgreSQL` prints it.
fn instant(text: &str) -> Option<chrono::DateTime<chrono::Utc>> {
    use chrono::{DateTime, NaiveDateTime, Utc};
    let text = text.trim();
    if let Ok(t) = DateTime::parse_from_rfc3339(text) {
        return Some(t.with_timezone(&Utc));
    }
    for form in ["%Y-%m-%d %H:%M:%S%.f%#z", "%Y-%m-%dT%H:%M:%S%.f%#z"] {
        if let Ok(t) = DateTime::parse_from_str(text, form) {
            return Some(t.with_timezone(&Utc));
        }
    }
    for form in ["%Y-%m-%d %H:%M:%S%.f", "%Y-%m-%dT%H:%M:%S%.f"] {
        if let Ok(t) = NaiveDateTime::parse_from_str(text, form) {
            return Some(t.and_utc());
        }
    }
    None
}

/// `text` as RFC 3339, whole seconds, rounded down.
pub(crate) fn rfc3339(text: &str) -> Option<String> {
    instant(text).map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
}

/// A budget over some days as US dollars a day, never more than it was: the
/// whole budget may not be spent faster than evenly.
pub(crate) fn per_day(budget: f64, period: &str) -> Option<f64> {
    let period = period.trim();
    let split = period.find(|c: char| !c.is_ascii_digit())?;
    let n: f64 = period[..split].parse().ok()?;
    let days = match &period[split..] {
        "s" | "m" | "h" => 1.0,
        "d" => n,
        "w" => n * 7.0,
        "mo" => n * 31.0,
        _ => return None,
    };
    // Shorter than a day: one period's budget is all a day gets.
    (days > 0.0 && budget >= 0.0).then(|| budget / days.max(1.0))
}

/// The last part of a path.
pub(crate) fn base_name(name: &str) -> &str {
    name.rsplit(['/', '\\']).next().unwrap_or(name)
}

/// A `u32` out of a number that must not grow on the way.
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "clamped to the range first"
)]
pub(crate) fn floor_u32(n: f64) -> u32 {
    n.floor().clamp(0.0, f64::from(u32::MAX)) as u32
}
