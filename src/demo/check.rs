// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The demo's one check, asked at four points of a tool's life.

use std::collections::{HashMap, HashSet};

use super::answer::Shorten;
use super::manifest::{Entry, Manifest};
use crate::capability::definition::{FieldStyle, maps_rules::check_parsed};
use crate::capability::{CapabilityDefinition, RestConfig};
use crate::{Error, Result};

/// The most a service may answer, in bytes after unpacking.
pub(crate) const MAX_ANSWER_BYTES: usize = 1024 * 1024;

/// When the check is asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stage {
    /// The pack is being made.
    #[cfg_attr(not(test), expect(dead_code, reason = "no program makes a pack yet"))]
    Build,
    /// The demo is starting.
    Load,
    /// A call arrived; nothing stored was looked at yet.
    BeforeCache,
    /// The executor has the call, or its finished request; nothing was sent.
    BeforeSend,
}

/// What the check looks at.
pub(crate) enum Subject<'a> {
    /// A tool's file, as written.
    File(&'a str),
    /// A loaded tool.
    Definition(&'a CapabilityDefinition),
    /// The request as it will leave, and the call it was made for.
    Request {
        request: &'a reqwest::Request,
        tool: &'a CapabilityDefinition,
        /// The caller's inputs, with the tool's own defaults for the others.
        given: &'a serde_json::Value,
    },
    /// Whether a rate limit admitted the request.
    Paced(bool),
}

/// Why a tool or a call was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Refusal {
    pub(crate) stage: Stage,
    pub(crate) tool: String,
    pub(crate) why: String,
}

/// Whether `tool` may go on at `stage`.
pub(crate) fn check(
    manifest: &Manifest,
    stage: Stage,
    tool: &str,
    subject: &Subject<'_>,
) -> std::result::Result<(), Refusal> {
    let why = match (manifest.entries.get(tool), subject) {
        (None, _) => Some("not on the reviewed list".to_owned()),
        (Some(entry), Subject::File(text)) => file_fault(entry, tool, text),
        (Some(entry), Subject::Definition(definition)) => definition_fault(entry, tool, definition),
        (
            Some(entry),
            Subject::Request {
                request,
                tool,
                given,
            },
        ) => super::request::difference(entry, request, tool, given).map(str::to_owned),
        (Some(_), Subject::Paced(paced)) => {
            (!paced).then(|| "its host has no rate limit".to_owned())
        }
    };
    why.map_or(Ok(()), |why| {
        Err(Refusal {
            stage,
            tool: tool.to_owned(),
            why,
        })
    })
}

/// The fields a tool file may hold, by the object that holds them. A field
/// the parser would skip is refused here, not lost.
const FIELDS: &[(&str, &[&str])] = &[
    (
        "",
        &[
            "fulcrum",
            "name",
            "description",
            "attribution",
            "schema",
            "metadata",
            "cache",
            "providers",
        ],
    ),
    ("/schema", &["input", "output"]),
    ("/metadata", &["read_only"]),
    ("/cache", &["strategy", "ttl"]),
    ("/providers", &["primary"]),
    (
        "/providers/primary",
        &["service", "timeout", "rate_limit", "config"],
    ),
    ("/providers/primary/rate_limit", &["interval_ms"]),
    (
        "/providers/primary/config",
        &["base_url", "path", "method", "headers", "params", "styles"],
    ),
];

/// What is wrong with a tool's file.
fn file_fault(entry: &Entry, tool: &str, text: &str) -> Option<String> {
    let raw: serde_json::Value = match crate::yaml::from_str(text) {
        Ok(raw) => raw,
        Err(error) => return Some(error.to_string()),
    };
    for (place, allowed) in FIELDS {
        let object = raw.pointer(place).and_then(serde_json::Value::as_object);
        let extra = object.and_then(|o| o.keys().find(|key| !allowed.contains(&key.as_str())));
        if let Some(key) = extra {
            return Some(format!("the field {place}/{key} is not allowed"));
        }
    }
    let definition = match crate::capability::parse_capability(text) {
        Ok(definition) => definition,
        Err(error) => return Some(error.to_string()),
    };
    // A tool the backend would not register is refused here, not at the start.
    definition_fault(entry, tool, &definition).or_else(|| {
        check_parsed(std::path::Path::new(tool), &definition)
            .err()
            .map(|error| error.to_string())
            .or_else(|| structural_fault(&definition))
    })
}

/// The first error the ordinary loader refuses such a file for, a hidden
/// instruction among them.
fn structural_fault(definition: &CapabilityDefinition) -> Option<String> {
    crate::capability::validate_capability_definition(definition, None)
        .into_iter()
        .find(|issue| issue.severity == crate::capability::IssueSeverity::Error)
        .map(|issue| issue.message)
}

/// What is wrong with a parsed tool. The hash alone holds it to its reviewed
/// form; the rules before it hold the review itself to what a demo tool is.
fn definition_fault(
    entry: &Entry,
    tool: &str,
    definition: &CapabilityDefinition,
) -> Option<String> {
    let Some(primary) = definition.primary_provider() else {
        return Some("it has no provider".to_owned());
    };
    let config = &primary.config;
    let fixed = (entry.headers.iter().chain(&entry.fixed_query)).all(|(_, v)| !v.contains('{'));
    let rules = [
        (definition.name == tool, "it has another name"),
        (primary.service == "rest", "its service is not rest"),
        (definition.metadata.read_only, "it is not marked read-only"),
        (primary.rate_limit.is_some(), "it has no rate limit"),
        (
            plain_https(&entry.origin),
            "its reviewed address is not a plain https one",
        ),
        (
            matches!(entry.method.as_str(), "GET" | "HEAD"),
            "its reviewed method can write",
        ),
        (fixed, "a reviewed fixed value takes input"),
        (names_differ(entry), "its reviewed entry lists a part twice"),
        (config.base_url == entry.origin, "it has another address"),
        (config.method == entry.method, "it has another method"),
        (config.path == entry.path, "it has another path"),
        (same_headers(entry, config), "it sends other headers"),
        (same_query(entry, config), "it sends another query"),
    ];
    if let Some((_, why)) = rules.iter().find(|(holds, _)| !holds) {
        return Some((*why).to_owned());
    }
    for (name, style) in &config.styles {
        if !entry.query.contains(name) {
            return Some(format!("the style of {name} belongs to no query input"));
        }
        if *style != FieldStyle::Commas {
            return Some(format!("the style of {name} is not commas"));
        }
    }
    let same = serde_json::to_value(definition)
        .is_ok_and(|value| crate::hashing::canonical_json_sha256(&value) == entry.definition);
    (!same).then(|| "it is not the reviewed definition".to_owned())
}

/// Whether `origin` is a fixed https address in its normal form, the form the
/// finished request's address is compared in.
fn plain_https(origin: &str) -> bool {
    origin.starts_with("https://")
        && !origin.contains('{')
        && url::Url::parse(origin).is_ok_and(|url| url.origin().ascii_serialization() == origin)
}

/// Whether `entry` lists each header and each query name once. The comparisons
/// below and of the request count parts, so a repeated one would hide another.
fn names_differ(entry: &Entry) -> bool {
    let (mut headers, mut query) = (HashSet::new(), HashSet::new());
    let fixed = entry.fixed_query.iter().map(|(name, _)| name);
    (entry.headers.iter()).all(|(name, _)| headers.insert(name.to_ascii_lowercase()))
        && fixed.chain(&entry.query).all(|name| query.insert(name))
}

/// Whether `config` sends the entry's headers and no other.
fn same_headers(entry: &Entry, config: &RestConfig) -> bool {
    config.headers.len() == entry.headers.len()
        && entry.headers.iter().all(|(name, value)| {
            (config.headers.iter()).any(|(n, v)| n.eq_ignore_ascii_case(name) && v == value)
        })
}

/// Whether `config` sends the entry's fixed query parts, takes input for the
/// caller's, and sends no other.
fn same_query(entry: &Entry, config: &RestConfig) -> bool {
    let sent = &config.params;
    sent.len() == entry.fixed_query.len() + entry.query.len()
        && (entry.fixed_query.iter()).all(|(name, value)| sent.get(name) == Some(value))
        && (entry.query.iter()).all(|name| sent.get(name).is_some_and(|v| v.contains('{')))
}

/// A request as it was handed to the HTTP client.
#[cfg(test)]
#[derive(Debug, Clone)]
pub(crate) struct Handed {
    pub(crate) method: String,
    pub(crate) url: String,
    pub(crate) headers: reqwest::header::HeaderMap,
}

/// The running demo's reviewed list.
#[derive(Debug, Default)]
pub(crate) struct Demo {
    manifest: Manifest,
    /// Each tool's credit, for a tool that has one.
    credits: HashMap<String, String>,
    /// Each refusal's stage, for the rows.
    #[cfg(test)]
    pub(crate) refused: parking_lot::Mutex<Vec<Stage>>,
    /// Each request the client got, noted above any test address map.
    #[cfg(test)]
    pub(crate) handed: parking_lot::Mutex<Vec<Handed>>,
}

impl Demo {
    /// Load `files` (tool name and text) under `manifest`. One bad tool stops
    /// the start and is named; nothing is returned to install then.
    pub(crate) fn open(
        manifest: Manifest,
        files: &[(String, String)],
    ) -> std::result::Result<(Self, Vec<CapabilityDefinition>), Refusal> {
        let mut tools = Vec::with_capacity(files.len());
        for (name, text) in files {
            check(&manifest, Stage::Load, name, &Subject::File(text))?;
            tools.push(
                crate::capability::parse_capability(text).map_err(|e| Refusal {
                    stage: Stage::Load,
                    tool: name.clone(),
                    why: e.to_string(),
                })?,
            );
        }
        let credit =
            |tool: &CapabilityDefinition| Some((tool.name.clone(), tool.attribution.clone()?));
        let demo = Self {
            manifest,
            credits: tools.iter().filter_map(credit).collect(),
            #[cfg(test)]
            refused: parking_lot::Mutex::default(),
            #[cfg(test)]
            handed: parking_lot::Mutex::default(),
        };
        Ok((demo, tools))
    }

    /// Whether `tool` is a reviewed one.
    pub(crate) fn lists(&self, tool: &str) -> bool {
        self.manifest.entries.contains_key(tool)
    }

    /// What an answer made with `tools` owes: each credit once, and whether
    /// every service lets its text be shortened.
    pub(crate) fn owed(&self, tools: &[String]) -> (Vec<&str>, Shorten) {
        let mut credits: Vec<&str> = Vec::new();
        let mut shorten = Shorten::Allowed;
        for tool in tools {
            if let Some(credit) = self.credits.get(tool)
                && !credits.contains(&credit.as_str())
            {
                credits.push(credit);
            }
            let entry = self.manifest.entries.get(tool);
            if entry.is_some_and(|entry| entry.shorten == Shorten::Forbidden) {
                shorten = Shorten::Forbidden;
            }
        }
        (credits, shorten)
    }

    /// [`check`] for a call, as the call's error.
    pub(crate) fn admits(&self, stage: Stage, tool: &str, subject: &Subject<'_>) -> Result<()> {
        check(&self.manifest, stage, tool, subject).map_err(|refusal| {
            #[cfg(test)]
            self.refused.lock().push(refusal.stage);
            Error::Config(format!("{}: {}", refusal.tool, refusal.why))
        })
    }

    /// Note a request the HTTP client is about to get.
    #[cfg(test)]
    pub(crate) fn note_handed(&self, request: &reqwest::Request) {
        self.handed.lock().push(Handed {
            method: request.method().to_string(),
            url: request.url().to_string(),
            headers: request.headers().clone(),
        });
    }
}
