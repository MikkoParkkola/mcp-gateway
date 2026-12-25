// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Kits: a program learned for one repeated job, with what it needs and the
//! evidence it was kept on. One YAML file each, read at start.
//!
//! A kit adds no rights. Its program's calls are the caller's own, and it is
//! shown only to a caller who can see every tool it uses. It is set aside
//! while a tool it was tested on has another shape.

use std::path::Path;

use regex::Regex;
use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::protocol::Tool;

/// A kit file larger than this is not read.
const MAX_FILE: u64 = 256 * 1024;

/// One tool a kit's program calls.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct KitTool {
    /// `server:tool`.
    pub(crate) tool: String,
    /// [`shape_of`] the tool the kit was tested on. Without one the kit does
    /// not notice a change of shape.
    #[serde(default)]
    pub(crate) shape: Option<String>,
}

/// A kit as its file states it.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Kit {
    pub(crate) name: String,
    pub(crate) description: String,
    /// Whole job texts this kit does with no model at all. Named groups
    /// become arguments.
    #[serde(default)]
    pub(crate) jobs: Vec<String>,
    /// JSON Schema of the program's `args`.
    #[serde(default)]
    pub(crate) input_schema: Value,
    pub(crate) tools: Vec<KitTool>,
    /// What the answer means, for the model that reads it.
    #[serde(default)]
    pub(crate) notes: Option<String>,
    pub(crate) program: String,
    /// What it was kept on: runs, successes and cost, on jobs it was not
    /// tuned on. Shown to operators, never judged here.
    #[serde(default)]
    #[allow(
        dead_code,
        reason = "read by the operator and the learner, kept so a file round-trips"
    )]
    pub(crate) evidence: Value,
    #[serde(skip)]
    patterns: Vec<Regex>,
}

/// The kits this gateway loaded.
#[derive(Default)]
pub(crate) struct Kits(Vec<Kit>);

/// The SHA-256 of a tool's input and output schemas.
pub(crate) fn shape_of(tool: &Tool) -> String {
    crate::hashing::canonical_json_sha256(&json!([tool.input_schema, tool.output_schema]))
}

impl Kits {
    /// Read every `*.yaml` in `dir`. A file that does not read is named in
    /// the log and left out; the others still load.
    pub(crate) fn load(dir: &Path) -> Self {
        let entries = match std::fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(error) => {
                tracing::warn!(dir = %dir.display(), %error, "The kits directory cannot be read");
                return Self::default();
            }
        };
        let mut files: Vec<_> = entries
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "yaml"))
            .collect();
        files.sort();
        let mut kits: Vec<Kit> = Vec::new();
        for path in files {
            let read = Kit::read(&path).and_then(|kit| {
                if kits.iter().any(|other| other.name == kit.name) {
                    return Err(format!("another file already names the kit '{}'", kit.name));
                }
                Ok(kit)
            });
            match read {
                Ok(kit) => kits.push(kit),
                Err(reason) => {
                    tracing::warn!(file = %path.display(), %reason, "This kit is left out");
                }
            }
        }
        tracing::info!(count = kits.len(), "Kits loaded");
        Self(kits)
    }

    pub(crate) fn get(&self, name: &str) -> Option<&Kit> {
        self.0.iter().find(|kit| kit.name == name)
    }

    /// The one kit whose job pattern is the whole of `job`, and the arguments
    /// the text gives it. Two kits that both fit decide nothing.
    pub(crate) fn for_job(&self, job: &str) -> Option<(&Kit, Value)> {
        let mut fits = self
            .0
            .iter()
            .filter_map(|kit| kit.arguments_in(job).map(|arguments| (kit, arguments)));
        let first = fits.next()?;
        fits.next().is_none().then_some(first)
    }

    /// Kits for a search, best first: one that does the whole job, then those
    /// that share words with it.
    pub(crate) fn matching(&self, query: &str) -> Vec<&Kit> {
        let words: Vec<String> = query
            .split(|c: char| !c.is_alphanumeric())
            .filter(|word| word.len() > 2)
            .map(str::to_lowercase)
            .collect();
        let mut found: Vec<(usize, &Kit)> = self
            .0
            .iter()
            .filter_map(|kit| {
                if kit.arguments_in(query).is_some() {
                    return Some((usize::MAX, kit));
                }
                let text = format!("{} {}", kit.name, kit.description).to_lowercase();
                let hits = words.iter().filter(|word| text.contains(*word)).count();
                // Half the words, so one common word does not bring a kit up.
                (hits > 0 && hits * 2 >= words.len()).then_some((hits, kit))
            })
            .collect();
        found.sort_by_key(|(hits, _)| std::cmp::Reverse(*hits));
        found.into_iter().map(|(_, kit)| kit).take(3).collect()
    }
}

impl Kit {
    fn read(path: &Path) -> Result<Self, String> {
        let size = std::fs::metadata(path).map_err(|e| e.to_string())?.len();
        if size > MAX_FILE {
            return Err(format!("larger than {MAX_FILE} bytes"));
        }
        let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
        Self::parse(&text)
    }

    pub(super) fn parse(text: &str) -> Result<Self, String> {
        let mut kit: Self = crate::yaml::from_str(text).map_err(|e| e.to_string())?;
        let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_');
        if kit.name.is_empty() || kit.name.len() > 64 || !kit.name.chars().all(plain) {
            return Err("the name must be letters, digits, '-' and '_'".to_owned());
        }
        if kit.tools.iter().any(|t| !t.tool.contains(':')) {
            return Err("each tool must be named as server:tool".to_owned());
        }
        gateway_program::check(&kit.program).map_err(|e| e.to_string())?;
        kit.patterns = kit
            .jobs
            .iter()
            .map(|job| {
                regex::RegexBuilder::new(&format!("^(?:{})$", job.trim()))
                    .case_insensitive(true)
                    .size_limit(256 * 1024)
                    .build()
                    .map_err(|e| e.to_string())
            })
            .collect::<Result<_, _>>()?;
        Ok(kit)
    }

    /// The arguments `job` gives, when one of the patterns is all of it.
    fn arguments_in(&self, job: &str) -> Option<Value> {
        let job = job.trim();
        self.patterns.iter().find_map(|pattern| {
            let found = pattern.captures(job)?;
            let mut out = Map::new();
            for name in pattern.capture_names().flatten() {
                if let Some(group) = found.name(name) {
                    out.insert(name.to_owned(), self.typed(name, group.as_str().trim())?);
                }
            }
            Some(Value::Object(out))
        })
    }

    /// `text` as the type `input_schema` gives `name`; `None` if it is not one.
    fn typed(&self, name: &str, text: &str) -> Option<Value> {
        let kind = self
            .input_schema
            .get("properties")
            .and_then(|p| p.get(name))
            .and_then(|p| p.get("type"))
            .and_then(Value::as_str);
        match kind {
            Some("integer") => text.replace(',', "").parse::<i64>().ok().map(Value::from),
            Some("number") => text.replace(',', "").parse::<f64>().ok().map(Value::from),
            _ => Some(Value::from(text)),
        }
    }

    /// The kit as `gateway_search` shows it.
    pub(crate) fn listing(&self, query: &str) -> Value {
        let mut out = json!({
            "kit": self.name,
            "description": self.description,
            "arguments": self.arguments_in(query).unwrap_or_else(|| self.input_schema.clone()),
        });
        if let Some(notes) = &self.notes {
            out["notes"] = notes.as_str().into();
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KARMA: &str = r#"
name: user-karma
description: The karma of a forum user
jobs:
  - 'what is the karma of (?P<user>\w+)\?'
  - 'top (?P<count>[\d,]+) of (?P<user>\w+)'
input_schema:
  type: object
  properties: {user: {type: string}, count: {type: integer}}
tools: [{tool: "forum:user"}]
program: |
  return call("forum:user", id=args["user"])["karma"]
"#;

    fn kits(texts: &[&str]) -> Kits {
        Kits(texts.iter().map(|t| Kit::parse(t).unwrap()).collect())
    }

    #[test]
    fn a_job_text_gives_the_arguments() {
        let kits = kits(&[KARMA]);
        let (kit, arguments) = kits.for_job("What is the karma of dang? ").unwrap();
        assert_eq!(
            (kit.name.as_str(), arguments),
            ("user-karma", json!({"user": "dang"}))
        );
        let (_, arguments) = kits.for_job("top 1,200 of dang").unwrap();
        assert_eq!(arguments, json!({"user": "dang", "count": 1200}));
        // Only the whole text counts: more was asked than the kit does.
        assert!(
            kits.for_job("What is the karma of dang? Then email it")
                .is_none()
        );
        assert!(kits.for_job("top 99999999999999999999 of dang").is_none());
    }

    #[test]
    fn two_kits_that_fit_decide_nothing() {
        let other = KARMA.replace("name: user-karma", "name: other");
        assert!(
            kits(&[KARMA, &other])
                .for_job("What is the karma of dang?")
                .is_none()
        );
    }

    #[test]
    fn a_search_finds_a_kit_by_its_words() {
        let kits = kits(&[KARMA]);
        assert_eq!(kits.matching("karma forum").len(), 1);
        assert!(kits.matching("weather in Oslo").is_empty());
        let shown = kits
            .get("user-karma")
            .unwrap()
            .listing("What is the karma of dang?");
        assert_eq!(shown["arguments"], json!({"user": "dang"}));
        assert!(shown.get("program").is_none());
    }

    #[test]
    fn a_broken_kit_is_refused() {
        for (from, to) in [
            ("name: user-karma", "name: '../x'"),
            ("return call", "import os; return call"),
            ("(?P<user>\\w+)\\?", "(?P<user>\\w+"),
            ("forum:user\"}", "user\"}"),
            ("description:", "surprise: 1\ndescription:"),
        ] {
            let text = KARMA.replacen(from, to, 1);
            assert_ne!(text, KARMA);
            // An unknown import is a run-time error, not a syntax one.
            let refused = Kit::parse(&text).is_err();
            assert_eq!(refused, !to.contains("import os"), "{to}");
        }
    }
}
