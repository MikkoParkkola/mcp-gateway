// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What matches what when a grant is evaluated.

use gateway_access::grant::{Agent, AgentProof, GrantReach};
use serde::{Deserialize, Serialize};

use super::raw_file::RawGrantFile;
use super::{GrantAgent, GrantScope};
use crate::capability::CapabilityDefinition;
use crate::security::{OwnedProvenAgentId, ProofSource};

/// The proven agent an exact grant names: `{source: mtls|jwt, id}`.
///
/// The source is part of the key because an mTLS subject and a JWT `sub` that
/// stringify the same are two principals. [`ProofSource`] has no `declared`
/// value, so a grant keyed to a self-declared label cannot be written.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantAgentKey {
    /// The namespace `id` belongs to.
    pub source: ProofSource,
    /// The proven id: SAN URI or bare CN for mTLS, `sub` for JWT.
    #[serde(deserialize_with = "non_empty_id")]
    pub id: String,
}

/// An empty proven id matches no caller, so a row naming one is a dead grant.
/// Refused wherever a key is read, as the CLI refuses to write one.
fn non_empty_id<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    let id = String::deserialize(deserializer)?;
    if id.trim().is_empty() {
        return Err(serde::de::Error::custom(
            "an exact agent id is empty; it would match no caller",
        ));
    }
    Ok(id)
}

impl std::fmt::Display for GrantAgentKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.source, self.id)
    }
}

impl GrantAgent {
    /// The one agent this binding names, as `gateway_access` compares it;
    /// `None` for any agent.
    pub(super) fn core(&self) -> Option<Agent<'_>> {
        match self {
            Self::Any => None,
            Self::Exact(key) => Some(Agent {
                proof: proof(key.source),
                id: &key.id,
            }),
        }
    }

    /// Whether this binding names an agent spelled `source:id`, as a grant-decision
    /// note records it (`OwnedProvenAgentId::qualified`).
    #[cfg(feature = "webui")]
    pub(super) fn matches_qualified(&self, agent: &str) -> bool {
        match self {
            Self::Any => true,
            Self::Exact(key) => agent
                .split_once(':')
                .is_some_and(|(source, id)| source == key.source.to_string() && id == key.id),
        }
    }
}

/// How an agent was proven, as `gateway_access` spells it.
const fn proof(source: ProofSource) -> AgentProof {
    match source {
        ProofSource::MutualTls => AgentProof::Certificate,
        ProofSource::VerifiedJwtSubject => AgentProof::Token,
    }
}

/// A proven caller agent, as `gateway_access` compares it.
pub(super) fn proven(agent: &OwnedProvenAgentId) -> Agent<'_> {
    Agent {
        proof: proof(agent.proof()),
        id: agent.as_str(),
    }
}

/// Why a grants file failed its typed parse; `yaml_error` is the fallback
/// parser's. The file is read once as an untyped [`Tree`].
///
/// A file holding 3.x bare `exact` rows is refused naming every one. This
/// explains a refusal and never admits a row: `GrantAgent` has no bare
/// variant for one to reach `matches` through. All rows at once, because the
/// CLI's read-modify-write goes through the same reader and N rows must not
/// cost N attempts. No source is defaulted and nothing becomes `any`: each
/// would be a guess, and both widen.
///
/// Otherwise the error is a text parse's, which alone knows line and column:
/// `serde_json`'s for a JSON file rather than YAML's view of JSON, else
/// `yaml_error`.
pub(super) fn parse_refusal(
    path: &std::path::Path,
    content: &str,
    yaml_error: &crate::yaml::Error,
) -> String {
    let tree = Tree::parse(content);
    let bare = tree.as_ref().map(Tree::bare_rows).unwrap_or_default();
    if bare.is_empty() {
        // The file is read as written first. When that fails, the parser
        // speaks through the crate's redactor (keys and positions, never a
        // value); when it succeeds, the failure is the gateway's own check,
        // whose message names grant ids and no value.
        let error = match tree {
            Some(Tree::Json(_)) => match serde_json::from_str::<RawGrantFile>(content) {
                Ok(raw) => own_check(raw),
                Err(e) => Some(json_fault(&e)),
            },
            _ => crate::yaml::from_str::<RawGrantFile>(content)
                .ok()
                .and_then(own_check),
        }
        .unwrap_or_else(|| yaml_fault(yaml_error));
        return format!(
            "failed to parse identity grants file {}: {error}",
            path.display()
        );
    }
    let rows: Vec<String> = bare
        .iter()
        .map(|(grant_id, id)| format!("grant '{grant_id}' (exact {id})"))
        .collect();
    let remainder = tree
        .and_then(Tree::remainder_error)
        .map(|e| format!(" Apart from those rows the file also fails to parse: {e}"))
        .unwrap_or_default();
    format!(
        "identity grants file {} keys {} agent binding(s) by a bare id, which does not say \
         which proof source it came from: {}. Rewrite each as `agent: !exact {{source: mtls, \
         id: <SAN URI or bare CN>}}` or `agent: !exact {{source: jwt, id: <client_id>}}` \
         (JSON: `\"agent\": {{\"exact\": {{\"source\": \"jwt\", \"id\": ...}}}}`), or as \
         `agent: any` only if every agent of that subject is meant. The gateway will not \
         choose.{remainder}",
        path.display(),
        rows.len(),
        rows.join(", "),
    )
}

/// A grants file read once as an untyped tree, in its own encoding. JSON is
/// tried first: JSON is also YAML, but the YAML parser refuses the JSON map form
/// of `exact`, so a JSON file stays JSON.
enum Tree {
    Json(serde_json::Value),
    Yaml(crate::yaml::Value),
}

impl Tree {
    fn parse(content: &str) -> Option<Self> {
        serde_json::from_str(content)
            .map(Self::Json)
            .ok()
            .or_else(|| crate::yaml::from_str(content).ok().map(Self::Yaml))
    }

    /// `(grant_id, id)` of every 3.x bare `exact` row. 3.x wrote YAML rows as
    /// a tag (`agent: !exact runner`) and JSON rows as `{"exact": "runner"}`.
    fn bare_rows(&self) -> Vec<(String, String)> {
        let named = |grant_id: Option<&str>, id: &str| {
            (
                grant_id.unwrap_or("<no grant_id>").to_owned(),
                id.to_owned(),
            )
        };
        match self {
            Self::Json(file) => json_rows(file)
                .filter_map(|row| {
                    let id = row.pointer("/agent/exact")?.as_str()?;
                    Some(named(
                        row.get("grant_id").and_then(serde_json::Value::as_str),
                        id,
                    ))
                })
                .collect(),
            Self::Yaml(file) => yaml_rows(file)
                .filter_map(|row| {
                    let id = bare_yaml_id(row)?;
                    Some(named(
                        row.get("grant_id").and_then(crate::yaml::Value::as_str),
                        id,
                    ))
                })
                .collect(),
        }
    }

    /// Why the file still fails its typed parse once the bare bindings are set
    /// aside, so a refusal naming them does not hide a second defect behind
    /// them. The rows stay (their agent read as `any`), so a row naming no one
    /// is still seen to share its id with a bare row. Parsed from a value, so
    /// it carries no line or column.
    fn remainder_error(self) -> Option<String> {
        match self {
            Self::Json(mut file) => {
                if let Some(rows) = file
                    .get_mut("grants")
                    .and_then(serde_json::Value::as_array_mut)
                {
                    for row in rows.iter_mut().filter(|row| {
                        row.pointer("/agent/exact")
                            .is_some_and(serde_json::Value::is_string)
                    }) {
                        row["agent"] = serde_json::Value::from("any");
                    }
                }
                serde_json::from_value::<RawGrantFile>(file)
                    .map_or_else(|e| Some(json_fault(&e)), own_check)
            }
            Self::Yaml(mut file) => {
                if let Some(rows) = file
                    .get_mut("grants")
                    .and_then(crate::yaml::Value::as_sequence_mut)
                {
                    for row in rows.iter_mut().filter(|row| bare_yaml_id(row).is_some()) {
                        if let Some(agent) = row.get_mut("agent") {
                            *agent = crate::yaml::Value::from("any");
                        }
                    }
                }
                crate::yaml::from_value::<RawGrantFile>(file)
                    .map_or_else(|e| Some(yaml_fault(&e)), own_check)
            }
        }
    }
}

/// The gateway's own refusal of a file that parsed: its rows' subjects
/// checked as [`super::IdentityGrantFile`]'s conversion checks them. Its
/// message names grant ids only, so it is the one forwarded whole.
fn own_check(raw: RawGrantFile) -> Option<String> {
    super::IdentityGrantFile::try_from(raw).err()
}

/// A JSON parse failure through the crate's one redactor: `serde_json`'s own
/// message can quote the value at the fault, which may be a secret (row W5),
/// and the redactor cuts exactly serde's quoting shapes. Keys, the gateway's
/// own messages and the position stay.
fn json_fault(e: &serde_json::Error) -> String {
    crate::yaml::redact_message(&e.to_string())
}

/// A YAML parse failure as the crate's YAML reader prints it, which is
/// through the same redactor already.
fn yaml_fault(e: &crate::yaml::Error) -> String {
    e.to_string()
}

fn json_rows(file: &serde_json::Value) -> impl Iterator<Item = &serde_json::Value> {
    file.get("grants")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
}

fn yaml_rows(file: &crate::yaml::Value) -> impl Iterator<Item = &crate::yaml::Value> {
    file.get("grants")
        .and_then(crate::yaml::Value::as_sequence)
        .into_iter()
        .flatten()
}

/// The id of a bare YAML row: `!exact runner` or `{exact: runner}`.
fn bare_yaml_id(row: &crate::yaml::Value) -> Option<&str> {
    match row.get("agent")? {
        crate::yaml::Value::Tagged(tagged) if tagged.tag == "exact" => tagged.value.as_str(),
        agent @ crate::yaml::Value::Mapping(_) => agent.get("exact")?.as_str(),
        _ => None,
    }
}

impl GrantScope {
    /// The scope a dispatch of `capability` requests: `Read` when its author
    /// declared it read-only, `Execute` otherwise. The declaration is the only
    /// read/write signal dispatch has, which is why there is no `Write`.
    pub(crate) fn requested_by(capability: &CapabilityDefinition) -> Self {
        if capability.metadata.read_only {
            Self::Read
        } else {
            Self::Execute
        }
    }

    /// This scope as `gateway_access` compares it.
    pub(super) const fn core(&self) -> GrantReach {
        match self {
            Self::Read => GrantReach::Read,
            Self::Execute => GrantReach::Execute,
            Self::Any => GrantReach::Any,
        }
    }
}

#[cfg(tp3)]
#[cfg(test)]
#[path = "identity_grants_matching_tests.rs"]
mod tests;
