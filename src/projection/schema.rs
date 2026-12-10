// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Projection schema (MIK-3530 / MIK-3531).
//!
//! The gateway proxies the union of many heterogeneous backend tool surfaces
//! (linear, github, gws-*, slack, ...). The same concept wears different
//! field names across them — an "actor" is `assignee.email` on one backend,
//! `user.login` on another, `organizer.email` on a third. This module defines a
//! small canonical vocabulary (actor, subject, `env_time`, url, body) as
//! per-field source paths, which the projection engine maps a backend
//! response onto so agents see consistent fields.

use serde::{Deserialize, Serialize};

/// Per-field source paths for projecting an actor: assignee / author /
/// organizer / sender / user. Each field is the dotted JSON path into the
/// backend payload that supplies the corresponding canonical field (e.g.
/// `email: Some("assignee.email")`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActorSpec {
    /// Source path for the actor's stable identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Source path for the actor's display name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// Source path for the actor's email address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Source path for the actor's handle / login / username.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handle: Option<String>,
}

/// Per-field source paths for projecting a subject: the primary entity a tool
/// result is about (issue, PR, event, message, ...).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubjectSpec {
    /// Source path for the subject's stable identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Source path for the subject's title.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Source path for the subject's kind (e.g. `issue`, `pull_request`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
}

/// Per-field source paths for projecting an entity's timestamps.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvTimeSpec {
    /// Source path for the creation timestamp.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created: Option<String>,
    /// Source path for the last-updated timestamp.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated: Option<String>,
}

/// Per-field source paths for projecting a URL.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UrlSpec {
    /// Source path for the link target.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub href: Option<String>,
    /// Source path for the link's display label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// Per-field source paths for projecting a body.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BodySpec {
    /// Source path for the body text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    /// Source path for the format hint (e.g. `markdown`, `plain`, `html`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
}

/// Declarative, **per-field** mapping from canonical fields to source paths in a
/// backend response. A `None` bucket means "this backend does not expose that
/// concept"; within a bucket, a `None` field means that specific canonical
/// field has no source.
///
/// Per-field (rather than per-bucket) mapping is deliberate: the motivating
/// cases are leaf mappings such as `assignee.email` → the actor's email and
/// `user.login` → the actor's handle, which a single path-per-bucket spec could
/// not express.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectionSpec {
    /// Field mapping for the actor bucket.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<ActorSpec>,
    /// Field mapping for the subject bucket.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<SubjectSpec>,
    /// Field mapping for the `env_time` bucket.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_time: Option<EnvTimeSpec>,
    /// Field mapping for the url bucket.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<UrlSpec>,
    /// Field mapping for the body bucket.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<BodySpec>,
}

#[cfg(tp3)]
#[cfg(test)]
mod tests {
    use super::{ActorSpec, ProjectionSpec, SubjectSpec};
    use serde_json::json;

    #[test]
    fn empty_spec_serializes_to_an_empty_object() {
        // skip_serializing_if = none means an all-default value is `{}`.
        assert_eq!(
            serde_json::to_value(ProjectionSpec::default()).unwrap(),
            json!({})
        );
    }

    #[test]
    fn projection_spec_round_trips() {
        // Leaf mappings: assignee.email -> actor email, user.login -> actor handle.
        let spec = ProjectionSpec {
            actor: Some(ActorSpec {
                email: Some("assignee.email".into()),
                handle: Some("user.login".into()),
                ..Default::default()
            }),
            subject: Some(SubjectSpec {
                title: Some("issue.title".into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let json = serde_json::to_value(&spec).unwrap();
        assert_eq!(
            json,
            json!({
                "actor": {"email": "assignee.email", "handle": "user.login"},
                "subject": {"title": "issue.title"}
            })
        );
        let back: ProjectionSpec = serde_json::from_value(json).unwrap();
        assert_eq!(spec, back);
    }
}
