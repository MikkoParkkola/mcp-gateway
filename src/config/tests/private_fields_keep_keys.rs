// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Fields that are crate-private Rust items still load from their YAML and
//! JSON keys: making a field private must not make serde drop its key.

use super::*;
use crate::projection::{ProjectionMode, Role};

/// Load YAML through the production loader (figment + validation).
fn load(yaml: &str) -> Result<Config> {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("gateway.yaml");
    write_owner_only(&path, yaml).expect("write config");
    Config::load(Some(&path))
}

/// `meta_mcp.projection_mode` carries every mode into the loaded config.
#[test]
fn meta_mcp_projection_mode_key_lands_for_every_mode() {
    for (text, expected) in [
        ("off", ProjectionMode::Off),
        ("on", ProjectionMode::On),
        ("experimental", ProjectionMode::Experimental),
    ] {
        let cfg = load(&format!("meta_mcp:\n  projection_mode: {text}\n"))
            .unwrap_or_else(|e| panic!("projection_mode {text} must load: {e}"));
        assert_eq!(cfg.meta_mcp.projection_mode, expected, "{text}");
    }
    assert_eq!(
        Config::default().meta_mcp.projection_mode,
        ProjectionMode::Off,
        "unset stays off"
    );
}

/// A capability file's `projection:` block lands in the definition.
#[test]
fn capability_projection_key_lands() {
    let capability = crate::capability::parse_capability(
        r"
name: projection_probe
description: Probe for the projection key
providers:
  primary:
    service: rest
    config:
      base_url: https://api.example.test
      path: /probe
      method: GET
projection:
  actor:
    email: assignee.email
    handle: user.login
  subject:
    title: issue.title
",
    )
    .expect("the capability parses");
    let spec = capability.projection.expect("the projection key lands");
    let actor = spec.actor.expect("the actor bucket lands");
    assert_eq!(actor.email.as_deref(), Some("assignee.email"));
    assert_eq!(actor.handle.as_deref(), Some("user.login"));
    assert_eq!(
        spec.subject
            .expect("the subject bucket lands")
            .title
            .as_deref(),
        Some("issue.title")
    );
}

/// A tool's `role` and `projection` keys land when read off the wire.
#[test]
fn tool_role_and_projection_keys_land() {
    let tool: crate::protocol::Tool = serde_json::from_value(serde_json::json!({
        "name": "probe",
        "inputSchema": {},
        "role": "selector",
        "projection": {"actor": {"email": "assignee.email"}},
    }))
    .expect("the tool parses");
    assert_eq!(tool.role, Some(Role::Selector));
    assert_eq!(
        tool.projection
            .expect("the projection key lands")
            .actor
            .expect("the actor bucket lands")
            .email
            .as_deref(),
        Some("assignee.email")
    );
}
