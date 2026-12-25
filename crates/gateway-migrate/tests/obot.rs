// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Obot's catalogue, access rules and virtual servers, case by case.

mod common;
use common::{Setup, move_it, try_move};
use gateway_migrate::model::Product::Obot;

const GIT: &str = "name: Git\nentryKey: git\nruntime: uvx\nuvxConfig: {package: mcp-server-git, args: ['--repo', '${REPO}']}\nconfig:\n- {name: Repo, key: REPO, required: true, sensitive: false, usage: interpolated}\n";
const WIKI: &str = "name: Wiki\nentryKey: wiki\nruntime: remote\nremoteConfig: {fixedURL: 'https://wiki.example.com/mcp'}\ntoolPreview: [{name: ask}, {name: edit}]\n";
const BOX: &str = "name: Box\nentryKey: box\nruntime: containerized\ncontainerizedConfig: {image: 'ghcr.io/x/box:1', port: 8099, path: /mcp}\n";

#[test]
fn a_catalogue_alone_waits_for_people() {
    let m = move_it(
        Obot,
        &[("git.yaml", GIT), ("wiki.yaml", WIKI), ("box.yaml", BOX)],
        &[("REPO", "/srv/repo")],
    );
    assert_eq!(m.plan.gained, Vec::<String>::new());
    assert_eq!(m.plan.names.len(), 3);
    assert!(m.off("Box") && m.noted("ghcr.io/x/box:1"));
    assert!(!m.off("Wiki"));
    assert!(
        m.backend("Git")["command"]
            .as_str()
            .unwrap()
            .contains("uvx mcp-server-git --repo")
    );
}

#[test]
fn access_rules_and_profiles_add_up() {
    let rules = r#"{"items": [
      {"id": "r1", "displayName": "all", "subjects": [{"type": "selector", "id": "*"}], "resources": [{"type": "mcpServerCatalogEntry", "id": "git"}]},
      {"id": "r2", "subjects": [{"type": "user", "id": "7"}], "resources": [{"type": "selector", "id": "*"}]}
    ]}"#;
    let users = r#"{"items": [{"id": "7", "email": "ann@example.com", "username": "ann"}]}"#;
    let vmcp = r"
type: vmcp
entryKey: support
displayName: Support
components:
- id: c1
  name: Wiki
  mcpServerCatalogEntryKey: wiki
  toolOverrides: [{name: ask, enabled: true}, {name: edit, enabled: false}]
profiles:
- name: helpers
  subjects: [{type: group, id: helpers}]
  vmcpPermissions: {allowedComponents: {c1: {allowedTools: [ask, edit]}}}
";
    let files = [
        ("git.yaml", GIT),
        ("wiki.yaml", WIKI),
        ("rules.json", rules),
        ("users.json", users),
        ("support.yaml", vmcp),
    ];
    let setup = Setup {
        provider: Some(("https://id.example.com", "gw")),
        env: &[("REPO", "/srv/repo")],
        ..Setup::default()
    };
    let m = try_move(Obot, &files, &setup).unwrap();
    assert_eq!(m.plan.gained, Vec::<String>::new());
    let policies = m.plan.after["key_server"]["policies"]
        .as_array()
        .unwrap_or_else(|| panic!("{}", m.everything()));
    let find = |k: &str, v: &str| {
        policies
            .iter()
            .find(|p| p["match"][k] == v)
            .unwrap_or_else(|| panic!("{policies:#?}"))
    };
    let ann = find("email", "ann@example.com")["scopes"].to_string();
    assert!(ann.contains("Git") && ann.contains("Wiki"), "{ann}");
    let helpers = find("group", "helpers")["scopes"].to_string();
    assert!(
        helpers.contains("Wiki:ask") && !helpers.contains("edit"),
        "{helpers}"
    );
}
