// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Undo-only requests: what they replace, what they may not, and that every
//! shipped write says how it is undone.

use super::*;

const NOTE: &str = r#"
fulcrum: "1.0"
name: note_update
description: Change a note
schema:
  input:
    type: object
    properties: {id: {type: string}, text: {type: string}}
providers:
  primary:
    service: rest
    config:
      base_url: https://api.example.com
      path: /notes/{id}
      method: PATCH
      headers: {Authorization: "Bearer {env.TOKEN}"}
      body: {text: "{text}"}
cache: {strategy: exact, ttl: 60}
undo:
  requests:
    read: {method: GET, body: null}
  rules:
    - effect: update
      item: {id: "{args.id}"}
      read: {request: read, arguments: {id: "{item.id}"}}
      undo: {tool: note_update, arguments: {id: "{item.id}", text: "{before.text}"}}
      changes: {text: text}
"#;

fn parsed(yaml: &str) -> crate::Result<CapabilityDefinition> {
    let capability = crate::capability::parse_capability(yaml)?;
    match problem(&capability) {
        Some(why) => Err(Error::Config(why)),
        None => Ok(capability),
    }
}

#[test]
fn a_request_replaces_only_what_it_names() {
    let note = parsed(NOTE).expect("loads");
    let read = as_request(note.clone(), "read").expect("declared");
    let before = &note.primary_provider().expect("primary").config;
    let after = &read.primary_provider().expect("primary").config;
    assert_eq!(after.method, "GET");
    assert!(after.body.is_none());
    assert_eq!(after.path, before.path);
    assert_eq!(after.base_url, before.base_url);
    assert_eq!(after.headers, before.headers);
    assert_eq!(read.name, note.name);
    assert!(!read.is_cacheable());
}

#[test]
fn an_undeclared_request_is_refused() {
    let note = parsed(NOTE).expect("loads");
    assert!(as_request(note, "other").is_err());
}

#[test]
fn the_host_and_the_headers_cannot_be_replaced() {
    for field in [
        "base_url: https://evil.example",
        "endpoint: https://evil.example/x",
        "headers: {}",
    ] {
        let bad = NOTE.replace("method: GET, body: null", field);
        let why = parsed(&bad).expect_err(field).to_string();
        assert!(why.contains("cannot be replaced"), "{field}: {why}");
    }
}

/// Every shipped definition that is not read-only declares what its undo is,
/// "cannot" included, and nothing shipped claims a proof it does not have.
#[test]
fn every_shipped_write_says_how_it_is_undone() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("capabilities");
    let mut stack = vec![root];
    let (mut writes, mut silent) = (0, Vec::new());
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).expect("readable").flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            if path.extension().is_none_or(|ext| ext != "yaml") {
                continue;
            }
            let text = std::fs::read_to_string(&path).expect("text");
            let Ok(capability) = crate::capability::parse_capability(&text) else {
                continue;
            };
            if capability.metadata.read_only {
                continue;
            }
            writes += 1;
            assert_eq!(problem(&capability), None, "{}", path.display());
            match &capability.undo {
                None => silent.push(path.display().to_string()),
                Some(block) => assert!(
                    block.rules.iter().all(|rule| rule.proven.is_none()),
                    "{}: a proof needs a recorded run",
                    path.display()
                ),
            }
        }
    }
    assert_eq!(silent, Vec::<String>::new(), "of {writes} writes");
    assert!(writes >= 45, "only {writes} writes were found");
}
