// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What the program's own pack holds: every tool loads, and somebody has read
//! it.

use std::sync::Arc;

use super::check::{Stage, Subject, check};
use super::manifest::{Entry, Manifest};
use super::small_pack::parsed;
use crate::capability::{CapabilityBackend, CapabilityExecutor};

/// Row R1. A new or changed tool fails here, by name, until somebody has read
/// it and given the build script this row's output. The start stops at the
/// first bad tool, so this row names each one, with or without its hash.
#[test]
fn every_tool_in_the_pack_has_the_hash_of_its_content() {
    let pack = serde_json::from_str(super::run::PACK).expect("the pack is JSON");
    let (wrong, refused) = bad_tools(&pack);
    assert!(
        wrong.is_empty() && refused.is_empty(),
        "tools without their hash:{wrong}\ntools that do not load:{refused}"
    );
}

/// One bad tool among the good ones is enough, and only it is named.
#[test]
fn one_tool_that_does_not_load_is_named() {
    let mut pack: serde_json::Value =
        serde_json::from_str(super::run::PACK).expect("the pack is JSON");
    let text = &mut pack["files"]["datacite_clients"];
    let good = text.as_str().expect("a file is a text");
    let bad = good.replacen(
        "\n  output:\n    type: object",
        "\n  output:\n    type: array",
        1,
    );
    assert_ne!(good, bad, "premise: the tool answers with an object");
    *text = bad.into();
    let (wrong, refused) = bad_tools(&pack);
    let fault = "schema.output must be an object; this one is array";
    let named: Vec<&str> = refused.lines().filter(|line| !line.is_empty()).collect();
    assert_eq!(named.len(), 2, "{refused}");
    assert!(named[0].starts_with("datacite_clients: "), "{refused}");
    assert!(named[1].starts_with("all together: "), "{refused}");
    assert!(named.iter().all(|line| line.contains(fault)), "{refused}");
    assert!(wrong.contains("\nHASH datacite_clients "), "{wrong}");
}

/// The tools of `pack` without their hash, and those that do not load.
fn bad_tools(pack: &serde_json::Value) -> (String, String) {
    let files = pack["files"].as_object().expect("the pack has files");
    assert!(!files.is_empty(), "premise: the pack holds tools");
    let (mut wrong, mut refused, mut tools) = (String::new(), String::new(), Vec::new());
    for (name, text) in files {
        let text = text.as_str().expect("a file is a text");
        let tool = parsed(text);
        let content = serde_json::to_value(&tool).expect("a tool is JSON");
        let hash = crate::hashing::canonical_json_sha256(&content);
        let mut entry: Entry =
            serde_json::from_value(pack["entries"][name].clone()).expect("a reviewed entry");
        if entry.definition != hash {
            wrong = format!("{wrong}\nHASH {name} {hash}");
        }
        entry.definition = hash;
        let reviewed = Manifest {
            entries: [(name.clone(), entry)].into(),
        };
        if let Err(refusal) = check(&reviewed, Stage::Load, name, &Subject::File(text)) {
            refused = format!("{refused}\n{name}: {}", refusal.why);
        }
        tools.push(tool);
    }
    // The rules for the list as a whole; here the first one is named.
    let backend = CapabilityBackend::new("demo", Arc::new(CapabilityExecutor::new()));
    if let Err(error) = backend.register_capabilities(tools) {
        refused = format!("{refused}\nall together: {error}");
    }
    (wrong, refused)
}
