// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A request that asks a third party to load an address the caller
//! chose says so, per parameter, in the definition; the description a client
//! reads is generated from that marker; and a walk over every shipped
//! definition finds each address-shaped property that has no valid answer.
//!
//! The walk is a prompt, not a proof: a differently named parameter or an
//! address inside free text is not listed.

use std::path::Path;

use serde_json::{Map, Value, json};

use super::CapabilityDefinition;
use super::address_marker::{
    MARKER_KEY, ServiceLoads, address_properties, loaded_addresses, service_loads,
    unanswered_address_properties,
};

/// A string property carrying `marker` under the marker key.
fn marked(marker: Value) -> Value {
    let mut property = Map::new();
    property.insert("type".to_owned(), json!("string"));
    property.insert(MARKER_KEY.to_owned(), marker);
    Value::Object(property)
}

/// A REST capability with two description paragraphs and the given input
/// properties; `path` is where the request puts its parameters.
fn capability(name: &str, properties: &Value, path: &str) -> CapabilityDefinition {
    let input = json!({"type": "object", "properties": properties});
    let yaml = format!(
        "fulcrum: \"1.0\"\nname: {name}\ndescription: |\n  Lead paragraph of the capability.\n\n  Second paragraph.\nschema:\n  input: {}\nproviders:\n  primary:\n    service: rest\n    config:\n      base_url: https://api.example.com\n      path: {path}\n      method: GET\nauth:\n  required: false\n  type: none\nmetadata:\n  read_only: true\n",
        serde_json::to_string(&input).expect("the input serialises")
    );
    crate::yaml::from_str(&yaml).expect("the synthetic definition parses")
}

fn description(def: &CapabilityDefinition) -> String {
    def.to_mcp_tool()
        .description
        .expect("a capability tool carries a description")
}

/// Every capability definition under `root`; the directories, entries and
/// files that cannot be listed, read or parsed, named, when any cannot. Every
/// `.yaml` file under the shipped root is a capability, so none is skipped.
fn walk(root: &Path) -> Result<Vec<CapabilityDefinition>, Vec<String>> {
    let mut found = Vec::new();
    let mut bad = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(error) => {
                bad.push(format!("{}: {error}", dir.display()));
                continue;
            }
        };
        for entry in entries {
            let path = match entry {
                Ok(entry) => entry.path(),
                Err(error) => {
                    bad.push(format!("{}: an entry: {error}", dir.display()));
                    continue;
                }
            };
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|e| e == "yaml") {
                match std::fs::read_to_string(&path) {
                    Err(error) => bad.push(format!("{}: {error}", path.display())),
                    Ok(text) => match crate::yaml::from_str::<CapabilityDefinition>(&text) {
                        Ok(def) => found.push(def),
                        Err(error) => bad.push(format!("{}: {error}", path.display())),
                    },
                }
            }
        }
    }
    if bad.is_empty() { Ok(found) } else { Err(bad) }
}

/// The shipped definitions, or `None` outside a repository checkout.
fn shipped() -> Option<Vec<CapabilityDefinition>> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("capabilities");
    if !root.exists() {
        crate::test_wait::skip_or_fail("the capabilities directory of a repository checkout");
        return None;
    }
    let defs = walk(&root).unwrap_or_else(|bad| panic!("unreadable definitions: {bad:?}"));
    assert!(
        defs.len() > 100,
        "the walk saw the full set: {}",
        defs.len()
    );
    Some(defs)
}

fn marker_of(defs: &[CapabilityDefinition], name: &str, property: &str) -> Option<ServiceLoads> {
    let def = defs
        .iter()
        .find(|def| def.name == name)
        .unwrap_or_else(|| panic!("{name} ships"));
    service_loads(&def.schema.input["properties"][property])
        .unwrap_or_else(|e| panic!("{name}.{property}: {e}"))
}

/// Fails if one shipped marker is removed.
#[test]
fn every_address_property_answers() {
    let Some(defs) = shipped() else { return };
    let mut listed = 0;
    let mut unanswered = Vec::new();
    for def in &defs {
        listed += address_properties(&def.schema.input).len();
        for property in unanswered_address_properties(def) {
            unanswered.push(format!("{}.{property}", def.name));
        }
    }
    assert!(
        listed >= 10,
        "the walk lists the shipped address properties: {listed}"
    );
    assert!(
        unanswered.is_empty(),
        "each needs `{MARKER_KEY}`: {unanswered:?}"
    );
    // The inventory for whoever owns an egress policy, from the markers:
    // `cargo test every_address_property_answers -- --nocapture` prints it.
    let mut inventory = Vec::new();
    for def in &defs {
        for (property, loads) in loaded_addresses(def) {
            inventory.push(format!("{}.{property} {loads:?}", def.name));
        }
    }
    inventory.sort();
    eprintln!(
        "addresses a request asks a service to load:\n{}",
        inventory.join("\n")
    );
}

/// Fails if a missing walk root reads as an empty corpus.
#[test]
fn a_missing_root_fails_the_walk() {
    let dir = tempfile::tempdir().expect("a temp dir");
    let bad = walk(&dir.path().join("absent")).expect_err("a missing root fails the walk");
    assert!(bad.iter().any(|line| line.contains("absent")), "{bad:?}");
}

/// Fails if an unset marker is treated as `not_asked`.
#[test]
fn a_new_address_property_must_answer() {
    let def = capability("fetcher", &json!({"url": {"type": "string"}}), "/x");
    assert_eq!(unanswered_address_properties(&def), vec!["url".to_owned()]);
    // Each detection signal on its own, with a neutral name: format, a
    // described address, an example address.
    let signals = capability(
        "signals",
        &json!({
            "callback": {"type": "string", "format": "uri"},
            "reference": {"type": "string", "description": "see https://example.com/x"},
            "sample": {"type": "string", "examples": ["http://example.com/y"]},
            "title": {"type": "string"}
        }),
        "/x",
    );
    assert_eq!(
        unanswered_address_properties(&signals),
        vec![
            "callback".to_owned(),
            "reference".to_owned(),
            "sample".to_owned()
        ]
    );
}
/// Fails if the parser reads leniently.
#[test]
fn an_invalid_marker_fails() {
    for bad in [
        json!("load_and_runn"),
        json!("fetch"),
        json!(true),
        json!(""),
        json!(null),
        json!(" load"),
        json!("Load_And_Run"),
        json!("NOT_ASKED"),
    ] {
        assert!(
            service_loads(&marked(bad.clone())).is_err(),
            "{bad} is not a marker"
        );
    }
    let def = capability("typo", &json!({"url": marked(json!("fetch"))}), "/x");
    assert_eq!(unanswered_address_properties(&def), vec!["url".to_owned()]);
    // An invalid marker reads as the stronger wording, never as `not_asked`.
    assert!(
        description(&def).contains(&runs_line("url")),
        "{}",
        description(&def)
    );
    // A marker is checked on any property, not only an address-shaped one.
    let neutral = capability("typo2", &json!({"target": marked(json!("fetch"))}), "/x");
    assert_eq!(
        unanswered_address_properties(&neutral),
        vec!["target".to_owned()]
    );
    assert_eq!(service_loads(&json!({"type": "string"})), Ok(None));
    assert_eq!(
        service_loads(&marked(json!("not_asked"))),
        Ok(Some(ServiceLoads::NotAsked))
    );
    assert_eq!(
        service_loads(&marked(json!("load"))),
        Ok(Some(ServiceLoads::Load))
    );
    assert_eq!(
        service_loads(&marked(json!("load_and_run"))),
        Ok(Some(ServiceLoads::LoadAndRun))
    );
}

/// Fails if names match lower-case only or by substring.
#[test]
fn camel_case_and_snake_case_names_are_listed() {
    let input = json!({"properties": {
        "iconUrl": {"type": "string"},
        "targetUri": {"type": "string"},
        "page_URL": {"type": "string"},
        "image_url": {"type": "string"},
        "target_uri": {"type": "string"},
        "url": {"type": "string"},
        "callback": {"type": "string", "format": "uri"},
        "reference": {"type": "string", "description": "see https://example.com/x"},
        "sample": {"type": "string", "examples": ["http://example.com/y"]},
        "page-href": {"type": "string"},
        "media_links": {"type": "array", "items": {"type": "string"}},
        "mirror_uris": {"type": "array", "items": {"type": "string"}},
        "help_link": {"type": "string"},
        "curl_flags": {"type": "string"},
        "hurl": {"type": "string"},
        "linkedin_id": {"type": "string"},
        "unfurl_links": {"type": "boolean"}
    }});
    let mut listed = address_properties(&input);
    listed.sort();
    let mut expected: Vec<String> = [
        "callback",
        "iconUrl",
        "image_url",
        "media_links",
        "mirror_uris",
        "help_link",
        "page-href",
        "page_URL",
        "reference",
        "sample",
        "target_uri",
        "targetUri",
        "url",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect();
    expected.sort();
    assert_eq!(listed, expected);
}

/// Fails if the name is read as the evidence.
#[test]
fn the_name_is_not_the_evidence() {
    let unmarked = capability(
        "wayback_save",
        &json!({"url": {"type": "string"}}),
        "/save/{url}",
    );
    assert!(loaded_addresses(&unmarked).is_empty());
    let marked_one = capability("page_viewer", &json!({"url": marked(json!("load"))}), "/v");
    assert_eq!(
        loaded_addresses(&marked_one),
        vec![("url".to_owned(), ServiceLoads::Load)]
    );
}

/// Fails if array properties are skipped.
#[test]
fn array_properties_are_listed_and_worded() {
    let mut urls = marked(json!("load"));
    urls["type"] = json!("array");
    urls["items"] = json!({"type": "string"});
    let def = capability("multi", &json!({ "urls": urls }), "/m");
    assert_eq!(
        address_properties(&def.schema.input),
        vec!["urls".to_owned()]
    );
    assert!(description(&def).contains("each address in `urls`"));
    assert!(description(&def).contains(
        "This request asks the service to load each address in `urls` from its own network.\n"
    ));
}

/// Fails if one of these markers is removed.
#[test]
fn the_known_loads_are_marked() {
    let Some(defs) = shipped() else { return };
    for (name, property, expected) in [
        ("wayback_save", "url", ServiceLoads::LoadAndRun),
        ("screenshot_url", "url", ServiceLoads::LoadAndRun),
        ("firecrawl_scrape", "url", ServiceLoads::LoadAndRun),
        ("tavily_extract", "urls", ServiceLoads::LoadAndRun),
        ("image_to_text", "image_url", ServiceLoads::Load),
        ("audio_transcribe", "audio_url", ServiceLoads::Load),
    ] {
        assert_eq!(
            marker_of(&defs, name, property),
            Some(expected),
            "{name}.{property}"
        );
        // The inventory carries it too, and so does the description.
        let def = defs.iter().find(|d| d.name == name).expect("ships");
        assert!(
            loaded_addresses(def).contains(&(property.to_owned(), expected)),
            "{name}.{property} is in the inventory"
        );
        let sentence = sentence_for(def, property, expected);
        assert!(description(def).contains(&sentence), "{name}: {sentence}");
    }
}

/// Fails if one of these is marked `load`.
#[test]
fn the_known_not_asked_are_marked() {
    let Some(defs) = shipped() else { return };
    for (name, property) in [
        ("wayback_availability", "url"),
        ("wayback_cdx", "url"),
        ("video_download", "video_url"),
        ("trawl_extract", "url"),
        ("linear_create_webhook", "url"),
        ("linear_attach_url", "url"),
        ("linear_attach_url", "iconUrl"),
        ("linear_create_issue", "displayIconUrl"),
        ("notion_create_page", "cover_url"),
    ] {
        assert_eq!(
            marker_of(&defs, name, property),
            Some(ServiceLoads::NotAsked),
            "{name}.{property}"
        );
    }
}

/// Fails if the inventory is built from the heuristic.
#[test]
fn the_inventory_comes_from_the_markers() {
    // A neutral name the heuristic does not list: the marker still counts.
    let def = capability("neutral", &json!({"target": marked(json!("load"))}), "/n");
    assert!(address_properties(&def.schema.input).is_empty());
    assert_eq!(
        loaded_addresses(&def),
        vec![("target".to_owned(), ServiceLoads::Load)]
    );
    // An invalid marker is listed as the stronger answer, never dropped.
    let typo = capability("typo", &json!({"target": marked(json!("fetch"))}), "/n");
    assert_eq!(
        loaded_addresses(&typo),
        vec![("target".to_owned(), ServiceLoads::LoadAndRun)]
    );
    // The description follows the markers too, not the name heuristic.
    assert!(description(&def).contains(&loads_line("target")));
    assert!(description(&typo).contains(&runs_line("target")));
    let run = capability(
        "run",
        &json!({"target": marked(json!("load_and_run"))}),
        "/n",
    );
    assert!(description(&run).contains(&runs_line("target")));
    // The key clients read is pinned by its literal name.
    assert_eq!(MARKER_KEY, "service_loads_address");
}

fn loads_line(property: &str) -> String {
    format!(
        "This request asks the service to load the address in `{property}` from its own network."
    )
}

fn runs_line(property: &str) -> String {
    format!(
        "This request asks the service to load the address in `{property}` from its own network, and the service may run what it loads."
    )
}

/// The sentence the description carries for one property marked `load` or
/// `load_and_run`.
fn sentence_for(def: &CapabilityDefinition, property: &str, loads: ServiceLoads) -> String {
    let array = def.schema.input["properties"][property]["type"] == json!("array");
    let what = if array {
        format!("each address in `{property}`")
    } else {
        format!("the address in `{property}`")
    };
    let run = if loads == ServiceLoads::LoadAndRun {
        ", and the service may run what it loads"
    } else {
        ""
    };
    format!("This request asks the service to load {what} from its own network{run}.")
}

/// Fails if the sentence goes after the first line instead of the first
/// sentence (and if the generation is dropped).
#[test]
fn the_description_says_it() {
    let Some(defs) = shipped() else { return };
    for (name, expected) in [
        ("wayback_save", runs_line("url")),
        ("screenshot_url", runs_line("url")),
        ("firecrawl_scrape", runs_line("url")),
        ("image_to_text", loads_line("image_url")),
    ] {
        let def = defs.iter().find(|d| d.name == name).expect("ships");
        assert!(description(def).contains(&expected), "{name}");
    }
    let tavily = defs
        .iter()
        .find(|d| d.name == "tavily_extract")
        .expect("ships");
    assert!(description(tavily).contains(
        "load each address in `urls` from its own network, and the service may run what it loads."
    ));
    // Every shipped marked property, not only the named ones.
    for def in &defs {
        for (property, loads) in loaded_addresses(def) {
            let expected = sentence_for(def, &property, loads);
            assert!(
                description(def).contains(&expected),
                "{}.{property}",
                def.name
            );
        }
    }
    // Properties in sorted order, each on its own line after the first
    // sentence, inside the first paragraph.
    let def = capability(
        "two",
        &json!({"b_url": marked(json!("load")), "a_url": marked(json!("load_and_run"))}),
        "/t",
    );
    let text = description(&def);
    let first_break = text.find('\n').expect("a first line");
    let a = text.find(&runs_line("a_url")).expect("a_url is named");
    let b = text.find(&loads_line("b_url")).expect("b_url is named");
    assert!(first_break < a && a < b, "{text}");
    assert!(b < text.find("\n\n").expect("two paragraphs"), "{text}");
    // Exactly: the first sentence, then one line per sentence, sorted.
    assert!(
        text.starts_with(&format!(
            "Lead paragraph of the capability.\n{}\n{}\n\n",
            runs_line("a_url"),
            loads_line("b_url")
        )),
        "{text}"
    );
    // A first sentence that wraps across lines is not split.
    let mut wrapped = capability("wrapped", &json!({"url": marked(json!("load"))}), "/w");
    wrapped.description =
        "Lead sentence that wraps\nonto a second line. More text.\n\nNext.".into();
    let text = description(&wrapped);
    assert!(
        text.contains(&format!("onto a second line.\n{}", loads_line("url"))),
        "{text}"
    );
}

/// Fails if the sentence goes at the end of the first paragraph.
#[test]
fn the_sentence_survives_search_detail() {
    use crate::gateway::search_disclosure::{one_line_purpose, when_to_use};

    let def = capability("one", &json!({"url": marked(json!("load"))}), "/o");
    let text = description(&def);
    assert!(when_to_use(&text).contains(&loads_line("url")), "L1");
    assert!(!one_line_purpose(&text).contains("This request"), "L0");
    assert!(text.contains(&loads_line("url")), "L2 and the listing");
    // A short opening sentence, then a first paragraph past the L1 cap.
    let mut long = capability("long", &json!({"url": marked(json!("load"))}), "/l");
    long.description = format!("Short lead. {}\n\nNext.", "filler words ".repeat(30));
    let text = description(&long);
    assert!(text.find("\n\n").expect("two paragraphs") > 280, "{text}");
    assert!(when_to_use(&text).contains(&loads_line("url")), "{text}");
    // Every shipped marked definition, wayback_save (whose first paragraph
    // is longer than the L1 cap) among them.
    let Some(defs) = shipped() else { return };
    let mut checked = Vec::new();
    for def in &defs {
        let text = description(def);
        for (property, loads) in loaded_addresses(def) {
            let expected = sentence_for(def, &property, loads);
            assert!(
                when_to_use(&text).contains(&expected),
                "{}.{property} L1",
                def.name
            );
            assert!(
                !one_line_purpose(&text).contains("This request"),
                "{} L0",
                def.name
            );
            checked.push(def.name.clone());
        }
    }
    assert!(checked.contains(&"wayback_save".to_owned()), "{checked:?}");
}

/// Fails if unknown property keys are stripped.
#[test]
fn the_marker_is_in_the_advertised_schema() {
    let mut input = json!({
        "type": "object",
        "properties": {"url": marked(json!("load_and_run"))},
        "anyOf": [{"required": ["url"]}]
    });
    input["properties"]["url"]["type"] = json!("string");
    let mut def = capability("alt", &json!({}), "/a");
    def.schema.input = input;
    let tool = def.to_mcp_tool();
    assert!(
        tool.input_schema.get("anyOf").is_none(),
        "the alternatives are hidden from the client"
    );
    assert_eq!(
        tool.input_schema["properties"]["url"][MARKER_KEY],
        json!("load_and_run")
    );
    let Some(defs) = shipped() else { return };
    let save = defs
        .iter()
        .find(|d| d.name == "wayback_save")
        .expect("ships");
    assert_eq!(
        save.to_mcp_tool().input_schema["properties"]["url"][MARKER_KEY],
        json!("load_and_run")
    );
}

/// Fails if a sentence is appended for every address property.
#[test]
fn not_asked_changes_nothing() {
    let asked = capability("same", &json!({"url": marked(json!("not_asked"))}), "/s");
    let unmarked = capability("same", &json!({"url": {"type": "string"}}), "/s");
    assert_eq!(description(&asked), description(&unmarked));
    assert!(!description(&asked).contains("from its own network"));
}

/// Fails if a reachability filter is added.
#[test]
fn a_bound_and_a_schema_only_input_answer_alike() {
    let input = json!({"url": {"type": "string"}});
    let bound = capability("bound", &input, "/save/{url}");
    let schema_only = capability("schema_only", &input, "/static");
    assert_eq!(
        unanswered_address_properties(&bound),
        vec!["url".to_owned()]
    );
    assert_eq!(
        unanswered_address_properties(&schema_only),
        vec!["url".to_owned()]
    );
}

/// Fails if the walk skips an unparseable capability silently.
#[test]
fn an_unreadable_definition_fails_the_walk() {
    let dir = tempfile::tempdir().expect("a temp dir");
    std::fs::write(
        dir.path().join("broken.yaml"),
        "name: broken\nproviders: [unclosed\n",
    )
    .expect("the file writes");
    let bad = walk(dir.path()).expect_err("an unparseable capability fails the walk");
    assert!(
        bad.iter().any(|line| line.contains("broken.yaml")),
        "{bad:?}"
    );
}
