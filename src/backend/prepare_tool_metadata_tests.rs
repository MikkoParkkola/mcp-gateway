// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `prepare_tool_metadata` cases, split out of `tests.rs` to keep that file
//! under the line-count ceiling.
use super::*;

// --- MIK-7214.HEADER.8 — tools violating an `x-mcp-header` constraint are
// excluded from `tools/list`, on the same tool-metadata path as the
// destructive-annotation gate.

fn tool_with_schema(name: &str, input_schema: serde_json::Value) -> Tool {
    let mut tool = sample_tool(name);
    tool.input_schema = input_schema;
    tool
}

#[test]
fn prepare_tool_metadata_keeps_a_well_formed_annotation() {
    // GIVEN one tool whose `x-mcp-header` meets every constraint
    let mut tools = vec![tool_with_schema(
        "search",
        json!({"type": "object", "properties": {
            "tenant": {"type": "string", "x-mcp-header": "Tenant"}
        }}),
    )];

    // WHEN the tool-metadata path filters the list
    prepare_tool_metadata(
        "beeper",
        &std::collections::BTreeMap::new(),
        crate::backend::Judging::Judge,
        &mut tools,
    );

    // THEN it survives
    assert_eq!(tools.len(), 1);
    assert_eq!(tools[0].name, "search");
}

#[test]
fn prepare_tool_metadata_drops_only_the_violating_tool() {
    // GIVEN a valid tool beside one annotating a `number` property
    let mut tools = vec![
        tool_with_schema("keep", json!({"type": "object", "properties": {}})),
        tool_with_schema(
            "drop",
            json!({"type": "object", "properties": {
                "ratio": {"type": "number", "x-mcp-header": "Ratio"}
            }}),
        ),
    ];

    prepare_tool_metadata(
        "beeper",
        &std::collections::BTreeMap::new(),
        crate::backend::Judging::Judge,
        &mut tools,
    );

    // THEN exclusion is per-tool, never per-backend
    assert_eq!(tools.len(), 1);
    assert_eq!(tools[0].name, "keep");
}

/// Validates names across schema levels. Red if a nested case-insensitive duplicate stays listed.
#[test]
fn a_nested_duplicate_header_name_excludes_the_tool() {
    let mut tools = vec![
        sample_tool("keep"),
        tool_with_schema(
            "drop",
            json!({"type": "object", "properties": {
                "tenant": {"type": "string", "x-mcp-header": "Tenant"},
                "filter": {"type": "object", "properties": {
                    "tenant": {"type": "string", "x-mcp-header": "tenant"}
                }}
            }}),
        ),
    ];

    prepare_tool_metadata(
        "beeper",
        &std::collections::BTreeMap::new(),
        crate::backend::Judging::Judge,
        &mut tools,
    );

    assert_eq!(
        tools
            .iter()
            .map(|tool| tool.name.as_str())
            .collect::<Vec<_>>(),
        ["keep"]
    );
}

/// Applies the existing unsupported-number rule recursively. Red if a nested invalid declaration stays listed.
#[test]
fn a_nested_invalid_declaration_excludes_the_tool() {
    let mut tools = vec![
        sample_tool("keep"),
        tool_with_schema(
            "drop",
            json!({"type": "object", "properties": {
                "filter": {"type": "object", "properties": {
                    "ratio": {"type": "number", "x-mcp-header": "Ratio"}
                }}
            }}),
        ),
    ];

    prepare_tool_metadata(
        "beeper",
        &std::collections::BTreeMap::new(),
        crate::backend::Judging::Judge,
        &mut tools,
    );

    assert_eq!(
        tools
            .iter()
            .map(|tool| tool.name.as_str())
            .collect::<Vec<_>>(),
        ["keep"]
    );
}

/// Ignores schema levels beyond the mirror bound. Red if a deep unannotated tool is excluded.
#[test]
fn a_deep_schema_without_mirrors_stays_listed() {
    let mut schema = json!({"type": "object", "properties": {}});
    for _ in 0..40 {
        schema = json!({"type": "object", "properties": {"nested": schema}});
    }
    let mut tools = vec![sample_tool("keep"), tool_with_schema("deep", schema)];

    prepare_tool_metadata(
        "beeper",
        &std::collections::BTreeMap::new(),
        crate::backend::Judging::Judge,
        &mut tools,
    );

    assert_eq!(
        tools
            .iter()
            .map(|tool| tool.name.as_str())
            .collect::<Vec<_>>(),
        ["keep", "deep"]
    );
}

#[test]
fn prepare_tool_metadata_drops_a_crlf_injection_attempt() {
    let mut tools = vec![tool_with_schema(
        "inject",
        json!({"type": "object", "properties": {
            "tenant": {"type": "string", "x-mcp-header": "T\r\nX-Injected: 1"}
        }}),
    )];

    prepare_tool_metadata(
        "beeper",
        &std::collections::BTreeMap::new(),
        crate::backend::Judging::Judge,
        &mut tools,
    );

    assert!(
        tools.is_empty(),
        "a control character must exclude the tool"
    );
}

#[test]
fn prepare_tool_metadata_drops_a_nested_duplicate_annotation() {
    // GIVEN a nested property that reuses a top-level header name, case aside
    let mut tools = vec![tool_with_schema(
        "dup",
        json!({"type": "object", "properties": {
            "tenant": {"type": "string", "x-mcp-header": "Tenant"},
            "filter": {"type": "object", "properties": {
                "tenant": {"type": "string", "x-mcp-header": "tenant"}
            }}
        }}),
    )];

    // WHEN the list goes through the tool-metadata path
    prepare_tool_metadata(
        "beeper",
        &std::collections::BTreeMap::new(),
        crate::backend::Judging::Judge,
        &mut tools,
    );

    // THEN the repeat one level down excludes the tool, like a top-level repeat
    assert!(
        tools.is_empty(),
        "a header name repeated across schema levels must exclude the tool"
    );
}

#[test]
fn prepare_tool_metadata_leaves_unannotated_tools_untouched() {
    let mut tools = vec![sample_tool("plain"), sample_tool("also_plain")];

    prepare_tool_metadata(
        "beeper",
        &std::collections::BTreeMap::new(),
        crate::backend::Judging::Judge,
        &mut tools,
    );

    assert_eq!(tools.len(), 2);
}

#[test]
fn prepare_tool_metadata_excludes_and_annotates_in_one_pass() {
    // GIVEN a violating tool beside one that needs its hints inferred
    let mut tools = vec![
        tool_with_schema(
            "bad",
            json!({"type": "object", "properties": {
                "tenant": {"type": "string", "x-mcp-header": "Tenant Id"}
            }}),
        ),
        tool_with_schema("get_thing", json!({"type": "object"})),
    ];

    // WHEN the single tool-metadata entry point runs
    prepare_tool_metadata(
        "beeper",
        &std::collections::BTreeMap::new(),
        crate::backend::Judging::Judge,
        &mut tools,
    );

    // THEN both steps happened: neither caller can get one without the other
    assert_eq!(tools.len(), 1);
    assert_eq!(tools[0].name, "get_thing");
    assert_eq!(
        tools[0].annotations.as_ref().and_then(|a| a.read_only_hint),
        Some(true)
    );
}

// --- MIK-7216.IDEM.1 — the backend-tool classification, pinned on the real
// function. Unannotated / `readOnlyHint:false` / a read-looking name are
// side-effecting (ADR-012 A1 deny default); an explicit `readOnlyHint:true`
// or `idempotentHint:true` grants resend permission. Admission never reads
// annotations: see `idempotency_config_tests` in `config/features/idempotency.rs`.
// Wire-level cases live in `src/gateway/router/direct_adr012_tests.rs`.

fn annotated(name: &str, read_only: Option<bool>, idempotent: Option<bool>) -> Tool {
    let mut tool = sample_tool(name);
    tool.annotations = Some(crate::protocol::ToolAnnotations {
        read_only_hint: read_only,
        idempotent_hint: idempotent,
        ..Default::default()
    });
    tool
}

#[test]
fn prepare_tool_metadata_grants_resend_only_to_explicit_hints() {
    // GIVEN one tool per annotation shape, including a read-looking mutation
    let mut tools = vec![
        sample_tool("unannotated"),
        sample_tool("get_and_increment"),
        annotated("read_true", Some(true), None),
        annotated("read_false", Some(false), None),
        annotated("idempotent_only", None, Some(true)),
        annotated("idempotent_false", None, Some(false)),
    ];

    // WHEN the tool-metadata entry point classifies them
    let prepared = prepare_tool_metadata(
        "beeper",
        &std::collections::BTreeMap::new(),
        crate::backend::Judging::Judge,
        &mut tools,
    );

    // THEN only an explicit true hint grants permission; idempotentHint:true
    // without readOnlyHint is permitted for resend (the gateway does not
    // require both), and everything else is side-effecting
    let mut permitted: Vec<&str> = prepared
        .resend_permitted
        .iter()
        .map(String::as_str)
        .collect();
    permitted.sort_unstable();
    assert_eq!(permitted, ["idempotent_only", "read_true"]);
}

/// MIK-8393 R5: the cache's set admits only an explicit `readOnlyHint: true`.
/// `get_status` is unannotated and reads as a getter by name, so a set read
/// after normalisation would admit it; an idempotent write is retry-safe and
/// still a write.
#[test]
fn prepare_tool_metadata_admits_to_the_cache_only_a_declared_read() {
    let mut tools = vec![
        sample_tool("get_status"),
        annotated("read_true", Some(true), None),
        annotated("read_false", Some(false), None),
        annotated("idempotent_write", Some(false), Some(true)),
        annotated("idempotent_only", None, Some(true)),
    ];
    let prepared = prepare_tool_metadata(
        "beeper",
        &std::collections::BTreeMap::new(),
        crate::backend::Judging::Judge,
        &mut tools,
    );
    let admitted: Vec<&str> = prepared
        .read_only_declared
        .iter()
        .map(String::as_str)
        .collect();
    assert_eq!(admitted, ["read_true"]);
}

/// The set the UI reads `class_source` from: an explicit `readOnlyHint`
/// either way is declared, an omitted one is not, and it is read before the
/// inference fills the omitted ones. A name with one declaring occurrence
/// counts as declared, as the preview counts it.
#[test]
fn prepare_tool_metadata_records_which_read_hints_were_declared() {
    let mut tools = vec![
        sample_tool("get_status"),
        annotated("read_true", Some(true), None),
        annotated("read_false", Some(false), None),
        annotated("idempotent_only", None, Some(true)),
        sample_tool("twice"),
        annotated("twice", Some(true), None),
    ];
    let prepared = prepare_tool_metadata(
        "beeper",
        &std::collections::BTreeMap::new(),
        crate::backend::Judging::Judge,
        &mut tools,
    );
    let mut declared: Vec<&str> = prepared.hint_declared.iter().map(String::as_str).collect();
    declared.sort_unstable();
    assert_eq!(declared, ["read_false", "read_true", "twice"]);
}
