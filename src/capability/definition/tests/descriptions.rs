// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Defaults, schema field extraction and tool descriptions.

use super::*;

#[test]
fn test_default_values() {
    let config: AuthConfig = serde_json::from_str("{}").unwrap();
    assert!(!config.required);
    assert!(config.auth_type.is_empty());
}

#[test]
fn to_mcp_tool_without_tags_uses_plain_description() {
    let cap = make_capability("test_tool", "A test tool", vec![]);
    let tool = cap.to_mcp_tool();
    assert_eq!(tool.name, "test_tool");
    assert_eq!(tool.description, Some("A test tool".to_string()));
}

#[test]
fn to_mcp_tool_with_tags_appends_keywords_suffix() {
    let cap = make_capability("search_tool", "Web search", vec!["search", "web", "brave"]);
    let tool = cap.to_mcp_tool();
    let desc = tool.description.unwrap();
    assert!(desc.starts_with("Web search"));
    assert!(desc.contains("[keywords: search, web, brave]"));
}

#[test]
fn to_mcp_tool_single_tag_formats_correctly() {
    let cap = make_capability("weather", "Get weather", vec!["forecast"]);
    let tool = cap.to_mcp_tool();
    assert_eq!(
        tool.description,
        Some("Get weather [keywords: forecast]".to_string())
    );
}

#[test]
fn to_mcp_tool_read_only_capability_has_protocol_annotations() {
    let mut cap = make_capability("weather", "Get weather", vec!["forecast"]);
    cap.metadata.read_only = true;

    let annotations = cap
        .to_mcp_tool()
        .annotations
        .expect("capability tools should be annotated");

    assert_eq!(annotations.read_only_hint, Some(true));
    assert_eq!(annotations.destructive_hint, Some(false));
    assert_eq!(annotations.idempotent_hint, Some(true));
    assert_eq!(annotations.open_world_hint, Some(true));
}

#[test]
fn to_mcp_tool_write_capability_uses_conservative_defaults() {
    let cap = make_capability("submit_form", "Submit a form", vec!["form"]);

    let annotations = cap
        .to_mcp_tool()
        .annotations
        .expect("capability tools should be annotated");

    assert_eq!(annotations.read_only_hint, Some(false));
    assert_eq!(annotations.destructive_hint, Some(true));
    assert_eq!(annotations.idempotent_hint, Some(false));
    assert_eq!(annotations.open_world_hint, Some(true));
}

#[test]
fn to_mcp_tool_capability_metadata_can_override_annotation_defaults() {
    let mut cap = make_capability("start_scan", "Start a scan", vec!["security"]);
    cap.metadata.destructive = Some(false);
    cap.metadata.idempotent = Some(false);
    cap.metadata.open_world = Some(false);

    let annotations = cap
        .to_mcp_tool()
        .annotations
        .expect("capability tools should be annotated");

    assert_eq!(annotations.read_only_hint, Some(false));
    assert_eq!(annotations.destructive_hint, Some(false));
    assert_eq!(annotations.idempotent_hint, Some(false));
    assert_eq!(annotations.open_world_hint, Some(false));
}

#[test]
fn build_description_with_empty_tags_is_plain() {
    let cap = make_capability("no_tags", "Plain description", vec![]);
    assert_eq!(cap.build_description(), "Plain description");
}

#[test]
fn build_description_with_tags_includes_all_tags() {
    let cap = make_capability("multi", "Desc", vec!["a", "b", "c"]);
    assert_eq!(cap.build_description(), "Desc [keywords: a, b, c]");
}

// ── extract_schema_fields ─────────────────────────────────────────────

#[test]
fn extract_schema_fields_returns_empty_for_null_schema() {
    // GIVEN: null JSON value (default schema)
    // WHEN: extracting fields
    // THEN: empty vec
    let fields = extract_schema_fields(&serde_json::Value::Null);
    assert!(fields.is_empty());
}

#[test]
fn extract_schema_fields_extracts_property_names() {
    // GIVEN: schema with `symbol` and `exchange` properties
    // WHEN: extracting fields
    // THEN: both property names are present
    let schema = serde_json::json!({
        "type": "object",
        "properties": {
            "symbol": { "type": "string" },
            "exchange": { "type": "string" }
        }
    });
    let fields = extract_schema_fields(&schema);
    assert!(fields.contains(&"symbol".to_string()));
    assert!(fields.contains(&"exchange".to_string()));
}

#[test]
fn extract_schema_fields_includes_property_description_words() {
    // GIVEN: schema where property has a description
    // WHEN: extracting fields
    // THEN: words from property description are included
    let schema = serde_json::json!({
        "type": "object",
        "properties": {
            "symbol": { "type": "string", "description": "Stock ticker symbol" }
        }
    });
    let fields = extract_schema_fields(&schema);
    assert!(fields.contains(&"symbol".to_string()));
    assert!(fields.contains(&"stock".to_string()));
    assert!(fields.contains(&"ticker".to_string()));
}

#[test]
fn extract_schema_fields_includes_top_level_description_words() {
    // GIVEN: schema with a top-level description
    // WHEN: extracting fields
    // THEN: words from the top-level description are included
    let schema = serde_json::json!({
        "type": "object",
        "description": "Market data query",
        "properties": {}
    });
    let fields = extract_schema_fields(&schema);
    assert!(fields.contains(&"market".to_string()));
    assert!(fields.contains(&"data".to_string()));
    assert!(fields.contains(&"query".to_string()));
}

#[test]
fn extract_schema_fields_deduplicates_tokens() {
    // GIVEN: schema where "symbol" appears as property name AND in description
    // WHEN: extracting fields
    // THEN: "symbol" appears only once
    let schema = serde_json::json!({
        "type": "object",
        "properties": {
            "symbol": { "type": "string", "description": "The symbol to look up" }
        }
    });
    let fields = extract_schema_fields(&schema);
    let count = fields.iter().filter(|f| f.as_str() == "symbol").count();
    assert_eq!(count, 1, "symbol should appear exactly once");
}

#[test]
fn extract_schema_fields_lowercases_tokens() {
    // GIVEN: schema with mixed-case property name
    // WHEN: extracting fields
    // THEN: all tokens are lowercase
    let schema = serde_json::json!({
        "type": "object",
        "properties": {
            "StockSymbol": { "type": "string", "description": "A TICKER value" }
        }
    });
    let fields = extract_schema_fields(&schema);
    assert!(fields.iter().all(|f| f == &f.to_lowercase()));
    assert!(fields.contains(&"stocksymbol".to_string()));
    assert!(fields.contains(&"ticker".to_string()));
    assert!(fields.contains(&"value".to_string()));
}

// ── build_description with schema ─────────────────────────────────────

fn make_capability_with_schema(
    name: &str,
    description: &str,
    tags: Vec<&str>,
    input: serde_json::Value,
) -> CapabilityDefinition {
    CapabilityDefinition {
        attribution: None,
        fulcrum: "1.0".to_string(),
        name: name.to_string(),
        description: description.to_string(),
        schema: SchemaDefinition {
            input,
            output: serde_json::Value::Null,
        },
        providers: ProvidersConfig::default(),
        auth: AuthConfig::default(),
        cache: CacheConfig::default(),
        metadata: CapabilityMetadata {
            tags: tags.into_iter().map(ToString::to_string).collect(),
            ..CapabilityMetadata::default()
        },
        transform: crate::transform::TransformConfig::default(),
        response_transform: crate::transform::TransformConfig::default(),
        projection: None,
        webhooks: HashMap::new(),
        sha256: None,
        visible_in_states: vec![],
        undo: None,
    }
}

#[test]
fn build_description_with_schema_appends_schema_suffix() {
    // GIVEN: capability with schema containing symbol and exchange
    // WHEN: building description
    // THEN: [schema: ...] suffix is appended
    let schema = serde_json::json!({
        "type": "object",
        "properties": {
            "symbol": { "type": "string" },
            "exchange": { "type": "string" }
        }
    });
    let cap = make_capability_with_schema("stock_tool", "Get stock data", vec![], schema);
    let desc = cap.build_description();
    assert!(desc.starts_with("Get stock data"));
    assert!(desc.contains("[schema:"));
    assert!(desc.contains("symbol"));
    assert!(desc.contains("exchange"));
}

#[test]
fn build_description_with_tags_and_schema_includes_both_suffixes() {
    // GIVEN: capability with both tags and schema fields
    // WHEN: building description
    // THEN: [keywords: ...] and [schema: ...] both appear
    let schema = serde_json::json!({
        "type": "object",
        "properties": { "symbol": { "type": "string" } }
    });
    let cap = make_capability_with_schema(
        "stock_tool",
        "Get stock data",
        vec!["finance", "market"],
        schema,
    );
    let desc = cap.build_description();
    assert!(desc.contains("[keywords: finance, market]"));
    assert!(desc.contains("[schema:"));
    assert!(desc.contains("symbol"));
}

#[test]
fn build_description_without_schema_omits_schema_suffix() {
    // GIVEN: capability with tags but no schema properties
    // WHEN: building description
    // THEN: no [schema: ...] suffix
    let cap = make_capability("search", "Search tool", vec!["web"]);
    let desc = cap.build_description();
    assert!(!desc.contains("[schema:"));
}

#[test]
fn to_mcp_tool_with_schema_includes_schema_fields_in_description() {
    // GIVEN: capability with a rich input schema
    // WHEN: converting to MCP tool
    // THEN: description contains searchable schema fields
    let schema = serde_json::json!({
        "type": "object",
        "properties": {
            "symbol": { "type": "string", "description": "Stock ticker symbol" },
            "exchange": { "type": "string" },
            "price": { "type": "number" },
            "volume": { "type": "integer" }
        }
    });
    let cap = make_capability_with_schema("market_data", "Fetch market data", vec![], schema);
    let tool = cap.to_mcp_tool();

    let desc = tool.description.unwrap();
    assert!(desc.contains("symbol"), "description must contain 'symbol'");
    assert!(
        desc.contains("exchange"),
        "description must contain 'exchange'"
    );
    assert!(desc.contains("price"), "description must contain 'price'");
    assert!(desc.contains("volume"), "description must contain 'volume'");
}

#[test]
fn collect_all_schema_fields_deduplicates_across_input_and_output() {
    // GIVEN: "shared" is a property of both the input and output schemas,
    // with another property in each (listed alphabetically, so the order
    // below does not depend on map iteration order)
    // WHEN: collecting all schema fields
    // THEN: input tokens come first, "shared" appears once, in its input
    // position, and the output-only token follows
    let input = serde_json::json!({
        "type": "object",
        "properties": {
            "alpha": { "type": "string" },
            "shared": { "type": "string" }
        }
    });
    let mut cap = make_capability_with_schema("cross_schema", "Cross schema", vec![], input);
    cap.schema.output = serde_json::json!({
        "type": "object",
        "properties": {
            "beta": { "type": "string" },
            "shared": { "type": "string" }
        }
    });

    assert_eq!(
        cap.collect_all_schema_fields(),
        vec![
            "alpha".to_string(),
            "shared".to_string(),
            "beta".to_string()
        ]
    );
}

#[test]
fn test_providers_with_fallback_array() {
    let yaml = r"
primary:
  service: openai
  config:
    endpoint: https://api.openai.com/v1/chat
fallback:
  - service: anthropic
    config:
      endpoint: https://api.anthropic.com/v1/messages
  - service: groq
    config:
      endpoint: https://api.groq.com/v1/chat
";
    let providers: ProvidersConfig = crate::yaml::from_str(yaml).unwrap();
    assert!(providers.named.contains_key("primary"));
    assert_eq!(providers.fallback.len(), 2);
    assert_eq!(providers.fallback[0].service, "anthropic");
    assert_eq!(providers.fallback[1].service, "groq");
}

#[test]
fn capability_metadata_produces_consumes_chains_with_default_empty() {
    // GIVEN: no composition fields in JSON
    // WHEN: deserializing CapabilityMetadata
    // THEN: produces, consumes, chains_with all default to empty
    let meta: CapabilityMetadata = serde_json::from_str("{}").unwrap();
    assert!(meta.produces.is_empty());
    assert!(meta.consumes.is_empty());
    assert!(meta.chains_with.is_empty());
    assert_eq!(
        meta.exposure,
        crate::identity_grants::CapabilityExposure::Shared
    );
    assert!(meta.identity_owner.is_none());
}

#[test]
fn capability_metadata_deserializes_all_composition_fields() {
    // GIVEN: JSON with all three composition fields
    // WHEN: deserializing
    // THEN: fields populated correctly
    let json = r#"{
        "produces": ["teamId"],
        "consumes": ["userId"],
        "chains_with": ["linear_create_issue"]
    }"#;
    let meta: CapabilityMetadata = serde_json::from_str(json).unwrap();
    assert_eq!(meta.produces, vec!["teamId"]);
    assert_eq!(meta.consumes, vec!["userId"]);
    assert_eq!(meta.chains_with, vec!["linear_create_issue"]);
}

#[test]
fn capability_metadata_serializes_composition_fields() {
    // GIVEN: CapabilityMetadata with composition data
    // WHEN: serializing to JSON
    // THEN: all fields present
    let meta = CapabilityMetadata {
        produces: vec!["teamId".to_string()],
        consumes: vec!["userId".to_string()],
        chains_with: vec!["next_tool".to_string()],
        ..CapabilityMetadata::default()
    };
    let json = serde_json::to_value(&meta).unwrap();
    assert_eq!(json["produces"][0], "teamId");
    assert_eq!(json["consumes"][0], "userId");
    assert_eq!(json["chains_with"][0], "next_tool");
}
