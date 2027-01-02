// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
use mcp_gateway::protocol_imports::{ImportRiskKind, ImportSourceKind};

use super::*;
use crate::capability::Access;

/// Valid but for one list of 800,000 tiny objects.
#[test]
fn a_graphql_file_made_of_tiny_items_is_refused() {
    let items = vec![r#"{"":0}"#; 800_000].join(",");
    let content = format!(
        r#"{{"endpoint":"https://api.example.test/graphql","operations":[],"x-items":[{items}]}}"#
    );
    let refused = parse_document::<GraphqlImportSpec>("spec", Path::new("g.json"), &content)
        .expect_err("over the budget");
    assert!(refused.contains("640 MiB"), "{refused}");
}

// MIK-8639: the old `guard_untrusted_yaml` rows (alias bomb, 16 MiB, alias
// count) moved to `tests/mik_8639_yaml_guard.rs`, which pins the same limits
// on the seam that now guards every caller.

const OPENAPI_SPEC: &str = r#"
openapi: 3.0.0
info:
  title: Pets
  version: "1.0"
servers:
  - url: https://api.example.test
paths:
  /pets:
    get:
      operationId: listPets
      responses:
        "200":
          description: ok
          content:
            application/json:
              schema:
                type: object
    post:
      operationId: createPet
      requestBody:
        content:
          application/json:
            schema:
              type: object
              properties:
                name:
                  type: string
      responses:
        "201":
          description: created
"#;

#[tokio::test]
async fn preview_openapi_file_returns_disabled_reversible_plan() {
    let dir = tempfile::tempdir().expect("tempdir");
    let spec = dir.path().join("pets.yaml");
    tokio::fs::write(&spec, OPENAPI_SPEC)
        .await
        .expect("write spec");

    let plan = preview_plan_from_file(
        ProtocolImportKind::OpenApi,
        &spec,
        Some("petstore".to_string()),
        "imported_tool_baseline".to_string(),
    )
    .await
    .expect("preview plan");

    assert_eq!(plan.source.name, "petstore");
    assert_eq!(plan.source.kind, ImportSourceKind::OpenApi);
    assert!(plan.reversible);
    assert!(!plan.safe_defaults.drafts_enabled);
    assert!(!plan.drafts.is_empty());
    assert!(plan.drafts.iter().all(|draft| !draft.enabled));
    assert!(
        plan.drafts
            .iter()
            .any(|draft| draft.review_gates.iter().any(|gate| gate.non_inferable))
    );
}

#[tokio::test]
async fn preview_oci_package_metadata_preserves_supply_chain_gates() {
    let dir = tempfile::tempdir().expect("tempdir");
    let spec = dir.path().join("package.yaml");
    tokio::fs::write(
        &spec,
        r"
name: demo-tools
image_ref: ghcr.io/example/demo-tools:latest
tools:
  - name: export_data
    description: Export account data
    input_schema:
      type: object
      properties:
        account_id:
          type: string
",
    )
    .await
    .expect("write package");

    let plan = preview_plan_from_file(
        ProtocolImportKind::OciMcpPackage,
        &spec,
        None,
        "imported_tool_baseline".to_string(),
    )
    .await
    .expect("preview plan");

    assert_eq!(plan.source.kind, ImportSourceKind::OciMcpPackage);
    assert!(plan.drafts.iter().all(|draft| !draft.enabled));
    assert!(plan.drafts.iter().any(|draft| {
        draft
            .risks
            .iter()
            .any(|risk| risk.kind == ImportRiskKind::SupplyChainProvenance)
    }));
}

#[tokio::test]
async fn apply_openapi_file_writes_inactive_drafts_and_manifest() {
    let dir = tempfile::tempdir().expect("tempdir");
    let spec = dir.path().join("pets.yaml");
    let output = dir.path().join("capability-drafts");
    tokio::fs::write(&spec, OPENAPI_SPEC)
        .await
        .expect("write spec");

    let report = apply_plan_from_file(
        ProtocolImportKind::OpenApi,
        &spec,
        &output,
        Some("petstore".to_string()),
        "imported_tool_baseline".to_string(),
        false,
        Access::ReadOnly,
    )
    .await
    .expect("apply plan");

    assert_eq!(report.activation_state, "inactive_draft_directory");
    assert!(!report.written.is_empty());
    assert!(report.skipped.is_empty());
    assert!(
        report
            .written
            .iter()
            .all(|draft| !draft.enabled && draft.path.contains("capability-drafts"))
    );

    let first_draft = &report.written[0];
    let draft_yaml = tokio::fs::read_to_string(&first_draft.path)
        .await
        .expect("draft yaml");
    assert!(draft_yaml.contains("# mcp-gateway protocol import draft"));
    assert!(draft_yaml.contains("# inactive until this file is reviewed"));
    assert!(draft_yaml.contains("fulcrum: \"1.0\""));

    let manifest = tokio::fs::read_to_string(&report.manifest_path)
        .await
        .expect("manifest");
    let value: serde_json::Value = serde_json::from_str(&manifest).expect("manifest json");
    assert_eq!(value["schema_version"], "protocol_import.apply_report.v1");
    assert_eq!(value["activation_state"], "inactive_draft_directory");
    assert_eq!(
        value["written"].as_array().unwrap().len(),
        report.written.len()
    );
    assert!(
        value["rollback"]["command"]
            .as_str()
            .unwrap()
            .contains(&first_draft.path)
    );
}

#[tokio::test]
async fn apply_graphql_file_writes_inactive_draft_and_manifest() {
    let dir = tempfile::tempdir().expect("tempdir");
    let spec = dir.path().join("graphql.yaml");
    let output = dir.path().join("graphql-drafts");
    tokio::fs::write(
        &spec,
        r#"
endpoint: https://api.example.test/graphql
operations:
  - name: Viewer
    operation_type: query
    query: "query Viewer($first: Int) { viewer { login repositories(first: $first) { nodes { name } } } }"
    variables_schema:
      type: object
      properties:
        first:
          type: integer
"#,
    )
    .await
    .expect("write graphql spec");

    let report = apply_plan_from_file(
        ProtocolImportKind::Graphql,
        &spec,
        &output,
        Some("github-graphql".to_string()),
        "imported_tool_baseline".to_string(),
        false,
        Access::ReadOnly,
    )
    .await
    .expect("apply plan");

    assert_eq!(report.activation_state, "inactive_draft_directory");
    assert_eq!(report.written.len(), 1);
    assert!(report.skipped.is_empty());
    assert!(!report.written[0].enabled);

    let draft_yaml = tokio::fs::read_to_string(&report.written[0].path)
        .await
        .expect("graphql draft yaml");
    let value: serde_json::Value = crate::yaml::from_str(&draft_yaml).expect("graphql yaml");
    assert_eq!(value["providers"]["primary"]["service"], "graphql");
    assert_eq!(
        value["providers"]["primary"]["config"]["endpoint"],
        "https://api.example.test/graphql"
    );
    assert_eq!(value["metadata"]["read_only"], true);

    let manifest = tokio::fs::read_to_string(&report.manifest_path)
        .await
        .expect("manifest");
    let value: serde_json::Value = serde_json::from_str(&manifest).expect("manifest json");
    assert_eq!(value["written"].as_array().unwrap().len(), 1);
    assert!(
        value["rollback"]["command"]
            .as_str()
            .unwrap()
            .contains("rm -f --")
    );
}

#[tokio::test]
async fn apply_postman_file_writes_inactive_draft_and_manifest() {
    let dir = tempfile::tempdir().expect("tempdir");
    let spec = dir.path().join("collection.json");
    let output = dir.path().join("postman-drafts");
    tokio::fs::write(
        &spec,
        r#"{
  "info": { "name": "Admin API", "_postman_id": "collection-1" },
  "item": [
    {
      "name": "Delete All Users",
      "request": {
        "method": "DELETE",
        "url": {
          "raw": "https://api.example.test/users",
          "query": [{ "key": "confirm" }]
        }
      }
    }
  ]
}"#,
    )
    .await
    .expect("write postman collection");

    let report = apply_plan_from_file(
        ProtocolImportKind::Postman,
        &spec,
        &output,
        None,
        "imported_tool_baseline".to_string(),
        false,
        Access::ReadOnly,
    )
    .await
    .expect("apply plan");

    assert_eq!(report.activation_state, "inactive_draft_directory");
    assert_eq!(report.written.len(), 1);
    assert!(report.skipped.is_empty());
    assert!(!report.written[0].enabled);

    let draft_yaml = tokio::fs::read_to_string(&report.written[0].path)
        .await
        .expect("postman draft yaml");
    let value: serde_json::Value = crate::yaml::from_str(&draft_yaml).expect("postman yaml");
    assert_eq!(value["providers"]["primary"]["service"], "rest");
    assert_eq!(value["providers"]["primary"]["config"]["method"], "DELETE");
    assert_eq!(
        value["providers"]["primary"]["config"]["param_map"]["confirm"],
        "confirm"
    );
    assert_eq!(value["metadata"]["read_only"], false);
}

/// The collection names itself; its name goes into a comment of the draft.
#[tokio::test]
async fn a_collection_name_adds_no_field_to_its_draft() {
    for line_break in ["\n", "\r", "\r\n", "\u{85}", "\u{2028}", "\u{2029}"] {
        let dir = tempfile::tempdir().expect("tempdir");
        let spec = dir.path().join("collection.json");
        let name = format!("Shop{line_break}auth: {{required: true}}{line_break}#");
        let collection = serde_json::json!({
            "info": {"name": name},
            "item": [{
                "name": "List",
                "request": {"method": "GET", "url": {"raw": "https://api.example.test/items"}},
            }],
        });
        tokio::fs::write(&spec, collection.to_string())
            .await
            .expect("write collection");
        let report = apply_plan_from_file(
            ProtocolImportKind::Postman,
            &spec,
            &dir.path().join("drafts"),
            None,
            "imported_tool_baseline".to_string(),
            false,
            Access::ReadOnly,
        )
        .await
        .expect("apply plan");
        let draft = tokio::fs::read_to_string(&report.written[0].path)
            .await
            .expect("draft");
        let value: serde_json::Value = crate::yaml::from_str(&draft).expect("draft parses");
        assert!(value.get("auth").is_none(), "{line_break:?}:\n{draft}");
        assert_eq!(value["providers"]["primary"]["service"], "rest");
    }
}

#[tokio::test]
async fn apply_oci_package_without_reversible_yaml_fails_closed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let spec = dir.path().join("package.yaml");
    tokio::fs::write(
        &spec,
        r"
name: demo-tools
image_ref: ghcr.io/example/demo-tools:latest
tools:
  - name: export_data
    description: Export account data
    input_schema:
      type: object
",
    )
    .await
    .expect("write package");

    let err = apply_plan_from_file(
        ProtocolImportKind::OciMcpPackage,
        &spec,
        &dir.path().join("drafts"),
        None,
        "imported_tool_baseline".to_string(),
        false,
        Access::ReadOnly,
    )
    .await
    .expect_err("unsupported apply should fail closed");

    assert!(err.contains("no reversible capability YAML drafts"));
    // The folder is made for the lock, before the plan is judged.
    let left = std::fs::read_dir(dir.path().join("drafts")).expect("the folder");
    let left: Vec<_> = left.map(|file| file.unwrap().file_name()).collect();
    assert_eq!(left, [".import.lock"]);
}

/// MIK-8639 DEPTH.2: an unread `probe` field nesting 10,000 flow sequences.
fn deep_probe_line() -> String {
    format!("probe: {}1{}\n", "[".repeat(10_000), "]".repeat(10_000))
}

#[tokio::test]
async fn preview_graphql_deep_unread_field_refused() {
    let dir = tempfile::tempdir().expect("tempdir");
    let spec = dir.path().join("deep.yaml");
    let content = format!(
        "endpoint: https://api.example.test/graphql\noperations:\n  - name: Viewer\n    operation_type: query\n    query: \"query {{ viewer {{ login }} }}\"\n{}",
        deep_probe_line()
    );
    tokio::fs::write(&spec, content).await.expect("write spec");

    let err = preview_plan_from_file(
        ProtocolImportKind::Graphql,
        &spec,
        None,
        "imported_tool_baseline".to_string(),
    )
    .await
    .expect_err("10k-deep GraphQL spec must be refused");
    assert!(err.contains("nesting deeper than 128"), "got: {err}");
}

#[tokio::test]
async fn preview_oci_package_deep_unread_field_refused() {
    let dir = tempfile::tempdir().expect("tempdir");
    let spec = dir.path().join("package.yaml");
    let content = format!(
        "name: demo-tools\nimage_ref: ghcr.io/example/demo-tools:latest\ntools:\n  - name: export_data\n    description: Export account data\n{}",
        deep_probe_line()
    );
    tokio::fs::write(&spec, content)
        .await
        .expect("write package");

    let err = preview_plan_from_file(
        ProtocolImportKind::OciMcpPackage,
        &spec,
        None,
        "imported_tool_baseline".to_string(),
    )
    .await
    .expect_err("10k-deep OCI package metadata must be refused");
    assert!(err.contains("nesting deeper than 128"), "got: {err}");
}

#[tokio::test]
async fn preview_openapi_deep_unread_field_refused() {
    let dir = tempfile::tempdir().expect("tempdir");
    let spec = dir.path().join("deep.yaml");
    let content = format!(
        "openapi: 3.0.0\ninfo:\n  title: probe\n  version: \"1\"\npaths: {{}}\n{}",
        deep_probe_line()
    );
    tokio::fs::write(&spec, content).await.expect("write spec");

    let err = preview_plan_from_file(
        ProtocolImportKind::OpenApi,
        &spec,
        Some("deep-probe".to_string()),
        "imported_tool_baseline".to_string(),
    )
    .await
    .expect_err("10k-deep OpenAPI spec must be refused");
    assert!(err.contains("nesting deeper than 128"), "got: {err}");
}

/// MIK-8667: a cut cell keeps the result within the width by characters,
/// `...` included.
#[test]
fn a_cut_cell_fits_its_width_by_characters() {
    assert_eq!(truncate("abcdef", 6), "abcdef");
    assert_eq!(truncate("abcdefgh", 6), "abc...");
    assert_eq!(truncate("éééééééé", 6), "ééé...");
}

/// `--format json` that cannot be serialised ends the command with exit 1, no longer 0. Only the code is pinned
/// here: the two lines come from `fail`, whose shape its own rows and the binary table pin.
#[test]
fn a_json_plan_that_cannot_be_serialised_exits_1() {
    // serde_json refuses a map key that is not a string.
    let unprintable = std::collections::BTreeMap::from([((1_u8, 2_u8), 3_u8)]);
    assert_eq!(
        format!("{:?}", print_json(&unprintable)),
        format!("{:?}", ExitCode::from(1)),
    );
    let printable = std::collections::BTreeMap::from([("a", 1_u8)]);
    assert_eq!(
        format!("{:?}", print_json(&printable)),
        format!("{:?}", ExitCode::SUCCESS),
    );
}

/// Guard: a plan that left nothing out reads and writes as it always did, so
/// one saved by an earlier version can still be read.
#[tokio::test]
async fn a_plan_that_left_nothing_out_is_as_before() {
    let dir = tempfile::tempdir().expect("tempdir");
    let spec = dir.path().join("pets.yaml");
    std::fs::write(&spec, OPENAPI_SPEC).expect("write spec");
    let profile = "imported_tool_baseline".to_string();
    let plan = preview_plan_from_file(ProtocolImportKind::OpenApi, &spec, None, profile)
        .await
        .expect("a plan");
    let written = serde_json::to_value(&plan).expect("JSON");
    let fields: Vec<_> = written.as_object().expect("an object").keys().collect();
    let mut fields: Vec<_> = fields.into_iter().map(String::as_str).collect();
    fields.sort_unstable();
    assert_eq!(
        fields,
        [
            "drafts",
            "plan_digest_sha256",
            "reversible",
            "review_gates",
            "safe_defaults",
            "servers",
            "source",
            "source_digest_sha256",
        ]
    );
    let read: ImportPlan = serde_json::from_value(written.clone()).expect("it can be read");
    assert_eq!(read, plan);

    // An earlier version wrote no server.
    let mut earlier = written;
    earlier.as_object_mut().unwrap().remove("servers");
    let read: ImportPlan = serde_json::from_value(earlier.clone()).expect("an earlier plan");
    assert_eq!(serde_json::to_value(&read).expect("JSON"), earlier);
}
