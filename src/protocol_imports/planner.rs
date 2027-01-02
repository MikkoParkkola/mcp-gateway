// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
use serde_json::{Value, json};

use crate::capability::{Entry, OpenApiConverter, ServerAndKey, is_safe_method};
use crate::{Error, Result, hashing::sha256_hex};

use super::{
    CapabilityDraft, DraftRoute, GraphqlImportSpec, GraphqlOperationImport, GraphqlOperationType,
    ImportPlan, ImportRisk, ImportRiskKind, ImportRiskLevel, ImportSafeDefaults, ImportSource,
    ImportSourceKind, OciMcpPackageImport, OciToolImport, TrustCardActivationReview,
    TrustCardDraft, TrustCardRiskVerdict, TrustEvidenceLevel,
    helpers::{
        PostmanRequest, aggregate_gates, classify_route_risks, classify_schema_risks,
        collect_postman_requests, digest_for, empty_object_schema, gates_for_risks,
        graphql_exceeds_limits, human_title, lacks_graphql_bounds, plan_digest, policy_for_gates,
        postman_input_schema, slugify, source_kind_slug,
    },
};

/// Safe import planner for `OpenAPI`, GraphQL, Postman, and OCI MCP packages.
#[derive(Debug, Clone)]
pub struct ProtocolImportPlanner {
    context_integrity_profile: String,
    safe_defaults: ImportSafeDefaults,
}

impl Default for ProtocolImportPlanner {
    fn default() -> Self {
        Self::new()
    }
}

impl ProtocolImportPlanner {
    /// Create a planner with conservative import defaults.
    #[must_use]
    pub fn new() -> Self {
        Self {
            context_integrity_profile: "imported_tool_baseline".to_string(),
            safe_defaults: ImportSafeDefaults::default(),
        }
    }

    /// Override the context integrity profile attached to generated drafts.
    #[must_use]
    pub fn with_context_integrity_profile(mut self, profile: impl Into<String>) -> Self {
        self.context_integrity_profile = profile.into();
        self
    }

    /// Plan a safe import from `OpenAPI` or Swagger content.
    ///
    /// # Errors
    ///
    /// Returns an error if the source cannot be converted into capability YAML
    /// or if generated YAML cannot be parsed back into a draft.
    pub fn plan_openapi(&self, source_name: &str, content: &str) -> Result<ImportPlan> {
        let source_digest = digest_for(ImportSourceKind::OpenApi, content.as_bytes());
        let source = ImportSource {
            name: source_name.to_string(),
            kind: ImportSourceKind::OpenApi,
            uri: None,
            license: None,
            provenance: None,
        };
        let converted = OpenApiConverter::new().report_string(content)?;
        let mut drafts = Vec::with_capacity(converted.tools.len());

        for generated in converted.tools {
            drafts.push(self.draft_from_capability_yaml(
                &source,
                &source_digest,
                &generated.yaml,
            )?);
        }

        let plan = self.finalize_plan(source, source_digest, drafts);
        Ok(ImportPlan {
            called: ServerAndKey::new(&converted.servers, &converted.sign_in),
            not_imported: converted.not_imported,
            ..plan
        })
    }

    /// Plan a safe import from selected GraphQL operations.
    ///
    /// # Errors
    ///
    /// Returns an error when no operations are supplied.
    pub fn plan_graphql(&self, source_name: &str, spec: &GraphqlImportSpec) -> Result<ImportPlan> {
        if spec.operations.is_empty() {
            return Err(Error::Config(
                "GraphQL import requires at least one operation".to_string(),
            ));
        }

        let normalized = serde_json::to_vec(&spec).unwrap_or_default();
        let source_digest = digest_for(ImportSourceKind::Graphql, &normalized);
        let source = ImportSource {
            name: source_name.to_string(),
            kind: ImportSourceKind::Graphql,
            uri: Some(spec.endpoint.clone()),
            license: None,
            provenance: None,
        };

        let mut drafts = spec
            .operations
            .iter()
            .map(|operation| self.draft_from_graphql(&source, &source_digest, spec, operation))
            .collect::<Vec<_>>();
        drafts.sort_by(|left, right| left.id.cmp(&right.id));

        Ok(self.finalize_plan(source, source_digest, drafts))
    }

    /// Plan a safe import from a Postman collection JSON document.
    ///
    /// # Errors
    ///
    /// Returns an error if the collection cannot be parsed or contains no
    /// importable requests.
    pub fn plan_postman(&self, content: &str) -> Result<ImportPlan> {
        let (value, _): (Value, _) = crate::yaml::from_json(content).map_err(|e| {
            let why = e.json.map_or_else(|| e.yaml.to_string(), |e| e.to_string());
            Error::Config(format!("Failed to parse Postman collection: {why}"))
        })?;
        let source_name = value
            .pointer("/info/name")
            .and_then(Value::as_str)
            .unwrap_or("postman-collection");
        let title = value.pointer("/info/name").and_then(Value::as_str);
        let source_digest = digest_for(ImportSourceKind::Postman, content.as_bytes());
        let source = ImportSource {
            name: source_name.to_string(),
            kind: ImportSourceKind::Postman,
            uri: value
                .pointer("/info/_postman_id")
                .and_then(Value::as_str)
                .map(ToString::to_string),
            license: value
                .pointer("/info/license")
                .and_then(Value::as_str)
                .map(ToString::to_string),
            provenance: None,
        };

        let mut requests = Vec::new();
        collect_postman_requests(&value, &mut requests);
        if requests.is_empty() {
            return Err(Error::Config(
                "Postman collection did not contain importable requests".to_string(),
            ));
        }

        let import = Entry::of(title.unwrap_or_default(), &requests[0].url);
        let mut drafts = requests
            .iter()
            .map(|request| self.draft_from_postman(&source, &source_digest, request, &import))
            .collect::<Vec<_>>();
        drafts.sort_by(|left, right| left.id.cmp(&right.id));

        Ok(self.finalize_plan(source, source_digest, drafts))
    }

    /// Plan a safe import from OCI MCP package metadata.
    ///
    /// # Errors
    ///
    /// Returns an error when the package exposes no tool metadata.
    pub fn plan_oci_package(&self, package: &OciMcpPackageImport) -> Result<ImportPlan> {
        if package.tools.is_empty() {
            return Err(Error::Config(
                "OCI MCP package import requires at least one tool".to_string(),
            ));
        }

        let normalized = serde_json::to_vec(&package).unwrap_or_default();
        let source_digest = package
            .digest_sha256
            .clone()
            .unwrap_or_else(|| digest_for(ImportSourceKind::OciMcpPackage, &normalized));
        let source = ImportSource {
            name: package.name.clone(),
            kind: ImportSourceKind::OciMcpPackage,
            uri: Some(package.image_ref.clone()),
            license: package.license.clone(),
            provenance: package.provenance.clone(),
        };

        let mut drafts = package
            .tools
            .iter()
            .map(|tool| self.draft_from_oci_tool(&source, &source_digest, package, tool))
            .collect::<Vec<_>>();
        drafts.sort_by(|left, right| left.id.cmp(&right.id));

        Ok(self.finalize_plan(source, source_digest, drafts))
    }

    fn draft_from_capability_yaml(
        &self,
        source: &ImportSource,
        source_digest: &str,
        yaml: &str,
    ) -> Result<CapabilityDraft> {
        let value: Value = crate::yaml::from_str(yaml).map_err(|e| {
            Error::Config(format!("Failed to parse generated capability YAML: {e}"))
        })?;
        let name = value
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("imported_tool")
            .to_string();
        let description = value
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or("Imported capability draft")
            .to_string();
        let input_schema = value
            .pointer("/schema/input")
            .cloned()
            .unwrap_or_else(empty_object_schema);
        let output_schema = value
            .pointer("/schema/output")
            .cloned()
            .unwrap_or_else(empty_object_schema);
        let method = value
            .pointer("/providers/primary/config/method")
            .and_then(Value::as_str)
            .unwrap_or("GET")
            .to_ascii_uppercase();
        let endpoint = value
            .pointer("/providers/primary/config/base_url")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        let path = value
            .pointer("/providers/primary/config/path")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        let auth_required = value
            .pointer("/auth/required")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let read_only = value
            .pointer("/metadata/read_only")
            .and_then(Value::as_bool)
            .unwrap_or_else(|| is_safe_method(&method));

        let route = DraftRoute {
            protocol: "rest".to_string(),
            method: Some(method.clone()),
            endpoint,
            operation: path,
        };
        let risks = classify_route_risks(
            &route,
            &input_schema,
            auth_required,
            read_only,
            &description,
        );
        Ok(self.build_draft(
            source,
            source_digest,
            &name,
            &description,
            route,
            input_schema,
            output_schema,
            risks,
            Some(yaml.to_string()),
        ))
    }

    fn draft_from_graphql(
        &self,
        source: &ImportSource,
        source_digest: &str,
        spec: &GraphqlImportSpec,
        operation: &GraphqlOperationImport,
    ) -> CapabilityDraft {
        let method = match operation.operation_type {
            GraphqlOperationType::Query => "QUERY",
            GraphqlOperationType::Mutation => "MUTATION",
            GraphqlOperationType::Subscription => "SUBSCRIPTION",
        };
        let reads = graphql_reads(operation);
        let route = DraftRoute {
            protocol: "graphql".to_string(),
            method: Some(method.to_string()),
            endpoint: Some(spec.endpoint.clone()),
            operation: Some(operation.name.clone()),
        };
        let mut risks = classify_route_risks(
            &route,
            &operation.variables_schema,
            true,
            reads,
            &operation.query,
        );

        if matches!(operation.operation_type, GraphqlOperationType::Query)
            && lacks_graphql_bounds(&operation.query, &operation.variables_schema)
        {
            risks.push(ImportRisk {
                kind: ImportRiskKind::UnboundedQuery,
                level: ImportRiskLevel::Medium,
                reason: "GraphQL query lacks obvious pagination or complexity bounds".to_string(),
                field: Some(operation.name.clone()),
            });
        }
        if let Some((depth, fields)) = graphql_exceeds_limits(&operation.query) {
            risks.push(ImportRisk {
                kind: ImportRiskKind::UnboundedQuery,
                level: ImportRiskLevel::High,
                reason: format!(
                    "GraphQL query exceeds depth/complexity limits (depth {depth}, {fields} selection sets); must be reviewed before activation"
                ),
                field: Some(operation.name.clone()),
            });
        }
        let generated_yaml = graphql_capability_yaml(
            &slugify(&operation.name),
            &operation.name,
            &spec.endpoint,
            &operation.query,
            &operation.variables_schema,
            &operation.response_schema,
            reads,
        );
        // Such a document has no title of its own.
        let import = Entry::of("", &spec.endpoint);
        let generated_yaml = generated_yaml.map(|yaml| import.put_into(&yaml));

        self.build_draft(
            source,
            source_digest,
            &slugify(&operation.name),
            &operation.name,
            route,
            operation.variables_schema.clone(),
            operation.response_schema.clone(),
            risks,
            generated_yaml,
        )
    }

    fn draft_from_postman(
        &self,
        source: &ImportSource,
        source_digest: &str,
        request: &PostmanRequest,
        import: &Entry,
    ) -> CapabilityDraft {
        let route = DraftRoute {
            protocol: "rest".to_string(),
            method: Some(request.method.clone()),
            endpoint: Some(request.url.clone()),
            operation: Some(request.name.clone()),
        };
        let input_schema = postman_input_schema(&request.query_params);
        let risks = classify_route_risks(
            &route,
            &input_schema,
            false,
            is_safe_method(&request.method),
            "",
        );
        let generated_yaml = postman_capability_yaml(
            &slugify(&request.name),
            &request.name,
            &request.method,
            &request.url,
            &request.query_params,
            &input_schema,
            is_safe_method(&request.method),
        );
        let generated_yaml = generated_yaml.map(|yaml| import.put_into(&yaml));

        self.build_draft(
            source,
            source_digest,
            &slugify(&request.name),
            &request.name,
            route,
            input_schema,
            empty_object_schema(),
            risks,
            generated_yaml,
        )
    }

    fn draft_from_oci_tool(
        &self,
        source: &ImportSource,
        source_digest: &str,
        package: &OciMcpPackageImport,
        tool: &OciToolImport,
    ) -> CapabilityDraft {
        let route = DraftRoute {
            protocol: "oci_mcp".to_string(),
            method: Some("TOOL".to_string()),
            endpoint: Some(package.image_ref.clone()),
            operation: Some(tool.name.clone()),
        };
        let mut risks = classify_schema_risks(&tool.input_schema);
        if package.digest_sha256.is_none() || package.provenance.is_none() {
            risks.push(ImportRisk {
                kind: ImportRiskKind::SupplyChainProvenance,
                level: ImportRiskLevel::High,
                reason: "Package provenance or digest is missing".to_string(),
                field: Some(package.image_ref.clone()),
            });
        }
        if package.license.is_none() {
            risks.push(ImportRisk {
                kind: ImportRiskKind::LicenseUnknown,
                level: ImportRiskLevel::Medium,
                reason: "Package license metadata is missing".to_string(),
                field: Some(package.name.clone()),
            });
        }

        self.build_draft(
            source,
            source_digest,
            &slugify(&tool.name),
            &tool.description,
            route,
            tool.input_schema.clone(),
            tool.output_schema.clone(),
            risks,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build_draft(
        &self,
        source: &ImportSource,
        source_digest: &str,
        name: &str,
        description: &str,
        route: DraftRoute,
        input_schema: Value,
        output_schema: Value,
        mut risks: Vec<ImportRisk>,
        generated_yaml: Option<String>,
    ) -> CapabilityDraft {
        risks.sort_by(|left, right| {
            left.kind
                .cmp(&right.kind)
                .then(left.level.cmp(&right.level))
                .then(left.reason.cmp(&right.reason))
        });
        risks.dedup_by(|left, right| left.kind == right.kind && left.field == right.field);

        let review_gates = gates_for_risks(&risks);
        let policy_defaults = policy_for_gates(
            &self.safe_defaults,
            &self.context_integrity_profile,
            &review_gates,
        );
        let activation_review =
            activation_review_for(self.safe_defaults.drafts_enabled, &risks, &review_gates);
        let id = format!("{}:{}", source_kind_slug(source.kind), slugify(name));
        let digest_input = serde_json::to_vec(&json!({
            "source_digest_sha256": source_digest,
            "id": &id,
            "route": &route,
            "input_schema": &input_schema,
            "output_schema": &output_schema,
            "risks": &risks,
        }))
        .unwrap_or_default();
        let draft_digest = sha256_hex(&digest_input);

        CapabilityDraft {
            id,
            name: slugify(name),
            source_kind: source.kind,
            title: human_title(name),
            description: description.to_string(),
            enabled: self.safe_defaults.drafts_enabled,
            route,
            input_schema,
            output_schema,
            trust_card: TrustCardDraft {
                source_name: source.name.clone(),
                source_kind: source.kind,
                source_digest_sha256: source_digest.to_string(),
                draft_digest_sha256: draft_digest,
                source_uri: source.uri.clone(),
                license: source.license.clone(),
                provenance: source.provenance.clone(),
                evidence: if source.provenance.is_some() {
                    TrustEvidenceLevel::Verified
                } else {
                    TrustEvidenceLevel::Generated
                },
                activation_review,
            },
            risks,
            review_gates,
            policy_defaults,
            generated_yaml,
        }
    }

    fn finalize_plan(
        &self,
        source: ImportSource,
        source_digest_sha256: String,
        mut drafts: Vec<CapabilityDraft>,
    ) -> ImportPlan {
        drafts.sort_by(|left, right| left.id.cmp(&right.id));
        let review_gates = aggregate_gates(&drafts);
        let plan_digest_sha256 = plan_digest(&source, &source_digest_sha256, &drafts);

        ImportPlan {
            source,
            source_digest_sha256,
            plan_digest_sha256,
            drafts,
            review_gates,
            safe_defaults: self.safe_defaults.clone(),
            reversible: true,
            called: ServerAndKey::default(),
            not_imported: crate::capability::NotImported::default(),
        }
    }
}

fn activation_review_for(
    enabled_by_default: bool,
    risks: &[ImportRisk],
    gates: &[super::ImportReviewGate],
) -> TrustCardActivationReview {
    let highest_risk_level = risks.iter().map(|risk| risk.level).max();
    let manual_review_gate_count = gates.iter().filter(|gate| gate.non_inferable).count();
    let auto_resolvable_gate_count = gates.iter().filter(|gate| gate.can_auto_resolve).count();
    let human_review_required = gates
        .iter()
        .any(|gate| gate.non_inferable || !gate.can_auto_resolve);
    let verdict = if highest_risk_level == Some(ImportRiskLevel::Critical) {
        TrustCardRiskVerdict::Blocked
    } else if human_review_required || !gates.is_empty() || !risks.is_empty() {
        TrustCardRiskVerdict::NeedsReview
    } else {
        TrustCardRiskVerdict::Ready
    };

    TrustCardActivationReview {
        enabled_by_default,
        verdict,
        highest_risk_level,
        risk_count: risks.len(),
        review_gate_count: gates.len(),
        manual_review_gate_count,
        auto_resolvable_gate_count,
        human_review_required,
    }
}

/// Whether a GraphQL call only reads. What the document declares is not enough:
/// its text must not name another kind anywhere. A query that happens to
/// contain the word counts as one that can change data, which is safe.
fn graphql_reads(operation: &GraphqlOperationImport) -> bool {
    let text = operation.query.to_ascii_lowercase();
    matches!(operation.operation_type, GraphqlOperationType::Query)
        && !text.contains("mutation")
        && !text.contains("subscription")
}

fn graphql_capability_yaml(
    name: &str,
    description: &str,
    endpoint: &str,
    query: &str,
    input_schema: &Value,
    output_schema: &Value,
    read_only: bool,
) -> Option<String> {
    yaml_from_json(&json!({
        "fulcrum": "1.0",
        "name": name,
        "description": description,
        "schema": {
            "input": input_schema,
            "output": output_schema,
        },
        "providers": {
            "primary": {
                "service": "graphql",
                "cost_per_call": 0,
                "timeout": 30,
                "config": {
                    "endpoint": endpoint,
                    "headers": {
                        "Accept": "application/json",
                        "User-Agent": "mcp-gateway",
                    },
                    "body": {
                        "query": query,
                    },
                },
            },
        },
        "metadata": {
            "category": "api",
            "tags": ["graphql", "generated", "protocol-import"],
            "cost_category": "unknown",
            "execution_time": "medium",
            "read_only": read_only,
        },
    }))
}

fn postman_capability_yaml(
    name: &str,
    description: &str,
    method: &str,
    endpoint: &str,
    query_params: &[String],
    input_schema: &Value,
    read_only: bool,
) -> Option<String> {
    let param_map = query_params
        .iter()
        .map(|param| (param.clone(), json!(param)))
        .collect::<serde_json::Map<_, _>>();

    yaml_from_json(&json!({
        "fulcrum": "1.0",
        "name": name,
        "description": description,
        "schema": {
            "input": input_schema,
            "output": empty_object_schema(),
        },
        "providers": {
            "primary": {
                "service": "rest",
                "cost_per_call": 0,
                "timeout": 30,
                "config": {
                    "endpoint": endpoint,
                    "method": method,
                    "param_map": Value::Object(param_map),
                },
            },
        },
        "metadata": {
            "category": "api",
            "tags": ["postman", "generated", "protocol-import"],
            "cost_category": "unknown",
            "execution_time": "medium",
            "read_only": read_only,
        },
    }))
}

fn yaml_from_json(value: &Value) -> Option<String> {
    crate::yaml::to_string(&value).ok()
}
