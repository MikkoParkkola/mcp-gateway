// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Security modules for the MCP gateway.
//!
//! Provides input sanitization, SSRF protection, tool access policies,
//! tool definition integrity checking (anti-rug-pull), scope collision
//! detection, and response content scanning for prompt injection.
//!
//! # Doyensec MCP Security Audit (Issue #100)
//!
//! Modules added per the Doyensec MCP AuthN/Z research:
//! - [`tool_integrity`]: Anti-rug-pull — hash tool schemas, detect mutations
//! - [`scope_collision`]: Tool name validation
//! - [`response_scanner`]: Prompt injection pattern detection in tool responses
//! - [`firewall`]: Unified request/response security firewall (RFC-0071)

pub mod agent_identity;
pub mod audit;
pub(crate) mod audit_rotation_config;
pub(crate) mod aws_key_id;
pub mod caller_identity;
/// Credential names by member or key name: the firewall's redactor and the
/// web UI's secret slots both judge names by it.
// Always built: the shared secret-value rule (config::secret_values) uses
// its name classifier in every configuration.
pub(crate) mod credential_names;
pub mod data_flow;
/// The decision fixture table's row shape (tests only).
#[cfg(test)]
pub(crate) mod decision_fixture_table;
pub(crate) mod decision_record;
pub(crate) mod dispatched;
pub(crate) mod dump_guard;
#[cfg(feature = "firewall")]
pub mod firewall;
pub mod http_diagnostics;
pub mod message_signing;
pub(crate) mod needles;
pub mod policy;
pub(crate) mod posture;
pub(crate) mod secret_redaction;
#[cfg(tp4)]
#[cfg(all(test, feature = "firewall"))]
mod tenant_read_corpus_tests;
pub(crate) mod tenant_reads;
/// The calls one delivery dispatched, `(label, server, tool)` each
/// (`MIK-8408` H2): the one spelling relay replay and the firewall's replay
/// store share, defined outside the `firewall` gate because relay keeps a
/// call list in both builds (MIK-8662).
pub(crate) type ReplayCalls = Vec<(Option<u32>, String, String)>;
/// The `security.posture` value and the multi-user warning `doctor` shows;
/// the rest of the posture module is crate-private.
pub use posture::{HardenedConfig, SecurityPosture, unhardened_multi_user_warning};
#[cfg(test)]
pub(crate) mod metrics_scrape;
pub mod remote_provenance;
pub mod response_contract;
pub mod response_inspect;
pub(crate) mod response_policy;
pub mod response_scanner;
pub(crate) mod rule_id;
pub mod sanitize;
pub mod scope_collision;
pub(crate) mod security_metrics;
mod severity;
// Emission and strip are wired (ASI07 increment 2); chain verification has
// no caller until increment 3, which removes this `expect`.
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "verification lands in increment 3")
)]
pub(crate) mod signature_chain;
pub mod ssrf;
pub(crate) mod text_memo;
pub mod tool_integrity;
pub(crate) mod tool_spelling;
pub mod transparency_log;

pub use agent_identity::{
    AgentIdentity, AgentIdentityConfig, AgentSourceKey, DeclaredAgentLabel, DeclaredLabel,
    DeclaredSource, IdentityAudit, KnownAgent, OwnedProvenAgentId, PrincipalLabels, ProofSource,
    ProvenAgentId, ProvenPrincipal,
};
// The resolution path is crate-private: its `verified_jwt_subject` parameter is
// a raw `&str`, so a public extractor would mint a proven principal from any
// string an external caller chose, bypassing the private constructor.
pub(crate) use agent_identity::{
    extract_agent_identity, log_agent_identity, validate_agent_identity,
};
pub use data_flow::{
    DataFlowRecord, DataFlowTracer, SanitizationRecord, ToolCategory, audit_sanitization,
    hash_argument,
};
pub use http_diagnostics::{
    RedirectEvidence, SESSION_EXPIRED_MARKER, diagnostic_url, request_error_category,
    safe_http_status_error, safe_oauth_http_error, safe_request_error, safe_request_error_for,
    safe_reqwest_message, summarize_stdio_command,
};
pub use policy::{ToolPolicy, ToolPolicyConfig};
pub use remote_provenance::{
    RemoteServerProvenanceConfig, RemoteServerSignatureAlgorithm, RemoteServerSigningConfig,
    TrustedRemoteServerKeyConfig, verify_remote_server_provenance,
};
pub use response_scanner::ResponseScanner;
pub use sanitize::{
    SanitizedResourceMeta, redact_url_for_diagnostics, sanitize_json_value, sanitize_optional_json,
    sanitize_resource_metadata,
};
pub use scope_collision::validate_tool_name;
pub use severity::Severity;
pub use ssrf::{HostResolver, PinningResolver, SystemResolver, validate_url_not_ssrf};
pub use tool_integrity::ToolIntegrityChecker;
pub use transparency_log::{TransparencyLogConfig, TransparencyLogger};
