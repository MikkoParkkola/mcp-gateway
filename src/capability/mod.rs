// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Capability system for direct REST API integration
//!
//! This module provides the ability to define API capabilities via YAML
//! and execute them as MCP tools without requiring an external MCP server.
//!
//! # Architecture
//!
//! ```text
//! ┌─────────────────┐     ┌─────────────────┐     ┌─────────────────┐
//! │  YAML Definition │────▶│   Capability    │────▶│    Executor     │
//! │  (gmail.yaml)    │     │   Definition    │     │  (REST Client)  │
//! └─────────────────┘     └─────────────────┘     └─────────────────┘
//!                                                          │
//!                                                          ▼
//!                                                  ┌─────────────────┐
//!                                                  │ Credential Vault│
//!                                                  │  (Keychain/Env) │
//!                                                  └─────────────────┘
//! ```
//!
//! # Security
//!
//! Credentials are NEVER stored in capability definitions. Instead, they
//! reference credential sources:
//!
//! - `keychain:name` - macOS Keychain entry
//! - `env:VAR_NAME` - Environment variable
//! - `oauth:provider` - OAuth token from vault
//!
//! The executor injects credentials at runtime, so they never appear in
//! logs, error messages, or MCP responses.

pub(crate) mod amazon;
mod attribution;
mod backend;
#[cfg(tp1)]
#[cfg(test)]
#[cfg(feature = "webui")]
mod backend_rug_pull_link_tests;
#[cfg(tp1)]
#[cfg(test)]
#[cfg(feature = "webui")]
mod backend_rug_pull_locks_tests;
#[cfg(tp1)]
#[cfg(test)]
#[cfg(feature = "webui")]
mod backend_rug_pull_marks_tests;
#[cfg(test)]
pub(crate) mod op_gate;
#[cfg(all(test, feature = "webui"))]
pub(crate) use backend::catalogue_copies;
#[cfg(test)]
pub(crate) use backend::{FILE_WATCHERS, listing_watches_started};
#[cfg(tp1)]
#[cfg(test)]
mod cache_bound_tests;
#[cfg(tp1)]
#[cfg(test)]
mod cache_error_tests;
#[cfg(tp1)]
#[cfg(test)]
mod cross_origin_redirect_tests;
pub mod definition;
#[cfg(feature = "discovery")]
pub mod discovery;
mod execution_context;
pub(crate) mod executor;
#[cfg(tp1)]
#[cfg(test)]
mod file_text_tests;
#[cfg(feature = "webui")]
pub(crate) mod file_writer;
#[cfg(feature = "webui")]
mod file_writer_headers;
pub mod hash;
#[cfg(tp1)]
#[cfg(test)]
mod linear_get_issue_tests;
#[cfg(tp1)]
#[cfg(test)]
mod linear_write_tests;
mod loader;
mod lock;
#[cfg(tp1)]
#[cfg(test)]
mod lock_alias_tests;
#[cfg(tp1)]
#[cfg(test)]
mod lock_backend_tests;
#[cfg(feature = "webui")]
pub(crate) mod lock_migrate;
mod lock_place;
#[cfg(tp1)]
#[cfg(test)]
mod lock_place_tests;
mod lock_state;
#[cfg(tp1)]
#[cfg(test)]
mod lock_tests;
#[cfg(feature = "webui")]
pub(crate) mod lock_write;
#[cfg(tp1)]
#[cfg(test)]
mod maps_attribution_tests;
#[cfg(test)]
pub(crate) mod maps_harness;
#[cfg(tp1)]
#[cfg(test)]
mod maps_live_tests;
#[cfg(tp1)]
#[cfg(test)]
mod maps_pacing_tests;
#[cfg(tp1)]
#[cfg(test)]
mod maps_tools_tests;
/// Shared by the rows here and in `backend`, which another test part builds.
#[cfg(test)]
#[path = "nested_text_fixture_tests.rs"]
pub(crate) mod nested_text_fixture;
mod openapi;
mod pacing;
#[cfg(tp1)]
#[cfg(test)]
mod pacing_tests;
mod parser;
mod pin_file;
mod read_only_call;
mod reader;
#[cfg(tp1)]
#[cfg(test)]
mod reload_retry_tests;
#[cfg(tp1)]
#[cfg(test)]
mod schema_shape_load_tests;
mod schema_validator;
#[cfg(feature = "webui")]
pub(crate) mod snapshot;
#[cfg(tp1)]
#[cfg(test)]
mod stage_install_tests;
#[cfg(tp1)]
#[cfg(test)]
mod staged_startup_tests;
// The tenant guard it drives is part of the `firewall` feature.
#[cfg(tp1)]
#[cfg(all(test, feature = "firewall"))]
mod tenant_read_tests;
pub mod validator;
mod verify;
#[cfg(tp1)]
#[cfg(test)]
mod verify_edit_tests;
#[cfg(tp1)]
#[cfg(test)]
mod verify_fixture_tests;
#[cfg(tp1)]
#[cfg(test)]
mod verify_judge_tests;
#[cfg(tp1)]
#[cfg(test)]
mod verify_misc_tests;
#[cfg(tp1)]
#[cfg(test)]
mod verify_new_tests;
#[cfg(tp1)]
#[cfg(test)]
mod verify_no_lock_tests;
mod watcher;

pub(crate) use attribution::apply_attribution;
#[cfg(test)]
pub(crate) use backend::RugPullReason;
pub(crate) use backend::StartupLoad;
pub use backend::{CapabilityBackend, CapabilityBackendStatus, DirectoryLoad, RugPullRecord};
pub use definition::ProtocolConfig;
pub use definition::*;
#[cfg(feature = "discovery")]
pub use discovery::{DiscoveryEngine, DiscoveryOptions, DiscoveryResult};
pub use execution_context::CapabilityExecutionContext;
pub(crate) use execution_context::{
    AccountResolution, is_json_type, require_tls_for_auth, require_tls_for_credentials,
    require_tls_for_rest, secret_templates, validate_capability_account_binding,
    validate_capability_url_for_context, validate_oauth_isolation,
    validate_personal_capability_identity,
};
pub use executor::CapabilityExecutor;
pub(crate) use executor::ProcessNote;
pub(crate) use executor::credential_form;
pub use executor::graphql::GraphqlExecutor;
pub use executor::jsonrpc::JsonRpcExecutor;
#[cfg(all(any(target_os = "linux", target_os = "macos"), feature = "webui"))]
pub(crate) use executor::resolve_command;
pub use executor::rest::{ExecutionContext, ProtocolExecutor};
pub use hash::{compute_capability_hash, rewrite_with_pin, strip_sha256_line};
pub use loader::CapabilityLoader;
use loader::check_import;
pub(crate) use loader::{IssueLog, refuse_unloadable, unloadable_issues};
#[cfg(any(feature = "discovery", feature = "webui"))]
pub(crate) use openapi::SPEC_LIMIT;
#[cfg(feature = "webui")]
pub(crate) use openapi::Servers;
#[cfg(feature = "webui")]
pub(crate) use openapi::holds_name;
#[cfg(feature = "webui")]
pub(crate) use openapi::is_name_taken;
pub(crate) use openapi::name_taken;
pub(crate) use openapi::{
    Access, Entry, Folder, Import, Listed, NoSwitch, held_by, is_absolute, is_safe_method, refusal,
    several, some_names,
};
pub use openapi::{AuthTemplate, CacheTemplate, GeneratedCapability, OpenApiConverter};
#[cfg(any(feature = "discovery", feature = "webui"))]
pub(crate) use openapi::{Converted, Source};
pub(crate) use openapi::{NotImported, ServerAndKey, counted};
pub(crate) use parser::validate_cli_templates;
pub use parser::{parse_capability, parse_capability_file, validate_capability};
pub use pin_file::pin_file;
pub(crate) use read_only_call::{read_only_call_as, served_over_rest};
pub(crate) use schema_validator::undeclared_key_refusal;
pub use schema_validator::{
    SchemaValidationResult, ValidationViolation, validate_arguments, validate_output,
};
pub(crate) use schema_validator::{
    advertised_output_schema, output_root_is_wrapped, published_output, rewrap_published_output,
    unwrap_published_output,
};
pub use validator::{Issue, IssueSeverity, validate_capabilities, validate_capability_definition};
pub use watcher::{CapabilityWatcher, CatalogueChanged};

use crate::Result;
use std::collections::HashMap;
use std::sync::Arc;

/// Registry of loaded capabilities
pub struct CapabilityRegistry {
    capabilities: HashMap<String, CapabilityDefinition>,
    executor: Arc<CapabilityExecutor>,
}

impl CapabilityRegistry {
    /// Create a new capability registry
    pub fn new(executor: Arc<CapabilityExecutor>) -> Self {
        Self {
            capabilities: HashMap::new(),
            executor,
        }
    }

    /// Load capabilities from a directory
    ///
    /// # Errors
    ///
    /// Returns an error if the directory cannot be read or capabilities fail validation.
    pub async fn load_from_directory(&mut self, path: &str) -> Result<usize> {
        let loaded = CapabilityLoader::load_directory(path).await?;
        let count = loaded.len();
        for cap in loaded {
            self.capabilities.insert(cap.name.clone(), cap);
        }
        Ok(count)
    }

    /// Get a capability by name
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&CapabilityDefinition> {
        self.capabilities.get(name)
    }

    /// List all capability names
    pub fn list(&self) -> Vec<&str> {
        self.capabilities
            .keys()
            .map(std::string::String::as_str)
            .collect()
    }

    /// Execute a capability
    ///
    /// # Errors
    ///
    /// Returns an error if the capability is not found or execution fails.
    pub async fn execute(
        &self,
        name: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value> {
        let capability = self
            .get(name)
            .ok_or_else(|| crate::Error::Config(format!("Capability not found: {name}")))?;
        self.executor.execute(capability, params).await
    }

    /// Get capability count
    #[must_use]
    pub fn len(&self) -> usize {
        self.capabilities.len()
    }

    /// Check if registry is empty
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.capabilities.is_empty()
    }
}
