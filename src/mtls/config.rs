// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! mTLS configuration types.
//!
//! Defines the YAML-deserialisable configuration for mutual TLS:
//! server certificate paths, CA trust store, CRL, and certificate-based
//! tool access policies.
//!
//! # Example YAML
//!
//! ```yaml
//! mtls:
//!   enabled: true
//!   server_cert: "/etc/mcp-gateway/tls/server.crt"
//!   server_key:  "/etc/mcp-gateway/tls/server.key"
//!   ca_cert:     "/etc/mcp-gateway/tls/ca.crt"
//!   require_client_cert: true
//!   policies:
//!     - match:
//!         ou: "engineering"
//!       allow:
//!         backends: ["*"]
//!         tools: ["*"]
//!     - match:
//!         any: true
//!       deny:
//!         backends: ["*"]
//!         tools: ["*"]
//! ```

use serde::{Deserialize, Serialize};

// ─────────────────────────────────────────────────────────────────────────────
// Top-level mTLS config
// ─────────────────────────────────────────────────────────────────────────────

/// Top-level mTLS configuration block.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct MtlsConfig {
    /// Enable mTLS support.
    ///
    /// When `false` (default) the gateway starts a plain HTTP/TCP listener
    /// exactly as before.  No other fields have effect.
    pub enabled: bool,

    /// Path to the PEM-encoded server certificate file.
    pub server_cert: String,

    /// Path to the PEM-encoded server private key file.
    pub server_key: String,

    /// Path to the PEM-encoded CA certificate used to verify client certs.
    pub ca_cert: String,

    /// When `true` (recommended), clients that do not present a valid
    /// certificate signed by `ca_cert` are rejected at the TLS handshake.
    ///
    /// When `false`, the TLS layer provides encryption but does not enforce
    /// client authentication.  This is useful during a migration window.
    #[serde(default = "default_require_client_cert")]
    pub require_client_cert: bool,

    /// Optional path to a PEM-encoded Certificate Revocation List.
    ///
    /// When set, revoked certificates are rejected at the TLS handshake.
    #[serde(default)]
    pub crl_path: Option<String>,

    /// Ordered list of certificate-based tool access policies.
    ///
    /// Evaluated in order; the **first matching rule wins**.  If no rule
    /// matches, all tool invocations are denied by default.
    #[serde(default)]
    pub policies: Vec<PolicyRuleConfig>,
}

fn default_require_client_cert() -> bool {
    true
}

// ─────────────────────────────────────────────────────────────────────────────
// Policy rule config
// ─────────────────────────────────────────────────────────────────────────────

/// One rule in the mTLS policy list.
///
/// A rule consists of a **match** criterion and an **allow** / **deny** scope.
/// The first rule whose `match` criterion satisfies the client certificate
/// is applied.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct PolicyRuleConfig {
    /// Certificate attributes to match on.
    #[serde(rename = "match")]
    pub match_criteria: CertMatchConfig,

    /// Tools / backends to allow when this rule fires.
    #[serde(default)]
    pub allow: ToolScopeConfig,

    /// Tools / backends to deny when this rule fires (evaluated first).
    #[serde(default)]
    pub deny: ToolScopeConfig,
}

/// Certificate matching criteria.
///
/// All non-`None` fields must match for the rule to fire.
/// If `any: true` is set, the rule matches every valid certificate.
///
/// It does NOT match a connection that presented no certificate, even with
/// `require_client_cert: false`: [`MtlsPolicy::evaluate`] returns `Deny` for a
/// missing identity before it looks at any rule. This comment used to say the
/// opposite, which mattered once the network-posture refusal began treating a
/// non-empty policy as proof that the tools demand a credential — that is only
/// true because of the fail-closed behaviour described here.
///
/// [`MtlsPolicy::evaluate`]: crate::mtls::MtlsPolicy::evaluate
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct CertMatchConfig {
    /// Exact or glob match on the certificate Common Name.
    pub cn: Option<String>,

    /// Exact or glob match on the Organizational Unit.
    pub ou: Option<String>,

    /// Glob match on a SAN URI value (e.g. `"spiffe://company.com/agent/*"`).
    pub san_uri: Option<String>,

    /// Glob match on a SAN DNS name.
    pub san_dns: Option<String>,

    /// When `true`, this rule matches every certificate (catch-all / default).
    pub any: Option<bool>,
}

/// A scope of tools and backends that a policy rule allows or denies.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ToolScopeConfig {
    /// Backend name patterns.  Supports `"*"` wildcard and glob variants.
    pub backends: Vec<String>,

    /// Tool name patterns.  Supports `"*"` wildcard and glob variants.
    pub tools: Vec<String>,
}

/// Written by hand so a config built in code is as strict as one read from a
/// file; a derived default would not require a client certificate.
impl Default for MtlsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            server_cert: String::new(),
            server_key: String::new(),
            ca_cert: String::new(),
            require_client_cert: default_require_client_cert(),
            crl_path: None,
            policies: Vec::new(),
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(tp2)]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_mtls_config_is_disabled() {
        // GIVEN: default-constructed config
        let cfg = MtlsConfig::default();
        // THEN: mTLS is off so existing plain-HTTP behaviour is preserved
        assert!(!cfg.enabled);
    }

    #[test]
    fn default_require_client_cert_is_true() {
        // GIVEN: config with enabled=true, no explicit require_client_cert
        let yaml = "enabled: true\nserver_cert: a\nserver_key: b\nca_cert: c";
        let cfg: MtlsConfig = crate::yaml::from_str(yaml).unwrap();
        // THEN: strict mode is the default
        assert!(cfg.require_client_cert);
    }

    #[test]
    fn a_config_built_in_code_requires_a_client_certificate() {
        assert!(MtlsConfig::default().require_client_cert);
    }

    #[test]
    fn a_config_built_in_code_equals_a_file_that_omits_every_field() {
        let read: MtlsConfig = crate::yaml::from_str("{}").unwrap();
        assert_eq!(
            serde_json::to_value(MtlsConfig::default()).unwrap(),
            serde_json::to_value(read).unwrap()
        );
    }

    #[test]
    fn a_config_without_an_mtls_block_requires_a_client_certificate() {
        let cfg: crate::config::Config =
            crate::yaml::from_str("server:\n  port: 39400\n").expect("config");
        assert!(cfg.mtls.require_client_cert);
        assert!(!cfg.mtls.enabled);
    }

    #[test]
    fn require_client_cert_can_be_overridden_to_false() {
        // GIVEN: explicit require_client_cert: false
        let yaml =
            "enabled: true\nserver_cert: a\nserver_key: b\nca_cert: c\nrequire_client_cert: false";
        let cfg: MtlsConfig = crate::yaml::from_str(yaml).unwrap();
        // THEN: optional client cert mode
        assert!(!cfg.require_client_cert);
    }

    #[test]
    fn crl_path_defaults_to_none() {
        let cfg = MtlsConfig::default();
        assert!(cfg.crl_path.is_none());
    }

    #[test]
    fn policies_default_to_empty_vec() {
        let cfg = MtlsConfig::default();
        assert!(cfg.policies.is_empty());
    }

    #[test]
    fn full_policy_rule_deserialises_from_yaml() {
        // GIVEN: a complete policy rule in YAML
        let yaml = r#"
match:
  cn: "github-actions-ci"
allow:
  backends: ["tavily", "brave"]
  tools: ["*_search*", "*_list*"]
deny:
  tools: ["*_write*", "*_delete*"]
"#;
        let rule: PolicyRuleConfig = crate::yaml::from_str(yaml).unwrap();
        // THEN: fields parsed correctly
        assert_eq!(rule.match_criteria.cn.as_deref(), Some("github-actions-ci"));
        assert_eq!(rule.allow.backends, &["tavily", "brave"]);
        assert_eq!(rule.allow.tools.len(), 2);
        assert_eq!(rule.deny.tools.len(), 2);
    }

    #[test]
    fn catch_all_rule_uses_any_true() {
        let yaml = "match:\n  any: true\ndeny:\n  backends: [\"*\"]\n  tools: [\"*\"]";
        let rule: PolicyRuleConfig = crate::yaml::from_str(yaml).unwrap();
        assert_eq!(rule.match_criteria.any, Some(true));
        assert_eq!(rule.deny.backends, &["*"]);
    }

    #[test]
    fn tool_scope_defaults_to_empty_lists() {
        let scope = ToolScopeConfig::default();
        assert!(scope.backends.is_empty());
        assert!(scope.tools.is_empty());
    }

    #[test]
    fn cert_match_config_all_fields_optional() {
        // GIVEN: empty match block
        let yaml = "{}";
        let m: CertMatchConfig = crate::yaml::from_str(yaml).unwrap();
        // THEN: all None / false
        assert!(m.cn.is_none());
        assert!(m.ou.is_none());
        assert!(m.san_uri.is_none());
        assert!(m.san_dns.is_none());
        assert!(m.any.is_none());
    }

    #[test]
    fn spiffe_san_uri_preserved_in_config() {
        let yaml = "match:\n  san_uri: \"spiffe://company.com/agent/*\"\nallow:\n  tools: [\"*\"]";
        let rule: PolicyRuleConfig = crate::yaml::from_str(yaml).unwrap();
        assert_eq!(
            rule.match_criteria.san_uri.as_deref(),
            Some("spiffe://company.com/agent/*")
        );
    }
}
