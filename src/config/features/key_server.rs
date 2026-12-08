// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Key Server configuration — OIDC identity to temporary scoped API keys.

use std::env;

use serde::{Deserialize, Serialize};

use crate::{Error, Result};

// ── Constants ──────────────────────────────────────────────────────────────────

const DEFAULT_TOKEN_TTL_SECS: u64 = 3600;
const DEFAULT_MAX_TOKENS_PER_IDENTITY: u32 = 5;
const DEFAULT_MAX_OIDC_TOKEN_AGE_SECS: u64 = 300;
const DEFAULT_CLEANUP_INTERVAL_SECS: u64 = 60;

// ── Key Server ─────────────────────────────────────────────────────────────────

/// Key Server configuration — OIDC identity to temporary scoped API keys.
///
/// Disabled by default. Enable with `key_server.enabled: true`.
///
/// # Example
///
/// ```yaml
/// key_server:
///   enabled: true
///   token_ttl_secs: 3600
///   oidc:
///     - issuer: "https://accounts.google.com"
///       audiences: ["my-gateway-client-id"]
///       allowed_domains: ["company.com"]
///   policies:
///     - match: { domain: "company.com" }
///       scopes:
///         backends: ["*"]
///         tools: ["*"]
///         rate_limit: 100
/// ```
#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct KeyServerConfig {
    /// Enable the key server (default: `false`).
    pub enabled: bool,
    /// Issued token lifetime in seconds (default: 3600 = 1 hour).
    #[serde(default = "default_token_ttl_secs")]
    pub token_ttl_secs: u64,
    /// Maximum active tokens per identity before new issuance is rejected (default: 5).
    #[serde(default = "default_max_tokens_per_identity")]
    pub max_tokens_per_identity: u32,
    /// Maximum age of an incoming OIDC token in seconds (replay protection, default: 300).
    #[serde(default = "default_max_oidc_token_age_secs")]
    pub max_oidc_token_age_secs: u64,
    /// How often to reap expired tokens from the in-memory store (seconds, default: 60).
    #[serde(default = "default_cleanup_interval_secs")]
    pub cleanup_interval_secs: u64,
    /// OIDC provider configurations.
    #[serde(default)]
    pub oidc: Vec<KeyServerProviderConfig>,
    /// Access policy rules (first-match-wins).
    #[serde(default)]
    pub policies: Vec<KeyServerPolicyConfig>,
    /// Admin bearer token for revocation endpoints (`env:VAR_NAME` supported).
    /// If `None`, revocation endpoints return 503.
    #[serde(default)]
    pub admin_token: Option<String>,
    /// Accept a raw OIDC ID token (JWT) as a bearer directly on the gateway
    /// endpoint — "delegated auth" — instead of requiring a prior token
    /// exchange. Default `false`: leaving it off keeps the auth surface
    /// byte-identical (raw OIDC bearers are still accepted only via the
    /// `/auth/token` exchange). Verification still requires a matching OIDC
    /// provider and a policy rule, so enabling it does not bypass policy.
    #[serde(default)]
    pub delegated_bearer: bool,
}

// Manual `Debug` that redacts the admin bearer token (CWE-532, mirrors PR
// #323). A derived `Debug` would print the revocation-endpoint admin token
// verbatim into any trace or error context; only its presence is surfaced.
impl std::fmt::Debug for KeyServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let redact_opt = |v: &Option<String>| if v.is_some() { "<redacted>" } else { "None" };
        f.debug_struct("KeyServerConfig")
            .field("enabled", &self.enabled)
            .field("token_ttl_secs", &self.token_ttl_secs)
            .field("max_tokens_per_identity", &self.max_tokens_per_identity)
            .field("max_oidc_token_age_secs", &self.max_oidc_token_age_secs)
            .field("cleanup_interval_secs", &self.cleanup_interval_secs)
            .field("oidc", &self.oidc)
            .field("policies", &self.policies)
            .field("admin_token", &redact_opt(&self.admin_token))
            .field("delegated_bearer", &self.delegated_bearer)
            .finish()
    }
}

fn default_token_ttl_secs() -> u64 {
    DEFAULT_TOKEN_TTL_SECS
}
fn default_max_tokens_per_identity() -> u32 {
    DEFAULT_MAX_TOKENS_PER_IDENTITY
}
fn default_max_oidc_token_age_secs() -> u64 {
    DEFAULT_MAX_OIDC_TOKEN_AGE_SECS
}
fn default_cleanup_interval_secs() -> u64 {
    DEFAULT_CLEANUP_INTERVAL_SECS
}
const fn default_auto_discover() -> bool {
    true
}

impl Default for KeyServerConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            token_ttl_secs: DEFAULT_TOKEN_TTL_SECS,
            max_tokens_per_identity: DEFAULT_MAX_TOKENS_PER_IDENTITY,
            max_oidc_token_age_secs: DEFAULT_MAX_OIDC_TOKEN_AGE_SECS,
            cleanup_interval_secs: DEFAULT_CLEANUP_INTERVAL_SECS,
            oidc: Vec::new(),
            policies: Vec::new(),
            admin_token: None,
            delegated_bearer: false,
        }
    }
}

impl KeyServerConfig {
    /// Resolve the admin token, expanding `env:VAR_NAME` syntax.
    ///
    /// # Errors
    ///
    /// Returns an error if an `env:VAR_NAME` reference cannot be resolved.
    pub fn resolve_admin_token(&self) -> Result<Option<String>> {
        self.admin_token.as_ref().map_or(Ok(None), |t| {
            if let Some(var) = t.strip_prefix("env:") {
                env::var(var).map(Some).map_err(|_| {
                    Error::ConfigValidation(format!(
                        "key_server.admin_token references missing environment variable '{var}'"
                    ))
                })
            } else {
                Ok(Some(t.clone()))
            }
        })
    }

    /// Validate the key-server config at load time (MIK-6784, GW.4).
    ///
    /// A disabled key server is not validated (its providers are inert). When
    /// enabled, every OIDC provider MUST declare a non-empty `audiences` list:
    /// an empty list would accept a token minted for *any* client
    /// (audience-confusion). The runtime verifier historically skipped the
    /// `aud` check when `audiences` was empty, so the guard must live here — at
    /// config load — to fail closed before any token is accepted. This mirrors
    /// the non-empty-audience enforcement in
    /// [`crate::identity_propagation::IdentityPropagationConfig::validate`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::ConfigValidation`] for the first provider with an empty
    /// (or whitespace-only) audience list.
    pub fn validate(&self) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        for (idx, provider) in self.oidc.iter().enumerate() {
            let has_audience = provider.audiences.iter().any(|a| !a.trim().is_empty());
            if !has_audience {
                return Err(Error::ConfigValidation(format!(
                    "key_server.oidc[{idx}] (issuer '{}') must declare at least one non-empty \
                     audience; an empty `audiences` list accepts a token minted for any client \
                     (audience-confusion, MIK-6784)",
                    provider.issuer
                )));
            }
            Self::validate_membership(idx, provider)?;
        }
        self.validate_entra_scoped_policies()?;
        self.validate_login_clients()
    }

    /// Client separation: a login client id is no provider's audience and is
    /// unique across providers, so a login token never acts as a bearer.
    fn validate_login_clients(&self) -> Result<()> {
        self.validate_login_issuers()?;
        let logins: Vec<&str> = self
            .oidc
            .iter()
            .filter_map(|p| p.login.as_ref().map(|l| l.client_id.as_str()))
            .collect();
        for (idx, id) in logins.iter().enumerate() {
            if logins[..idx].contains(id) {
                return Err(Error::ConfigValidation(format!(
                    "key_server login client id '{id}' is used by more than one provider"
                )));
            }
            if self
                .oidc
                .iter()
                .any(|p| p.audiences.iter().any(|a| a == id))
            {
                return Err(Error::ConfigValidation(format!(
                    "key_server login client id '{id}' appears in a provider's audiences"
                )));
            }
        }
        Ok(())
    }

    /// Each login client has a non-blank id, and its issuer has no second
    /// provider: discovery is cached and domain policy applied per issuer,
    /// so two providers on one issuer would share them across clients.
    fn validate_login_issuers(&self) -> Result<()> {
        for (issuer, login) in self
            .oidc
            .iter()
            .filter_map(|p| p.login.as_ref().map(|l| (&p.issuer, l)))
        {
            if login.client_id.trim().is_empty() {
                return Err(Error::ConfigValidation(format!(
                    "key_server issuer '{issuer}' has a blank login.client_id"
                )));
            }
            if self.oidc.iter().filter(|p| &p.issuer == issuer).count() > 1 {
                return Err(Error::ConfigValidation(format!(
                    "key_server issuer '{issuer}' has a login client, so it may be \
                     configured by one provider only"
                )));
            }
        }
        Ok(())
    }

    /// A policy scoped to a Microsoft Entra issuer that matches on `email` or
    /// `domain` can never match (Entra's `email` is never trusted), so it is
    /// refused rather than silently skipped.
    fn validate_entra_scoped_policies(&self) -> Result<()> {
        for (idx, rule) in self.policies.iter().enumerate() {
            let m = &rule.match_criteria;
            let entra = m
                .issuer
                .as_deref()
                .is_some_and(|iss| crate::key_server::oidc::entra_tenant(iss).is_some());
            if entra && (m.email.is_some() || m.domain.is_some()) {
                return Err(Error::ConfigValidation(format!(
                    "key_server.policies[{idx}] is scoped to a Microsoft Entra issuer but \
                     matches on email or domain, which never match an Entra identity (its \
                     `email` is unverified and user-editable); match on `group` instead"
                )));
            }
        }
        Ok(())
    }

    /// Domain policy the runtime rule could not honour: Entra's `email` is
    /// unverified and user-editable, so an Entra provider cannot restrict by
    /// `allowed_domains`. Its issuer-path tenant already bounds who signs in.
    fn validate_membership(idx: usize, provider: &KeyServerProviderConfig) -> Result<()> {
        let entra = crate::key_server::oidc::entra_tenant(&provider.issuer).is_some();
        if !entra || provider.allowed_domains.is_empty() {
            return Ok(());
        }
        Err(Error::ConfigValidation(format!(
            "key_server.oidc[{idx}] (issuer '{}') is a Microsoft Entra issuer: its \
             tenant is the membership boundary and `email` is never trusted on Entra \
             (it is unverified and user-editable), so remove `allowed_domains`",
            provider.issuer
        )))
    }

    /// Refuse a blank login client secret, judged on the RESOLVED value as
    /// the agent key-material check is. `resolve` maps an `env:` name to its
    /// value; a name that does not resolve counts as blank, never as the
    /// non-blank text `env:NAME`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::ConfigValidation`] for the first blank secret.
    pub(crate) fn validate_login_secrets(
        &self,
        resolve: impl Fn(&str) -> Option<String>,
    ) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        for (idx, provider) in self.oidc.iter().enumerate() {
            let Some(secret) = provider.login.as_ref().map(|l| &l.client_secret) else {
                continue;
            };
            let value = match secret.strip_prefix("env:") {
                Some(name) => resolve(name),
                None => Some(secret.clone()),
            };
            if value.is_none_or(|v| v.trim().is_empty()) {
                return Err(Error::ConfigValidation(format!(
                    "key_server.oidc[{idx}].login.client_secret is blank"
                )));
            }
        }
        Ok(())
    }
}

/// Configuration for a single OIDC identity provider.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct KeyServerProviderConfig {
    /// The OIDC issuer URL (must match the `iss` claim in tokens).
    pub issuer: String,
    /// Override JWKS URI. When set, takes precedence over discovery and the
    /// `{issuer}/.well-known/jwks.json` fallback.
    #[serde(default)]
    pub jwks_uri: Option<String>,
    /// Override the OIDC discovery document URL. Defaults to
    /// `{issuer}/.well-known/openid-configuration` when `auto_discover` is on.
    #[serde(default)]
    pub discovery_url: Option<String>,
    /// Resolve `jwks_uri` from the provider's OIDC discovery document
    /// (`.well-known/openid-configuration`) instead of guessing it. Enabled by
    /// default; an explicit `jwks_uri` still wins. Disable to fall back to the
    /// legacy `{issuer}/.well-known/jwks.json` guess.
    #[serde(default = "default_auto_discover")]
    pub auto_discover: bool,
    /// Expected audience values (`aud` claim). When the key server is enabled
    /// this MUST be non-empty (enforced by [`KeyServerConfig::validate`],
    /// MIK-6784): an empty list would accept a token minted for any client
    /// (audience-confusion).
    #[serde(default)]
    pub audiences: Vec<String>,
    /// Restrict to these email domains. Empty = any domain accepted. Needs a
    /// verified email (`email_verified` is `true`); on
    /// `https://accounts.google.com` the `hd` claim must also equal the
    /// matched domain. Refused at startup on a Microsoft Entra issuer, whose
    /// `email` is unverified and user-editable: there the issuer's tenant is
    /// the membership boundary.
    #[serde(default)]
    pub allowed_domains: Vec<String>,
    /// Browser-login client for this provider. Its id may appear in no
    /// provider's `audiences` and must differ from every other login id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login: Option<KeyServerLoginConfig>,
}

/// The OAuth client the browser-login leg uses at one provider.
#[derive(Clone, Serialize, Deserialize)]
pub struct KeyServerLoginConfig {
    /// Login client id. Never a bearer audience (client separation).
    pub client_id: String,
    /// Login client secret (`env:VAR_NAME` supported). An `env:` reference is
    /// kept as written after loading, never replaced by its value; whoever
    /// sends the secret resolves it through the env overlay at that point.
    pub client_secret: String,
}

// Redacts the client secret (CWE-532); the id stays visible.
impl std::fmt::Debug for KeyServerLoginConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyServerLoginConfig")
            .field("client_id", &self.client_id)
            .field("client_secret", &"<redacted>")
            .finish()
    }
}

/// An access policy rule: match criteria + granted scopes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyServerPolicyConfig {
    /// Criteria that must be satisfied for this rule to match.
    #[serde(rename = "match")]
    pub match_criteria: PolicyMatchConfig,
    /// Scopes granted when this rule matches.
    pub scopes: PolicyScopesConfig,
}

/// Match criteria for a policy rule. All non-`None` fields must match.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PolicyMatchConfig {
    /// Email domain suffix (e.g., `"company.com"`). Never matches a Microsoft
    /// Entra identity, whose `email` is unverified and user-editable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    /// Exact OIDC issuer URL.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    /// Exact email address. Never matches a Microsoft Entra identity.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Required group membership.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
}

/// Scopes granted by a policy rule.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PolicyScopesConfig {
    /// Allowed backends. `["*"]` or empty = all.
    #[serde(default)]
    pub backends: Vec<String>,
    /// Allowed tools. `["*"]` or empty = all.
    #[serde(default)]
    pub tools: Vec<String>,
    /// Rate limit in requests/minute (0 = unlimited).
    #[serde(default)]
    pub rate_limit: u32,
}

/// Runtime OIDC verification parameters (derived from `KeyServerConfig`).
#[derive(Debug, Clone)]
pub struct KeyServerOidcConfig {
    /// Maximum age of an incoming OIDC token (seconds).
    pub max_token_age_secs: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn provider(issuer: &str, audiences: Vec<&str>) -> KeyServerProviderConfig {
        KeyServerProviderConfig {
            issuer: issuer.to_string(),
            jwks_uri: None,
            discovery_url: None,
            auto_discover: true,
            audiences: audiences.into_iter().map(String::from).collect(),
            allowed_domains: Vec::new(),
            login: None,
        }
    }

    fn enabled_with(providers: Vec<KeyServerProviderConfig>) -> KeyServerConfig {
        KeyServerConfig {
            enabled: true,
            oidc: providers,
            ..KeyServerConfig::default()
        }
    }

    /// GW.4: an enabled provider with a non-empty audience passes validation.
    #[test]
    fn validate_accepts_non_empty_audience() {
        let cfg = enabled_with(vec![provider(
            "https://accounts.google.com",
            vec!["client-id"],
        )]);
        assert!(cfg.validate().is_ok());
    }

    /// GW.4: an enabled provider with an empty audience list is rejected at load
    /// (audience-confusion fail-closed).
    #[test]
    fn validate_rejects_empty_audience_list() {
        let cfg = enabled_with(vec![provider("https://issuer.example", vec![])]);
        let err = cfg
            .validate()
            .expect_err("empty audiences must fail closed");
        let msg = err.to_string();
        assert!(
            msg.contains("audience"),
            "message names the audience gap: {msg}"
        );
        assert!(
            msg.contains("issuer.example"),
            "message names the offending issuer: {msg}"
        );
    }

    /// GW.4: a whitespace-only audience is not a real audience — still rejected.
    #[test]
    fn validate_rejects_whitespace_only_audience() {
        let cfg = enabled_with(vec![provider("https://issuer.example", vec!["   "])]);
        assert!(cfg.validate().is_err());
    }

    /// GW.4: the second provider's empty audience is caught even when the first
    /// is valid.
    #[test]
    fn validate_rejects_when_any_provider_lacks_audience() {
        let cfg = enabled_with(vec![
            provider("https://good.example", vec!["aud"]),
            provider("https://bad.example", vec![]),
        ]);
        let err = cfg.validate().expect_err("any bad provider must fail");
        assert!(err.to_string().contains("bad.example"));
    }

    /// A disabled key server is inert: its providers are never validated.
    #[test]
    fn validate_skips_disabled_key_server() {
        let cfg = KeyServerConfig {
            enabled: false,
            oidc: vec![provider("https://issuer.example", vec![])],
            ..KeyServerConfig::default()
        };
        assert!(cfg.validate().is_ok());
    }
}

#[cfg(test)]
mod cwe532_debug_redaction {
    use super::*;

    const SENTINEL: &str = "SENTINEL_SECRET_a1b2c3";

    // KeyServerConfig::Debug must never surface the admin revocation token.
    #[test]
    fn key_server_config_debug_redacts_admin_token() {
        let cfg = KeyServerConfig {
            admin_token: Some(SENTINEL.to_string()),
            ..KeyServerConfig::default()
        };
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains(SENTINEL), "leaked admin_token: {dbg}");
        assert!(
            dbg.contains("<redacted>"),
            "missing redaction marker: {dbg}"
        );
    }
}
