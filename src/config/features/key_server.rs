// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Key Server configuration — OIDC identity to temporary scoped API keys.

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
///     - match: { issuer: "https://accounts.google.com", domain: "company.com" }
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
    #[serde(
        default = "default_token_ttl_secs",
        deserialize_with = "crate::duration_bound::secs"
    )]
    pub token_ttl_secs: u64,
    /// Maximum active tokens per identity before new issuance is rejected (default: 5).
    #[serde(default = "default_max_tokens_per_identity")]
    pub max_tokens_per_identity: u32,
    /// Maximum age of an incoming OIDC token in seconds (replay protection, default: 300).
    #[serde(
        default = "default_max_oidc_token_age_secs",
        deserialize_with = "crate::duration_bound::secs"
    )]
    pub max_oidc_token_age_secs: u64,
    /// How often to reap expired tokens from the in-memory store (seconds, default: 60).
    #[serde(
        default = "default_cleanup_interval_secs",
        deserialize_with = "crate::duration_bound::secs"
    )]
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
    /// The installation key for audit records' `email_hash`, as a secret
    /// reference (`env:`, `file:`, keychain) resolving to exactly 64 lowercase
    /// hex digits (`openssl rand -hex 32`). Optional: when unset, the first
    /// enabled start generates a key in `key-server-email-hmac.json` under the
    /// gateway data directory. Left out of a rendered config when unset, so
    /// every existing config reads as before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_email_hmac_secret_ref: Option<String>,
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
            .field(
                "audit_email_hmac_secret_ref",
                &redact_opt(&self.audit_email_hmac_secret_ref),
            )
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
            audit_email_hmac_secret_ref: None,
            delegated_bearer: false,
        }
    }
}

impl KeyServerConfig {
    /// Refuse an email-based rule that could never match: a policy or role
    /// rule with `email`/`domain`, or a provider's `allowed_domains`, whose
    /// provider is not trusted for email (no `email_trusted`, not Google),
    /// and any such value the address parser rejects. Run on load and on
    /// every reload, so a refused change never replaces a running config.
    ///
    /// # Errors
    ///
    /// [`Error::ConfigValidation`] naming the first offending entry and the fix.
    pub fn validate_email_trust(
        &self,
        roles: &crate::control_plane::ControlPlaneRoleMappingConfig,
    ) -> Result<()> {
        use crate::key_server::email_trust::{
            normalize_domain, normalize_email, provider_issuer, provider_trusts_email,
        };
        // Only a `key_server.oidc` entry can be trusted: a Cloudflare Access
        // identity never reaches these rules, so its issuer never is.
        let trusts = |issuer: &str| {
            self.oidc
                .iter()
                .find(|p| p.issuer == provider_issuer(issuer))
                .is_some_and(provider_trusts_email)
        };
        let refuse = |at: String, issuer: &str| {
            let why = if self
                .oidc
                .iter()
                .any(|p| p.issuer == provider_issuer(issuer))
            {
                // The entry to opt in: `mcp-gateway` for a full assertion issuer.
                let entry = provider_issuer(issuer);
                format!(
                    "provider '{issuer}' is not trusted for email, so it could never match. Set \
                     `email_trusted: true` on the key_server.oidc entry '{entry}' if the provider \
                     verifies the addresses it signs and users cannot edit them; otherwise \
                     match on `group` instead"
                )
            } else {
                format!(
                    "no key_server.oidc entry has issuer '{issuer}', so it could never match \
                     (Cloudflare Access identities never reach these rules); match on `group` \
                     instead"
                )
            };
            Err(Error::ConfigValidation(format!(
                "{at} matches on email or domain, but {why}"
            )))
        };
        // Names the entry and field, never the value: a config error can reach
        // logs, and a criterion may hold a person's address.
        let malformed = |at: String, field: &str| {
            Err(Error::ConfigValidation(format!(
                "{at}.{field} is not a valid address or domain and would never match"
            )))
        };
        // `trusted` is the opt-in of the provider entry the rule is judged
        // against, decided by the caller.
        let check = |at: String,
                     issuer: &str,
                     trusted: bool,
                     email: Option<&String>,
                     domain: Option<&String>| {
            if email.is_some_and(|e| normalize_email(e).is_none()) {
                return malformed(at, "email");
            }
            if domain.is_some_and(|d| normalize_domain(d).is_none()) {
                return malformed(at, "domain");
            }
            if (email.is_some() || domain.is_some()) && !trusted {
                return refuse(at, issuer);
            }
            Ok(())
        };
        for (i, p) in self.oidc.iter().enumerate() {
            // An entry's own domains follow its own opt-in, never one borrowed
            // from another entry or verifier with the same issuer.
            let trusted = provider_trusts_email(p);
            for (j, d) in p.allowed_domains.iter().enumerate() {
                let at = format!("key_server.oidc[{i}].allowed_domains[{j}]");
                if normalize_domain(d).is_none() {
                    return Err(Error::ConfigValidation(format!(
                        "{at} is not a valid domain and would never match"
                    )));
                }
                if !trusted {
                    return refuse(at, &p.issuer);
                }
            }
        }
        for (i, rule) in self.policies.iter().enumerate() {
            let m = &rule.match_criteria;
            check(
                format!("key_server.policies[{i}]"),
                &m.issuer,
                trusts(&m.issuer),
                m.email.as_ref(),
                m.domain.as_ref(),
            )?;
        }
        for (i, rule) in roles.rules.iter().enumerate() {
            let at = format!("control_plane.role_mapping rule {i}");
            check(
                at,
                &rule.issuer,
                trusts(&rule.issuer),
                rule.email.as_ref(),
                rule.domain.as_ref(),
            )?;
        }
        Ok(())
    }

    /// Resolve the admin token, expanding `env:VAR_NAME` syntax.
    ///
    /// # Errors
    ///
    /// Returns an error if the value is an empty literal, or an `env:VAR_NAME`
    /// reference whose variable is unset or empty in `overlay` (C4).
    pub fn resolve_admin_token(
        &self,
        overlay: &crate::config::EnvOverlay,
    ) -> Result<Option<String>> {
        self.admin_token.as_ref().map_or(Ok(None), |t| {
            crate::config::secret_ref::SecretRef::parse(t)
                .resolve("key_server.admin_token", overlay)
                .map(Some)
        })
    }

    /// Resolve `audit_email_hmac_secret_ref` to its text, when set.
    ///
    /// # Errors
    ///
    /// When the reference cannot be resolved.
    pub fn resolve_audit_email_hmac(
        &self,
        overlay: &crate::config::EnvOverlay,
    ) -> Result<Option<String>> {
        self.audit_email_hmac_secret_ref
            .as_ref()
            .map_or(Ok(None), |t| {
                crate::config::secret_ref::SecretRef::parse(t)
                    .resolve("key_server.audit_email_hmac_secret_ref", overlay)
                    .map(Some)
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
    /// Returns [`Error::ConfigValidation`] for a provider whose issuer an
    /// earlier provider already has, the first provider with an empty
    /// (or whitespace-only) audience list, or the first policy rule whose
    /// issuer is blank or unconfigured, whose `email`/`domain`/`group` is
    /// blank, or which is issuer-only on a public multi-tenant issuer (A9).
    pub fn validate(&self) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        for (idx, provider) in self.oidc.iter().enumerate() {
            // The verifier and the bearer recheck take the FIRST entry with a
            // token's issuer, so a later one is dead config: its audiences,
            // allowed_domains and email_trusted would silently never apply.
            if let Some(first) = self.oidc[..idx]
                .iter()
                .position(|p| p.issuer == provider.issuer)
            {
                return Err(Error::ConfigValidation(format!(
                    "key_server.oidc[{first}] and key_server.oidc[{idx}] have the same issuer \
                     '{}'; only the first is ever used, so the second's settings would be \
                     ignored. Merge them into one entry",
                    crate::security::http_diagnostics::diagnostic_url(&provider.issuer)
                )));
            }
            // MIK-8518: a provider under a reserved authority would mint
            // verified subjects that collide with the gateway's own grants.
            let issuer = provider.issuer.trim();
            if crate::identity_grants::RESERVED_AUTHORITIES.contains(&issuer) {
                return Err(Error::ConfigValidation(format!(
                    "key_server.oidc[{idx}].issuer '{issuer}' is a reserved grant authority (mtls, \
                     agent_oauth, api_key); use the provider's real https issuer URL"
                )));
            }
            // Only a received gateway assertion may carry this shape; the
            // verifier keys on the exact string, so that is judged too.
            let shaped = |s: &str| crate::key_server::email_trust::assertion_tenant(s).is_some();
            if shaped(issuer) || shaped(&provider.issuer) {
                return Err(Error::ConfigValidation(format!(
                    "key_server.oidc[{idx}].issuer is a received-assertion authority; name the \
                     `mcp-gateway` entry or the provider's real https issuer URL"
                )));
            }
            let has_audience = provider.audiences.iter().any(|a| !a.trim().is_empty());
            if !has_audience {
                return Err(Error::ConfigValidation(format!(
                    "key_server.oidc[{idx}] (issuer '{}') must declare at least one non-empty \
                     audience; an empty `audiences` list accepts a token minted for any client \
                     (audience-confusion, MIK-6784)",
                    crate::security::http_diagnostics::diagnostic_url(&provider.issuer)
                )));
            }
            // MIK-7704: discovery and keys come from these URLs; over cleartext
            // anyone on the path can swap the keys and mint accepted tokens.
            if crate::key_server::oidc::is_cleartext_url(&provider.issuer) {
                return Err(Error::ConfigValidation(format!(
                    "key_server.oidc[{idx}] issuer '{}' is non-HTTPS and off this machine; \
                     use https://, or http:// only to a loopback host",
                    crate::security::http_diagnostics::diagnostic_url(&provider.issuer)
                )));
            }
            for (field, url) in [
                ("jwks_uri", &provider.jwks_uri),
                ("discovery_url", &provider.discovery_url),
            ] {
                // The URL is not echoed: an operator-written one may carry a query.
                if url
                    .as_deref()
                    .is_some_and(crate::key_server::oidc::is_cleartext_url)
                {
                    return Err(Error::ConfigValidation(format!(
                        "key_server.oidc[{idx}].{field} is non-HTTPS and off this machine; \
                         use https://, or http:// only to a loopback host"
                    )));
                }
            }
        }
        for (idx, policy) in self.policies.iter().enumerate() {
            self.validate_policy_match(idx, &policy.match_criteria)?;
        }
        Ok(())
    }

    /// Refuse a rule that names no configured issuer, has a blank
    /// discriminator, or is issuer-only on a public multi-tenant issuer.
    fn validate_policy_match(&self, idx: usize, m: &PolicyMatchConfig) -> Result<()> {
        let refuse = |why: String| {
            Err(Error::ConfigValidation(format!(
                "key_server.policies[{idx}].match: {why}"
            )))
        };
        if m.issuer.trim().is_empty() {
            return refuse("issuer is blank; every rule must name its OIDC issuer".to_string());
        }
        if !self
            .oidc
            .iter()
            .any(|p| p.issuer == crate::key_server::email_trust::provider_issuer(&m.issuer))
        {
            return refuse(format!(
                "issuer '{}' is not one of key_server.oidc[].issuer, so the rule can never match",
                m.issuer
            ));
        }
        for (field, value) in [
            ("email", &m.email),
            ("domain", &m.domain),
            ("group", &m.group),
        ] {
            if value.as_deref().is_some_and(|v| v.trim().is_empty()) {
                return refuse(format!("'{field}' is blank; omit it or give it a value"));
            }
        }
        let issuer_only = m.email.is_none() && m.domain.is_none() && m.group.is_none();
        // A full assertion issuer is judged by the provider it names.
        let judged = crate::key_server::email_trust::assertion_origin(&m.issuer);
        if issuer_only && is_public_multi_tenant_issuer(judged) {
            return refuse(format!(
                "issuer-only rule on multi-tenant issuer '{}' admits every account it issues \
                 for our audience; add a domain, email or group condition",
                m.issuer
            ));
        }
        Ok(())
    }
}

/// Issuers where anyone can obtain a token for our audience, so a rule with
/// no discriminator admits everyone. Any other multi-tenant issuer behaves
/// the same way; these two are the ones the gateway recognises.
const PUBLIC_MULTI_TENANT_ISSUER_HOSTS: [&str; 2] =
    ["accounts.google.com", "token.actions.githubusercontent.com"];

/// Compare by host so `https://accounts.google.com`, the scheme-less
/// `accounts.google.com` Google also uses as `iss`, and a trailing slash or
/// case variant all count.
fn is_public_multi_tenant_issuer(issuer: &str) -> bool {
    let trimmed = issuer.trim().trim_end_matches('/');
    let host = trimmed
        .get(..8)
        .filter(|scheme| scheme.eq_ignore_ascii_case("https://"))
        .map_or(trimmed, |_| &trimmed[8..]);
    PUBLIC_MULTI_TENANT_ISSUER_HOSTS
        .iter()
        .any(|public| public.eq_ignore_ascii_case(host))
}

/// Configuration for a single OIDC identity provider.
#[derive(Debug, Clone, Serialize, Deserialize)]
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
    /// Restrict to these email domains. Empty = any domain accepted. Only a
    /// trusted address (see `email_trusted`) can be a member.
    #[serde(default)]
    pub allowed_domains: Vec<String>,
    /// Trust this provider's `email` claim for authorization (`allowed_domains`,
    /// policy `email`/`domain`, control-plane role mapping) when the token
    /// marks it verified. Off by default: set it only for a provider that
    /// verifies the addresses it signs and does not let users edit them.
    /// Google needs no setting: its addresses count on the Workspace domain
    /// its `hd` claim names, or on gmail.com. Written out only when set, so a
    /// saved config without it is unchanged.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub email_trusted: bool,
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

/// Match criteria for a policy rule. The issuer and every non-`None` field
/// must match.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PolicyMatchConfig {
    /// Exact email domain, ASCII case-insensitive (e.g., `"company.com"`).
    /// Not a suffix: subdomains need their own rule. Matches only a verified
    /// email.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    /// Exact OIDC issuer URL. Required; must equal a `key_server.oidc[].issuer`,
    /// or be the full received-assertion issuer `mcp-gateway:<n>:<provider>`
    /// of the `mcp-gateway` entry, which matches the people of one provider.
    /// The bare `mcp-gateway` matches every received gateway assertion.
    pub issuer: String,
    /// Exact email address, ASCII case-insensitive. Matches only a verified
    /// email.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Required group membership.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
}

/// Scopes granted by a policy rule.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PolicyScopesConfig {
    /// Allowed backends: exact names, or `["*"]` for all; any other `*` is
    /// refused at load (MIK-8298). Empty or absent = none, and the key server
    /// refuses to issue a token for the rule.
    #[serde(default)]
    pub backends: Vec<String>,
    /// Allowed tools: exact names or a trailing `prefix*`; `["*"]` or empty =
    /// all. Any other `*` is refused at load (MIK-8298).
    #[serde(default)]
    pub tools: Vec<String>,
    /// Rate limit in requests/minute (0 = unlimited).
    #[serde(default)]
    pub rate_limit: u32,
}

/// Runtime OIDC verification parameters (derived from `KeyServerConfig`).
#[derive(Debug, Clone)]
pub struct KeyServerOidcConfig {
    /// How old an incoming token's `iat` may be.
    // ci-allow-secret-debug: an age bound, not a credential
    pub token_age: crate::key_server::TokenAgeCap,
}

#[cfg(tp5)]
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
            email_trusted: false,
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

    fn refusal(cfg: &KeyServerConfig) -> String {
        cfg.validate()
            .expect_err("a cleartext OIDC URL off this machine must refuse to load")
            .to_string()
    }

    // MIK-7704: discovery and the JWKS guess are fetched from the issuer URL,
    // so a cleartext issuer lets anyone on the path swap the signing keys.
    #[test]
    fn http_issuer_off_this_machine_is_refused_at_load() {
        let message = refusal(&enabled_with(vec![provider(
            "http://idp.example",
            vec!["a"],
        )]));
        assert!(message.contains("non-HTTPS"), "{message}");
        assert!(message.contains("oidc[0]"), "names the provider: {message}");
    }

    #[test]
    fn http_jwks_uri_or_discovery_url_off_this_machine_is_refused_at_load() {
        let mut jwks = provider("https://idp.example", vec!["a"]);
        jwks.jwks_uri = Some("http://idp.example/jwks?k=secret".into());
        let message = refusal(&enabled_with(vec![jwks]));
        assert!(message.contains("jwks_uri"), "{message}");
        assert!(
            !message.contains("secret"),
            "must not echo the URL: {message}"
        );

        let mut discovery = provider("https://idp.example", vec!["a"]);
        discovery.discovery_url =
            Some("http://idp.example/.well-known/openid-configuration".into());
        let message = refusal(&enabled_with(vec![discovery]));
        assert!(message.contains("discovery_url"), "{message}");
    }

    // Loopback never leaves the machine: the same carve-out the cleartext
    // backend guard makes. An uppercase scheme is still https.
    #[test]
    fn loopback_http_and_uppercase_https_load() {
        for issuer in [
            "http://127.0.0.1:8080",
            "http://localhost",
            "http://[::1]:9000",
            "HTTPS://idp.example",
        ] {
            let mut p = provider(issuer, vec!["a"]);
            p.jwks_uri = Some("http://127.0.0.1:39400/.well-known/jwks.json".into());
            let cfg = enabled_with(vec![p]);
            assert!(cfg.validate().is_ok(), "{issuer}: {:?}", cfg.validate());
        }
    }

    // An issuer may carry userinfo, a tenant path or a query; a refusal is
    // printed on startup and pasted into support threads, so it echoes the
    // origin only (MIK-7221).
    #[test]
    fn issuer_refusals_echo_only_the_origin() {
        let cleartext = provider("http://user:pw@idp.example/tenant?k=secret", vec!["a"]);
        let no_audience = provider("https://user:pw@idp.example/tenant?k=secret", vec![]);
        for p in [cleartext, no_audience] {
            let message = refusal(&enabled_with(vec![p]));
            assert!(
                message.contains("://idp.example"),
                "names the origin: {message}"
            );
            for leaked in ["user", "pw", "tenant", "secret"] {
                assert!(!message.contains(leaked), "leaked {leaked:?}: {message}");
            }
        }
    }

    // An issuer that is not a URL (the gateway's own `mcp-gateway`
    // assertions, examples/token-exchange-live.yaml) is never fetched; only
    // its explicit jwks_uri is, and that is checked on its own.
    #[test]
    fn opaque_issuer_with_explicit_jwks_uri_loads() {
        let mut p = provider("mcp-gateway", vec!["a"]);
        p.auto_discover = false;
        p.jwks_uri = Some("http://127.0.0.1:39400/.well-known/jwks.json".into());
        assert!(enabled_with(vec![p]).validate().is_ok());
    }

    /// MIK-8518 T9: an `oidc` provider whose issuer is a reserved grant
    /// authority is refused at load: its tokens would otherwise arrive as
    /// verified `api_key:` subjects and bypass the API-key-only fallback.
    /// RED on the base (the config loads).
    #[test]
    fn validate_refuses_a_reserved_grant_authority_as_oidc_issuer() {
        for reserved in ["api_key", "mtls", "agent_oauth"] {
            let mut p = provider(reserved, vec!["client-id"]);
            p.jwks_uri = Some("https://idp.example/.well-known/jwks.json".into());
            let Err(refusal) = enabled_with(vec![p]).validate() else {
                panic!("issuer '{reserved}': loaded, want a reserved-authority refusal");
            };
            assert!(
                matches!(refusal, crate::Error::ConfigValidation(_)),
                "issuer '{reserved}': refused at validation: {refusal}"
            );
            assert!(
                refusal.to_string().contains(reserved),
                "issuer '{reserved}': the message names it: {refusal}"
            );
            assert!(
                refusal.to_string().contains("reserved"),
                "issuer '{reserved}': the message names the reservation: {refusal}"
            );
            assert!(
                refusal.to_string().contains("https"),
                "issuer '{reserved}': the message points to the real https issuer URL: {refusal}"
            );
        }
    }
}

#[cfg(test)]
mod cwe532_debug_redaction {
    use super::*;

    const SENTINEL: &str = "SENTINEL_SECRET_a1b2c3";

    // KeyServerConfig::Debug must never surface the admin revocation token.
    #[cfg(tp5)]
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
