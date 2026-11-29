// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! API keys, configured as sha256 digests with an optional expiry (E4).
//!
//! The gateway never needs a key's plaintext after startup: it hashes the
//! presented key and compares digests. So the config stores only the digest,
//! and a plaintext `key` is refused by name rather than silently hashed.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::auth::AuthConfig;
use crate::config::EnvOverlay;
use crate::{Error, Result};

/// The prefix every configured digest carries.
const DIGEST_PREFIX: &str = "sha256:";

/// The `sha256:<hex>` digest `auth.api_keys[].key_sha256` stores for `key`.
///
/// Public so the `mcp-gateway hash-key` binary shares this one definition of
/// the format with the loader instead of re-deriving it.
#[must_use]
pub fn api_key_digest_spec(key: &[u8]) -> String {
    crate::hashing::sha256_tagged(key)
}

/// The `sha256:<hex>` spec of a digest already taken: it formats and never
/// hashes, so a rotation can write back the digest an entry holds.
#[must_use]
pub(crate) fn digest_spec_of(digest: &[u8; 32]) -> String {
    format!("{DIGEST_PREFIX}{}", hex::encode(digest))
}

/// The shortest credential an operator may choose: `hash-key`
/// refuses a new key under this many BYTES, and a literal or `env:`
/// `auth.bearer_token` under this many CHARACTERS warns at load (refuses under
/// `security.posture: hardened`).
pub(crate) const MIN_SECRET_LEN: usize = 20;

/// Parse `sha256:` followed by exactly 64 lowercase hex characters.
#[must_use]
pub(crate) fn parse_api_key_digest(spec: &str) -> Option<[u8; 32]> {
    let hex_part = spec.strip_prefix(DIGEST_PREFIX)?;
    if hex_part.len() != 64
        || !hex_part
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let mut digest = [0u8; 32];
    hex::decode_to_slice(hex_part, &mut digest).ok()?;
    Some(digest)
}

/// Who holds an API key. Under `security.posture: hardened` only a
/// `personal` key counts as a per-caller identity on its own.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum ApiKeyKind {
    /// Held by several people or agents (the default).
    #[default]
    Shared,
    /// Held by exactly one person.
    Personal,
}

impl ApiKeyKind {
    #[allow(clippy::trivially_copy_pass_by_ref)] // serde passes a reference
    const fn is_shared(&self) -> bool {
        matches!(self, Self::Shared)
    }
}

/// API key configuration for multi-client access.
///
/// `Default` is for struct literals in tests (`..Default::default()`); it adds
/// no serde default. Every field already defaults on its own, and a key with
/// no digest is refused by load validation, not by serde.
///
/// Not `Serialize`: a key is never serialised whole. A config holding keys
/// writes them through the private `KeyOut` mirror below.
#[derive(Clone, Default, Deserialize)]
pub struct ApiKeyConfig {
    /// Legacy plaintext key. Parsed only so the load can refuse it by name;
    /// never written back.
    #[serde(default)]
    pub key: Option<String>,
    /// `sha256:<64 lowercase hex>`, or `env:VAR` holding that form. Produce it
    /// with `mcp-gateway hash-key`.
    #[serde(default)]
    pub key_sha256: Option<String>,
    /// Optional RFC 3339 expiry. A matched key past it is refused with 401.
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
    /// Name for this client: non-empty, unique across `api_keys`, and the
    /// key's identity-grant subject (`api_key:<name>`).
    #[serde(default)]
    pub name: String,
    /// Rate limit (requests per minute, 0 = unlimited).
    #[serde(default)]
    pub rate_limit: u32,
    /// Allowed backends: exact names, or `["*"]` for all; empty or absent is
    /// none. Any other `*` is refused at load (MIK-8298).
    #[serde(default)]
    pub backends: Vec<String>,
    /// Allowed tools (if Some, ONLY these tools are accessible): exact names or
    /// a trailing `prefix*`; any other `*` is refused at load (MIK-8298). Acts as
    /// an allowlist.
    #[serde(default)]
    pub allowed_tools: Option<Vec<String>>,
    /// Denied tools (if Some, these tools are blocked): exact names or a trailing
    /// `prefix*`; any other `*` is refused at load (MIK-8298). Acts as a
    /// blocklist on top of global policy.
    #[serde(default)]
    pub denied_tools: Option<Vec<String>>,
    /// Whether this API key can use admin-only HTTP UI and management tools.
    #[serde(default)]
    pub admin: bool,
    /// Who holds the key; `shared` unless set.
    #[serde(default)]
    pub kind: ApiKeyKind,
    /// The key's principal, 12 lowercase hex digits, written at its first
    /// rotation so the key keeps owning its sessions, grants and tasks under a
    /// new digest (ADR-022). Absent: derived from `key_sha256` as before.
    #[serde(default)]
    pub principal: Option<String>,
    /// The digest the key had before its last rotation, in the forms
    /// `key_sha256` takes. Accepted until `previous_expires_at`, never without it.
    #[serde(default)]
    pub previous_key_sha256: Option<String>,
    /// RFC 3339 end of the rotation's grace; past it the previous digest is
    /// refused.
    #[serde(default)]
    pub previous_expires_at: Option<DateTime<Utc>>,
    /// The admin key that approved this CLI login key: present only on a key
    /// minted by `mcp-gateway login`, and what makes it a CLI key. The key is
    /// live only while that approver is (see `ResolvedAuthConfig`).
    #[serde(default)]
    pub approved_by: Option<ApiKeyBinding>,
    /// The host the CLI reported at login, sanitised; shown on the Keys screen
    /// and never trusted for a decision.
    #[serde(default)]
    pub cli_host: Option<String>,
}

/// How `AuthConfig` writes its keys: field for field what a derived
/// `Serialize` on [`ApiKeyConfig`] wrote (names, order, skip rules), so config
/// files and the reload diff keep their bytes. `ApiKeyConfig` itself is not
/// `Serialize`, so a key can never be serialised whole (`json!(key)` does not
/// compile); only a config that holds keys can, through this mirror.
#[derive(Serialize)]
struct KeyOut<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    key_sha256: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_at: Option<&'a DateTime<Utc>>,
    name: &'a str,
    rate_limit: u32,
    backends: &'a [String],
    allowed_tools: Option<&'a [String]>,
    denied_tools: Option<&'a [String]>,
    admin: bool,
    #[serde(skip_serializing_if = "ApiKeyKind::is_shared")]
    kind: ApiKeyKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    principal: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    previous_key_sha256: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    previous_expires_at: Option<&'a DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    approved_by: Option<&'a ApiKeyBinding>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cli_host: Option<&'a str>,
}

impl<'a> From<&'a ApiKeyConfig> for KeyOut<'a> {
    fn from(config: &'a ApiKeyConfig) -> Self {
        // Exhaustive: a new field fails to compile here until it is mirrored
        // (and added to the golden in api_key_serialize_tests).
        let ApiKeyConfig {
            key: _never_written,
            key_sha256,
            expires_at,
            name,
            rate_limit,
            backends,
            allowed_tools,
            denied_tools,
            admin,
            kind,
            principal,
            previous_key_sha256,
            previous_expires_at,
            approved_by,
            cli_host,
        } = config;
        Self {
            key_sha256: key_sha256.as_deref(),
            expires_at: expires_at.as_ref(),
            name,
            rate_limit: *rate_limit,
            backends,
            allowed_tools: allowed_tools.as_deref(),
            denied_tools: denied_tools.as_deref(),
            admin: *admin,
            kind: *kind,
            principal: principal.as_deref(),
            previous_key_sha256: previous_key_sha256.as_deref(),
            previous_expires_at: previous_expires_at.as_ref(),
            approved_by: approved_by.as_ref(),
            cli_host: cli_host.as_deref(),
        }
    }
}

/// `serialize_with` for `AuthConfig::api_keys`: each key through [`KeyOut`].
pub(super) fn serialize_keys<S: serde::Serializer>(
    keys: &[ApiKeyConfig],
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    serializer.collect_seq(keys.iter().map(KeyOut::from))
}

/// The approver a CLI key is bound to: its stable principal (the quota limit
/// key, 64 lowercase hex) and the full tag of the digest it approved with
/// (64 lowercase hex). Neither is a secret or a digest of the key itself.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiKeyBinding {
    /// The approver's stable principal.
    pub quota_principal: String,
    /// The tag of the digest the approver presented.
    pub digest_tag: String,
}

// Manual `Debug` (CWE-532): a derived one printed the key. The digest is not a
// secret, but it is an offline-guessing target for a short key, so it stays
// out of logs too.
impl std::fmt::Debug for ApiKeyConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let redact = |v: &Option<String>| if v.is_some() { "<redacted>" } else { "None" };
        f.debug_struct("ApiKeyConfig")
            .field("key", &redact(&self.key))
            .field("key_sha256", &redact(&self.key_sha256))
            .field("expires_at", &self.expires_at)
            .field("name", &self.name)
            .field("rate_limit", &self.rate_limit)
            .field("backends", &self.backends)
            .field("allowed_tools", &self.allowed_tools)
            .field("denied_tools", &self.denied_tools)
            .field("admin", &self.admin)
            .field("kind", &self.kind)
            .field("principal", &redact(&self.principal))
            .field("previous_key_sha256", &redact(&self.previous_key_sha256))
            .field("previous_expires_at", &self.previous_expires_at)
            .field(
                "approved_by",
                &if self.approved_by.is_some() {
                    "<bound>"
                } else {
                    "None"
                },
            )
            .field("cli_host", &self.cli_host)
            .finish()
    }
}

impl ApiKeyConfig {
    /// The configured digest as raw bytes, resolving an `env:` reference
    /// through `overlay` by the one secret-reference rule (C4).
    ///
    /// # Errors
    ///
    /// Returns an error if the digest is absent, an `env:` reference resolves
    /// to nothing, or the value is not `sha256:<64 lowercase hex>`. The error
    /// names the field or variable, never the value.
    pub fn resolve_digest(&self, overlay: &EnvOverlay) -> Result<[u8; 32]> {
        let name = &self.name;
        let field = format!("auth.api_keys['{name}'].key_sha256");
        let spec = self
            .key_sha256
            .as_deref()
            .ok_or_else(|| Error::ConfigValidation(format!("{field} is missing")))?;
        let value = crate::config::secret_ref::SecretRef::parse(spec).resolve(&field, overlay)?;
        parse_api_key_digest(&value).ok_or_else(|| malformed(name, spec))
    }

    /// The digest before the last rotation, resolved by the same rule as
    /// [`Self::resolve_digest`]; `None` when the key has none.
    ///
    /// # Errors
    ///
    /// As [`Self::resolve_digest`], naming `previous_key_sha256`.
    pub fn resolve_previous_digest(&self, overlay: &EnvOverlay) -> Result<Option<[u8; 32]>> {
        let Some(spec) = self.previous_key_sha256.as_deref() else {
            return Ok(None);
        };
        let name = &self.name;
        let field = format!("auth.api_keys['{name}'].previous_key_sha256");
        let value = crate::config::secret_ref::SecretRef::parse(spec).resolve(&field, overlay)?;
        parse_api_key_digest(&value)
            .map(Some)
            .ok_or_else(|| malformed_field(name, "previous_key_sha256", spec))
    }

    /// The one derivation of a configured key's principal (ADR-022): the
    /// explicit `principal` when set, otherwise the first 48 bits of `digest`,
    /// the key's current digest.
    #[must_use]
    pub(crate) fn principal_for(
        &self,
        digest: &[u8; 32],
    ) -> crate::gateway::record_principal::InternalPrincipal {
        crate::gateway::auth::configured_key_principal(self.principal.as_deref(), digest)
    }

    /// The key's digest slots, current then previous: a rotated key's previous
    /// digest is a live credential too (ADR-022), so it is read like the current.
    pub(crate) fn digest_specs_mut(&mut self) -> impl Iterator<Item = &mut String> {
        self.key_sha256
            .iter_mut()
            .chain(&mut self.previous_key_sha256)
    }

    /// True when `now` is at or past `expires_at`.
    #[must_use]
    pub(crate) fn is_expired_at(&self, now: DateTime<Utc>) -> bool {
        api_key_expired(self.expires_at, now)
    }
}

/// The one expiry boundary, shared by the load-time warning and the request
/// path: a key is expired at and after `expires_at`, never before it.
#[must_use]
pub(crate) fn api_key_expired(expires_at: Option<DateTime<Utc>>, now: DateTime<Utc>) -> bool {
    expires_at.is_some_and(|at| now >= at)
}

/// [`api_key_expired`] on the wall clock, for the request path. A key with an
/// expiry is expired when the clock cannot be read (MIK-8202); a key without
/// one never needs the clock.
#[must_use]
pub(crate) fn api_key_expired_now(expires_at: Option<DateTime<Utc>>) -> bool {
    use crate::clock::{Validity, expired_by_utc};
    expires_at.is_some_and(|_| {
        expired_by_utc(|now| {
            if api_key_expired(expires_at, now) {
                Validity::Expired
            } else {
                Validity::Live
            }
        }) == Validity::Expired
    })
}

fn malformed(name: &str, spec: &str) -> Error {
    malformed_field(name, "key_sha256", spec)
}

/// The refusal for a digest field whose value is not a digest, naming the
/// field and the reference, never the value.
fn malformed_field(name: &str, field: &str, spec: &str) -> Error {
    if spec.starts_with("file:") || spec.starts_with("keychain:") {
        let holder = if spec.starts_with("file:") {
            "the file"
        } else {
            "the entry"
        };
        return Error::ConfigValidation(format!(
            "auth.api_keys['{name}'].{field} references {spec}, whose content is not a \
             sha256:<64 lowercase hex> digest; store the output of `mcp-gateway hash-key` in \
             {holder}, not the key itself"
        ));
    }
    match spec.strip_prefix("env:") {
        Some(var) => Error::ConfigValidation(format!(
            "auth.api_keys['{name}'].{field} references env:{var}, whose value is not a \
             sha256:<64 lowercase hex> digest; store the output of `mcp-gateway hash-key` in \
             {var}, not the key itself"
        )),
        None => Error::ConfigValidation(format!(
            "auth.api_keys['{name}'].{field} must be sha256: followed by 64 lowercase hex \
             characters, the output of `mcp-gateway hash-key`"
        )),
    }
}

/// A digest field's configured text names a sha256 digest: a literal, or an
/// `env:`, `file:` or `keychain:` reference that resolves to one. An unset or
/// unreadable reference is the required-reference check's to report.
fn check_digest_spec(name: &str, field: &str, spec: &str, overlay: &EnvOverlay) -> Result<()> {
    let value = match spec.strip_prefix("env:") {
        Some(var) => match overlay.resolve(var) {
            Some(value) => value,
            None => return Ok(()),
        },
        // A file (C9) or keychain entry (ADR-028) holding the digest.
        None if spec.starts_with("file:") || spec.starts_with("keychain:") => {
            let path = format!("auth.api_keys['{name}'].{field}");
            match crate::config::secret_ref::SecretRef::parse(spec).resolve(&path, overlay) {
                Ok(value) => value,
                Err(_) => return Ok(()),
            }
        }
        // The C4 wording for an empty secret, so it reads the same.
        None if spec.is_empty() => {
            return Err(Error::ConfigValidation(format!(
                "auth.api_keys['{name}'].{field} is empty."
            )));
        }
        None => spec.to_owned(),
    };
    match parse_api_key_digest(&value) {
        Some(_) => Ok(()),
        None => Err(malformed_field(name, field, spec)),
    }
}

/// The storage form of a principal: 12 lowercase hex digits.
fn is_principal_form(principal: &str) -> bool {
    principal.len() == 12
        && principal
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl AuthConfig {
    /// Refuse API key material the gateway will not hold (E4, APIKEY.1).
    ///
    /// Runs before any `env:` inlining and before any other reader touches the
    /// value, so a plaintext `key` is refused by name, its variable is never
    /// read, and an `env:` digest error can still name its variable. An unset
    /// variable is left to the required-reference check.
    pub(crate) fn validate_api_key_material(&self, overlay: &EnvOverlay) -> Result<()> {
        for key in &self.api_keys {
            let name = &key.name;
            match (&key.key, &key.key_sha256) {
                (Some(_), Some(_)) => {
                    return Err(Error::ConfigValidation(format!(
                        "auth.api_keys['{name}'] sets both key and key_sha256; delete key, \
                         which holds a plaintext key"
                    )));
                }
                (Some(_), None) => {
                    return Err(Error::ConfigValidation(format!(
                        "auth.api_keys['{name}'].key holds a plaintext key; run `mcp-gateway \
                         hash-key` and set key_sha256"
                    )));
                }
                (None, None) => {
                    return Err(Error::ConfigValidation(format!(
                        "auth.api_keys['{name}'] has no key_sha256; run `mcp-gateway hash-key` \
                         and set key_sha256"
                    )));
                }
                (None, Some(spec)) => check_digest_spec(name, "key_sha256", spec, overlay)?,
            }
            if let Some(principal) = key.principal.as_deref()
                && !is_principal_form(principal)
            {
                return Err(Error::ConfigValidation(format!(
                    "auth.api_keys['{name}'].principal must be 12 lowercase hex digits: the \
                     principal the key had before its first rotation"
                )));
            }
            match (&key.previous_key_sha256, key.previous_expires_at) {
                (Some(_), None) => {
                    return Err(Error::ConfigValidation(format!(
                        "auth.api_keys['{name}'] sets previous_key_sha256 without \
                         previous_expires_at; a previous digest is accepted only until \
                         previous_expires_at, so set it or delete previous_key_sha256"
                    )));
                }
                (Some(spec), Some(_)) => {
                    check_digest_spec(name, "previous_key_sha256", spec, overlay)?;
                }
                // An end of grace with nothing to end keeps no secret valid.
                (None, Some(_)) => tracing::warn!(
                    key = %name,
                    "API key sets previous_expires_at without previous_key_sha256; it has no effect"
                ),
                (None, None) => {}
            }
        }
        self.dashboard_session.validate()
    }

    /// MIK-7973 at load and reload: no two credentials may share a principal,
    /// explicit or derived, and (ADR-022) no two may share a digest.
    ///
    /// An `auto` bearer does not exist until startup and is checked there
    /// (`ResolvedAuthConfig::try_from_config`). A reference that does not
    /// resolve is left to the checks that report it.
    pub(crate) fn validate_distinct_principals(&self, overlay: &EnvOverlay) -> Result<()> {
        let bearer = match self.bearer_token.as_deref() {
            None | Some("auto") => None,
            Some(_) => self.resolve_bearer_token(overlay).ok().flatten(),
        };
        // A key whose digests do not resolve is left to the checks that report it.
        let keys: Vec<_> = self
            .api_keys
            .iter()
            .filter_map(|key| {
                let current = key.resolve_digest(overlay).ok()?;
                let previous = key.resolve_previous_digest(overlay).ok()?;
                Some((key, current, previous))
            })
            .collect();
        crate::gateway::auth::refuse_shared_principals(
            bearer.as_deref(),
            keys.iter()
                .map(|(key, current, _)| (key.name.as_str(), key.principal_for(current))),
        )?;
        crate::gateway::auth::refuse_shared_digests(
            bearer.as_deref(),
            keys.iter()
                .map(|(key, current, previous)| (key.name.as_str(), *current, *previous)),
        )
    }

    /// One WARN per key that has already expired. Load does not fail on it:
    /// one lapsed key must not keep the gateway from starting.
    pub(crate) fn warn_expired_keys(&self, now: DateTime<Utc>) {
        for key in self.api_keys.iter().filter(|k| k.is_expired_at(now)) {
            tracing::warn!(key = %key.name, "API key has expired and will be refused");
        }
    }
}
