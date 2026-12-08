// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Backend OAuth configuration (the `backends.<name>.oauth` stanza).

use serde::{Deserialize, Serialize};

/// OAuth configuration for a backend.
#[derive(Clone, Serialize, Deserialize)]
pub struct OAuthConfig {
    /// Enable OAuth for this backend.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// OAuth scopes to request (if empty, uses server's supported scopes).
    #[serde(default)]
    pub scopes: Vec<String>,
    /// Client ID (optional — uses dynamic registration or generates one if not set).
    #[serde(default)]
    pub client_id: Option<String>,
    /// Client secret for providers that issue fixed credentials (e.g. Slack, Figma).
    /// When set, sent as `client_secret` in the token-exchange request.
    #[serde(default)]
    pub client_secret: Option<String>,
    /// Hostname for the local OAuth callback server (default: `"localhost"`).
    ///
    /// When set to `"localhost"` (the default) the server dual-binds both
    /// `127.0.0.1` and `[::1]` so the redirect works regardless of how the
    /// browser resolves `localhost`.  Set to `"127.0.0.1"` to force IPv4-only.
    #[serde(default)]
    pub callback_host: Option<String>,
    /// Fixed port for the OAuth callback server (default: OS-assigned ephemeral port).
    ///
    /// Use a fixed port (e.g. `8085`) when the OAuth app in the provider dashboard
    /// requires an exact redirect URI (Slack, Figma, etc.).
    #[serde(default)]
    pub callback_port: Option<u16>,
    /// URL path for the OAuth callback endpoint (default: `"/oauth/callback"`).
    ///
    /// Override when a provider requires a specific redirect URI path.
    #[serde(default)]
    pub callback_path: Option<String>,
    /// Seconds before expiry to proactively refresh the token (default: 300).
    #[serde(default = "default_token_refresh_buffer")]
    pub token_refresh_buffer_secs: u64,
    /// Explicitly bless this gateway-held OAuth token for shared use across
    /// every caller on a multi-user gateway (ADR-008 INV-2).
    ///
    /// Default `false` = fail-closed: a multi-user gateway refuses to serve one
    /// stored token to different users, because the token is held per-backend
    /// (not per-user) and would otherwise let user A act as user B. Set `true`
    /// only for a genuinely shared service account (a team bot, a read-only
    /// public API login); every such dispatch is logged. A single-user gateway
    /// ignores this flag — the sole caller always owns the token.
    #[serde(default)]
    pub shared_account: bool,
    /// Pin the authorization server's issuer identifier.
    ///
    /// Unset (the default), the issuer is discovered from the resource's
    /// protected-resource metadata and compared exactly. Set it only for a
    /// provider whose two metadata documents spell the issuer differently;
    /// today that is Google, whose resources advertise
    /// `https://accounts.google.com/` while its own metadata says
    /// `https://accounts.google.com`. The pin must be `https`, must match the
    /// advertised identifier apart from one trailing `/` on an empty path, and
    /// the discovered metadata must equal it exactly.
    #[serde(default)]
    pub issuer: Option<String>,
}

impl Default for OAuthConfig {
    /// The same values an empty `oauth:` stanza deserializes to.
    fn default() -> Self {
        Self {
            enabled: default_true(),
            scopes: Vec::new(),
            client_id: None,
            client_secret: None,
            callback_host: None,
            callback_port: None,
            callback_path: None,
            token_refresh_buffer_secs: default_token_refresh_buffer(),
            shared_account: false,
            issuer: None,
        }
    }
}

// Manual `Debug` that redacts the fixed OAuth client secret (CWE-532, mirrors
// PR #323). A derived `Debug` would print `client_secret` verbatim into any
// trace or error context; only its presence is surfaced.
impl std::fmt::Debug for OAuthConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let redact_opt = |v: &Option<String>| if v.is_some() { "<redacted>" } else { "None" };
        f.debug_struct("OAuthConfig")
            .field("enabled", &self.enabled)
            .field("scopes", &self.scopes)
            .field("client_id", &self.client_id)
            .field("client_secret", &redact_opt(&self.client_secret))
            .field("callback_host", &self.callback_host)
            .field("callback_port", &self.callback_port)
            .field("callback_path", &self.callback_path)
            .field("token_refresh_buffer_secs", &self.token_refresh_buffer_secs)
            .field("shared_account", &self.shared_account)
            .field(
                "issuer",
                &self
                    .issuer
                    .as_deref()
                    .map(crate::security::sanitize::redact_url_for_diagnostics),
            )
            .finish()
    }
}

fn default_token_refresh_buffer() -> u64 {
    300
}
fn default_true() -> bool {
    true
}
