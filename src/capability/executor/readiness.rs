// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Whether a capability's login is in place (MIK-7787, design D4).
//!
//! The bundled catalogue is a library: a capability that declares
//! `auth.required: true` is served only once its credential exists, so a new
//! install lists the keyless capabilities and the user turns a keyed one on by
//! supplying its key. Decided cheaply and without prompting: an environment
//! key is looked up in the same live overlay the executor resolves with; an
//! `oauth:<provider>` key needs a cached or stored token for that provider. A
//! `keychain:` or `file:` key, and a per-caller account credential, cannot be
//! decided without reading a secret or knowing the caller, so they stay served.

use std::collections::HashMap;
use std::path::Path;

use reqwest::StatusCode;

use super::super::{AuthConfig, CapabilityDefinition, RestConfig, amazon, secret_templates};
use super::CapabilityExecutor;
use super::body::sends_body;
use crate::oauth::client::use_stored;
use crate::oauth::{Stored, TokenInfo, TokenStorage};
use crate::{Error, Result};

/// The environment variable an `auth.key` names, in each spelling
/// `fetch_credential` reads: `env:NAME`, `{env.NAME}`, or a bare `NAME`.
fn env_var_of(key: &str) -> Option<&str> {
    if let Some(name) = key.strip_prefix("env:") {
        return Some(name);
    }
    if let Some(name) = key.strip_prefix("{env.").and_then(|k| k.strip_suffix('}')) {
        return Some(name);
    }
    CapabilityExecutor::looks_like_env_var_name(key).then_some(key)
}

/// What a listing looks up for a login.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum LoginKind {
    /// An environment variable.
    Variable,
    /// A provider's token; the answer also depends on whether the asking
    /// capability can refresh it.
    Provider { refreshable: bool },
}

/// What one listing has looked up already: by kind, then by name.
pub(crate) type SeenLogins = HashMap<LoginKind, HashMap<String, bool>>;

/// The answer `seen` holds for `name`, else `look`'s, kept in it. The name is
/// copied only then.
fn seen_or(
    seen: &mut SeenLogins,
    kind: LoginKind,
    name: &str,
    look: impl FnOnce() -> bool,
) -> bool {
    let known = seen.entry(kind).or_default();
    if let Some(answer) = known.get(name) {
        return *answer;
    }
    let answer = look();
    known.insert(name.to_string(), answer);
    answer
}

/// Adds to a 401 or 403 what is probably missing, when the tool sent no key.
/// Such a 401 is not typed as one: there is no login that could be renewed.
pub(super) fn explain_refusal(
    refusal: Error,
    status: StatusCode,
    auth: &AuthConfig,
    config: &RestConfig,
) -> Error {
    let refused = matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN);
    let mut templates = secret_templates(config).into_iter();
    if !refused || auth.required || templates.any(|(_, text)| crate::secrets::names_secret(text)) {
        return refusal;
    }
    let said = match refusal {
        Error::Protocol(text) => text,
        other => other.to_string(),
    };
    Error::Protocol(format!(
        "{said} (this tool sends no key, and the service may ask for one)"
    ))
}

impl CapabilityExecutor {
    /// What is missing before a capability with this `auth` can run, or
    /// `None` when nothing is (or when it cannot be decided here).
    ///
    /// `seen` memoises the answers across one listing, so a catalogue with
    /// many capabilities on one key reads its variable once, or its token file
    /// once per provider, with and without a refresh endpoint. The caller
    /// drops it with the listing.
    pub(crate) fn missing_credential(
        &self,
        auth: &AuthConfig,
        seen: &mut SeenLogins,
    ) -> Option<String> {
        // A per-caller account credential depends on who calls; a shared
        // account is gateway-held, so its key is checked like any other.
        let per_caller = auth
            .account
            .as_deref()
            .is_some_and(|account| !self.account_is_shared(account));
        if !auth.required || per_caller {
            return None;
        }
        if amazon::signs(auth) {
            let [id, secret, _] = amazon::variables(env_var_of(&auth.key)?);
            let mut needed = [id, secret].into_iter();
            return needed.find(|name| !self.has_variable(name, seen));
        }
        if let Some(var) = env_var_of(&auth.key) {
            return (!self.has_variable(var, seen)).then(|| var.to_string());
        }
        let provider = auth.key.strip_prefix("oauth:")?;
        let refreshable = auth.token_endpoint.is_some();
        let logged_in = seen_or(seen, LoginKind::Provider { refreshable }, provider, || {
            // The rule `fetch_oauth_token` runs: an unexpired cached or stored
            // token, or an expired stored one with a refresh token and an
            // endpoint to use it at (the cache is never refreshed). A file that
            // cannot be read or parsed is no login.
            let cached = self
                .oauth_tokens
                .read()
                .get(provider)
                .is_some_and(|t| !t.is_expired());
            cached
                || self
                    .token_storage
                    .as_ref()
                    .and_then(|storage| storage.stored(provider, provider).token())
                    .is_some_and(|token| {
                        !token.is_expired() || (refreshable && token.refresh_token.is_some())
                    })
        });
        (!logged_in).then(|| format!("a {provider} login"))
    }

    fn has_variable(&self, name: &str, seen: &mut SeenLogins) -> bool {
        seen_or(seen, LoginKind::Variable, name, || {
            self.env.get().resolve(name).is_some_and(|v| !v.is_empty())
        })
    }

    /// [`Self::missing_credential`], then the first variable that a header, a
    /// query value or the body of `cap` needs and that is not set: its call
    /// stops without it. A body that is never sent needs nothing. Only for a
    /// REST tool: the other kinds do not fill all of these fields.
    pub(crate) fn missing_key(
        &self,
        cap: &CapabilityDefinition,
        seen: &mut SeenLogins,
    ) -> Option<String> {
        if let Some(missing) = self.missing_credential(&cap.auth, seen) {
            return Some(missing);
        }
        let provider = cap
            .primary_provider()
            .filter(|provider| matches!(provider.service.as_str(), "rest" | ""))?;
        let with_body = sends_body(&provider.config);
        secret_templates(&provider.config)
            .into_iter()
            .filter(|(field, _)| with_body || field != "body")
            .flat_map(|(_, template)| crate::secrets::needed_variables(template))
            .find(|name| !self.has_variable(name, seen))
    }

    /// The executor of a loaded config on the command line, to list and to run
    /// capabilities: `env` is the environment the config starts with, and its
    /// key opens saved sign-ins. The config's account descriptors are declared,
    /// so a shared account is checked and used like any other login. A
    /// per-caller one is not checked, and a call that needs it is refused:
    /// there is no caller here.
    #[must_use]
    pub fn for_command_line(
        config: &crate::config::Config,
        env: std::sync::Arc<crate::config::LiveEnv>,
    ) -> Self {
        let accounts =
            std::sync::Arc::new(crate::identity_propagation::AccountStrategyRegistry::default());
        crate::gateway::declare_account_descriptors(config, &accounts);
        env.use_sign_in_key(config);
        Self::for_config(&config.capabilities)
            .with_env(env)
            .with_account_strategies(accounts)
    }

    /// `provider`'s stored sign-in, an unencrypted one encrypted first.
    ///
    /// # Errors
    ///
    /// There is one, and it cannot be opened.
    pub(super) async fn saved_sign_in(
        storage: &TokenStorage,
        provider: &str,
    ) -> Result<Option<TokenInfo>> {
        let found = use_stored(storage, provider, provider).await;
        if let Stored::Unreadable(why) = &found {
            return Err(Error::Config(format!(
                "OAuth token for '{provider}' cannot be used: {why}"
            )));
        }
        Ok(found.token())
    }

    /// The answer for an expired sign-in. Whoever calls the tool learns the
    /// files' names, the log where they are.
    pub(super) fn expired_sign_in(storage: &TokenStorage, provider: &str) -> Error {
        let sealed = storage.sealed_sign_in_path(provider, provider);
        let plain = storage.token_path(provider, provider);
        tracing::warn!(
            provider,
            encrypted = %sealed.display(),
            unencrypted = %plain.display(),
            "A saved sign-in has expired"
        );
        let name = |path: &Path| {
            let name = path.file_name().unwrap_or_default();
            name.to_string_lossy().into_owned()
        };
        Error::Config(format!(
            "OAuth token for '{provider}' is expired. Sign in again through the gateway. If you \
             put its file there by hand, delete '{}' if it exists and put the new token in '{}'",
            name(&sealed),
            name(&plain)
        ))
    }

    /// When this listed capability stops being listed with no reload: the
    /// moment its last unexpired `oauth:` token reaches the 60 s buffer
    /// `is_expired` applies, in Unix seconds (MIK-7940). `None` when time
    /// alone cannot change it: not listed, not an `oauth:` key, a token with
    /// no expiry, or a stored token that can be refreshed.
    pub(crate) fn listing_expires_at(&self, auth: &AuthConfig) -> Option<u64> {
        if self.missing_credential(auth, &mut HashMap::new()).is_some() {
            return None;
        }
        let provider = auth.key.strip_prefix("oauth:")?;
        let cached = self
            .oauth_tokens
            .read()
            .get(provider)
            .filter(|t| !t.is_expired())
            .map(|t| t.expires_at);
        let stored = self
            .token_storage
            .as_ref()
            .and_then(|storage| storage.stored(provider, provider).token());
        if auth.token_endpoint.is_some()
            && stored.as_ref().is_some_and(|t| t.refresh_token.is_some())
        {
            return None;
        }
        let stored = stored.filter(|t| !t.is_expired()).map(|t| t.expires_at);
        let valid = [cached, stored].into_iter().flatten();
        // Listed while any accepted token is unexpired; one without an expiry
        // never stops counting.
        valid
            .collect::<Option<Vec<u64>>>()?
            .into_iter()
            .max()
            .map(|expires_at| expires_at.saturating_sub(60))
    }

    /// The line `mcp-gateway cap list` prints for `cap`: name, description and
    /// auth type, then `off: needs <KEY>` when [`Self::missing_key`]
    /// says the gateway would not list it. One rule, shared with `tools/list`.
    #[must_use]
    pub fn list_line(&self, cap: &CapabilityDefinition) -> String {
        let auth_info = if cap.auth.required {
            format!(" [{}]", cap.auth.auth_type)
        } else {
            String::new()
        };
        let off = self
            .missing_key(cap, &mut HashMap::new())
            .map(|what| format!(" off: needs {what}"))
            .unwrap_or_default();
        format!("  {} - {}{}{}", cap.name, cap.description, auth_info, off)
    }
}

#[cfg(tp4)]
#[cfg(test)]
#[path = "readiness_list_tests.rs"]
mod list_tests;
