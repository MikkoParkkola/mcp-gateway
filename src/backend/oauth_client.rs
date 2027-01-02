// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Backend OAuth client construction, split out of `lifecycle.rs` to keep
//! that file from growing.

use std::sync::Arc;

use tracing::info;

use super::Backend;
#[cfg(any(test, feature = "webui"))]
use crate::oauth::client::sign_in::SignIn;
#[cfg(feature = "webui")]
use crate::oauth::client::sign_in::SignInEnd;
use crate::oauth::{OAuthClient, OAuthClientConfig, TokenStorage};
use crate::personal_accounts::{GoogleElsewhere, ProviderFamily};
use crate::{Error, Result};

/// What [`Backend::slot_gateway_credentials`] answers: the slot's credential
/// kind, its static headers and its OAuth client.
type SlotGatewayCredentials = (
    Option<crate::transport::SlotCredential>,
    std::collections::HashMap<String, String>,
    Option<OAuthClient>,
);

impl Backend {
    /// A slot's credential kind (a per-user slot's; `None` for the shared
    /// one) and the gateway's own credentials its transport is built with:
    /// the static headers and the OAuth client. A required binding's
    /// per-user slot (`LentOnly`) carries neither, as the per-user
    /// listener's transport is built.
    pub(super) fn slot_gateway_credentials(
        &self,
        key: &super::PoolKey,
        http_url: &str,
        built_under: crate::security::ssrf::DestinationPolicy,
    ) -> Result<SlotGatewayCredentials> {
        let slot =
            matches!(key, super::PoolKey::PerUser { .. }).then(|| self.per_user_slot_credential());
        if slot == Some(crate::transport::SlotCredential::LentOnly) {
            return Ok((slot, std::collections::HashMap::new(), None));
        }
        Ok((
            slot,
            self.config.headers.clone(),
            self.create_oauth_client(http_url, built_under)?,
        ))
    }

    /// Create OAuth client if OAuth is configured for this backend, under
    /// `destination`: the policy the start that builds it read once, so the
    /// client and its transport cannot be built under two different policies.
    pub(super) fn create_oauth_client(
        &self,
        resource_url: &str,
        destination: crate::security::ssrf::DestinationPolicy,
    ) -> Result<Option<OAuthClient>> {
        let oauth_config = match &self.config.oauth {
            Some(cfg) if cfg.enabled => cfg,
            _ => return Ok(None),
        };

        // F3 sink-side guard. Config::validate() rejects this pairing at load,
        // but programmatic `Backend::new*()` and hot-reload `apply_patch()` build
        // backends from a raw BackendConfig without revalidating. Enforce again
        // here -- the last chokepoint before an OAuth client is created -- so an
        // enabled backend OAuth client is never spun up alongside
        // identity_propagation. The backend OAuth persists a gateway-held token
        // during initialize(), authenticating the transport session as the
        // gateway before any per-request per-user override, silently defeating
        // per-user propagation. Fail closed at the sink.
        if self.config.identity_propagation.is_some() {
            return Err(Error::ConfigValidation(format!(
                "backend '{}' cannot combine identity_propagation with its own enabled oauth \
                 client: the backend oauth persists a gateway-held token during initialize(), \
                 authenticating the transport session as the gateway before the per-request \
                 credential override -- silently defeating per-user propagation (F3).",
                self.name
            )));
        }

        info!(backend = %self.name, "Initializing OAuth client");

        let http_client = crate::oauth::client::destination::http_client(destination)?;

        #[cfg(test)]
        let seam = self.oauth_test_seam.lock().clone();

        // Get or create token storage
        let storage = Arc::new(
            self.sign_in_storage()
                .map_err(|e| Error::OAuth(format!("Failed to create token storage: {e}")))?,
        );

        // Create OAuth client
        let mut oauth = OAuthClient::with_destination(
            destination,
            http_client,
            self.name.clone(),
            resource_url.to_string(),
            oauth_config.scopes.clone(),
            storage,
            OAuthClientConfig {
                client_id: oauth_config.client_id.clone(),
                client_secret: oauth_config.client_secret.clone(),
                callback_host: oauth_config.callback_host.clone(),
                callback_port: oauth_config.callback_port,
                callback_path: oauth_config.callback_path.clone(),
                token_refresh_buffer_secs: oauth_config.token_refresh_buffer_secs,
            },
        )
        .with_login_gate(Arc::clone(&self.login_gate))
        .with_sign_in_status(Arc::clone(&self.sign_in.status));
        oauth.listed_private = self
            .listed_private
            .load(std::sync::atomic::Ordering::SeqCst);

        #[cfg(test)]
        let oauth = match seam {
            Some(seam) => oauth.with_open_browser(seam.open_browser),
            None => oauth,
        };

        Ok(Some(oauth))
    }

    /// Test-only: encrypt this backend's sign-ins with `keys`.
    #[cfg(all(test, feature = "webui"))]
    pub(crate) fn seal_with_for_test(&self, keys: Arc<dyn crate::oauth::SignInKeys>) {
        if let Some(seam) = &mut *self.oauth_test_seam.lock() {
            seam.keys = Some(keys);
        }
    }

    /// Where this backend's sign-in is saved, encrypted with a key of the
    /// gateway's config.
    pub(super) fn sign_in_storage(&self) -> Result<TokenStorage> {
        let resolver = self.secret_resolver.get();
        #[cfg(test)]
        if let Some(seam) = &*self.oauth_test_seam.lock() {
            let folder = seam.storage_dir.clone();
            let chosen = resolver.and_then(|resolver| resolver.chosen_sign_in_keys());
            return match chosen.or_else(|| seam.keys.clone()) {
                Some(keys) => TokenStorage::with_keys(folder, keys),
                None => TokenStorage::new(folder),
            };
        }
        TokenStorage::default_location(
            resolver.map_or_else(crate::oauth::no_config_read, |r| r.sign_in_keys()),
        )
    }
}

impl Backend {
    /// This backend's sign-in as an operator acts on it: one in-memory
    /// snapshot, with no storage read, refresh or network call.
    #[cfg(any(test, feature = "webui"))]
    pub(crate) fn sign_in(&self) -> SignIn {
        self.sign_in_given(self.shared_entry().auth_wait.get())
    }

    /// [`Backend::sign_in`] for a wait already read, so one caller never
    /// sees two answers to one question. Order: no `oauth` block, then an
    /// unchecked issuer, then a wait over a held token, then the token cases.
    #[cfg(any(test, feature = "webui"))]
    fn sign_in_given(&self, waiting: bool) -> SignIn {
        if !self
            .config
            .oauth
            .as_ref()
            .is_some_and(|oauth| oauth.enabled)
        {
            return if waiting {
                SignIn::WaitingElsewhere
            } else {
                SignIn::NotOAuth
            };
        }
        match self.sign_in.status.snapshot() {
            SignIn::SignedIn { .. } if waiting => SignIn::Expired,
            held => held,
        }
    }

    /// Whether this backend needs a person to sign in. The one place the
    /// predicate is evaluated; the server row and the overview both call it.
    #[cfg(any(test, feature = "webui"))]
    pub(crate) fn needs_sign_in(&self) -> bool {
        let waiting = self.shared_entry().auth_wait.get();
        waiting || self.sign_in_given(waiting).needs_a_person()
    }
}

#[cfg(feature = "webui")]
impl Backend {
    /// The client a person's sign-in runs on, its issuer resolved. A test's
    /// installed client stands in for the one a start would build.
    ///
    /// # Errors
    ///
    /// Returns an error when the backend has no `oauth` block or no HTTP
    /// endpoint, or discovery fails.
    pub(crate) async fn sign_in_client(&self) -> Result<Arc<OAuthClient>> {
        #[cfg(test)]
        self.sign_in.discovery_pause.pause().await;
        #[cfg(test)]
        if let Some(client) = self.sign_in.installed_client.lock().clone() {
            return Ok(client);
        }
        #[cfg(test)]
        if let Some(client) = CLIENT_BY_NAME.lock().get(&self.name).cloned() {
            return Ok(client);
        }
        let mut client = self.undiscovered_client()?;
        client.initialize().await?;
        Ok(Arc::new(client))
    }

    /// This backend's OAuth client before any discovery.
    fn undiscovered_client(&self) -> Result<OAuthClient> {
        let crate::config::TransportConfig::Http { http_url, .. } = &self.config.transport else {
            return Err(Error::Config(format!(
                "backend '{}' has no HTTP endpoint to sign in to",
                self.name
            )));
        };
        self.create_oauth_client(http_url, self.destination())?
            .ok_or_else(|| Error::Config(format!("backend '{}' has no oauth block", self.name)))
    }

    /// End the sign-in of this server, which was just removed from the
    /// config: delete its saved token, then ask its provider to end the
    /// access. `None` when it had no saved sign-in to end, or
    /// [`SignInEnd::NoneHere`] if one may be left elsewhere. Needs no running
    /// backend: a disabled or removed one is built from its config entry.
    pub(crate) async fn end_sign_in(&self, google: GoogleElsewhere) -> Option<SignInEnd> {
        if !self.has_oauth() {
            return None;
        }
        // The provider names the credential, so it is asked who it is first.
        let client = tokio::time::timeout(DISCOVERY_LIMIT, self.sign_in_client()).await;
        let end = match client {
            Ok(Ok(client)) => client.end_sign_in(google).await?,
            // The backend no longer leads to its sign-in server: look the
            // saved sign-in up by the server recorded for its client id.
            _ => match self.undiscovered_client() {
                Ok(mut client) => client.end_recorded_sign_in(DISCOVERY_LIMIT, google).await?,
                Err(_) => SignInEnd::NotFound,
            },
        };
        // The one line for the log; the sentence names no secret.
        let (backend, said) = (self.name.as_str(), end.user_note());
        info!(backend, "{said}");
        Some(end)
    }
}

#[cfg(feature = "webui")]
impl Backend {
    /// The server `name` of `config`, built but not started and in no registry
    /// anyone reads, under the destination rule a running one would have.
    pub(crate) fn unstarted(config: &crate::config::Config, name: &str) -> Option<Arc<Self>> {
        let entry = config.backends.get(name)?.clone();
        let alone = super::BackendRegistry::new();
        let policy = crate::security::ssrf::DestinationPolicy::for_posture(config.security.posture);
        #[allow(
            clippy::disallowed_methods,
            reason = "Lifecycle: a registry private to this call; nobody reads from it"
        )]
        let ruled = alone.enforce_destinations(policy, &config.security.hardened.private_backends);
        ruled.ok()?;
        let cache_ttl = config.meta_mcp.cache_ttl;
        let backend = Arc::new(Self::new(name, entry, &config.failsafe, cache_ttl));
        // Without the config's key an encrypted sign-in could not be opened,
        // and its provider would never be asked to end it.
        let overlay = Arc::new(config.env_overlay());
        let env = crate::config::LiveEnv::new(overlay, crate::config::ResolvedEnvFiles::default());
        env.use_sign_in_key(config);
        let resolver = crate::secrets::SecretResolver::new().with_env(Arc::new(env));
        backend.stamp_secret_resolver(Arc::new(resolver));
        #[allow(
            clippy::disallowed_methods,
            reason = "Lifecycle: a registry private to this call; nobody reads from it"
        )]
        let registered = alone.register(Arc::clone(&backend));
        registered.then_some(backend)
    }
}

/// Whether a configured account provider may be Google: yes unless its issuer
/// shows another. Asked where the account store itself is not open.
#[cfg(feature = "webui")]
pub(crate) fn google_account_configured(config: &crate::config::Config) -> bool {
    let accounts = config.accounts.as_ref();
    let descriptors = accounts.and_then(|accounts| accounts.descriptors.as_ref());
    descriptors.is_some_and(|descriptors| {
        descriptors.values().any(|descriptor| {
            let issuer = descriptor.issuer.as_deref();
            issuer.map(ProviderFamily::of_issuer) != Some(ProviderFamily::Other)
        })
    })
}

/// How long a removal waits for the provider's own description of itself.
#[cfg(feature = "webui")]
const DISCOVERY_LIMIT: std::time::Duration = std::time::Duration::from_secs(10);

impl Backend {
    /// Whether this backend is configured for OAuth sign-in.
    pub(crate) fn has_oauth(&self) -> bool {
        self.config
            .oauth
            .as_ref()
            .is_some_and(|oauth| oauth.enabled)
    }

    /// Whether this server may sign in with Google: yes until its provider has
    /// been read in this process and is another.
    fn may_use_google(&self) -> bool {
        self.has_oauth() && self.sign_in.status.provider() != Some(ProviderFamily::Other)
    }
}

/// Whether a server other than `removed` may hold a Google grant: one that is
/// running, or one that is only configured, whose provider is then unknown.
pub(crate) fn google_server(
    config: &crate::config::Config,
    running: &super::BackendRegistry,
    removed: Option<&str>,
) -> GoogleElsewhere {
    #[allow(
        clippy::disallowed_methods,
        reason = "Admin: only whether some server may use Google; no tenant reads a server"
    )]
    let live = running.all();
    let configured = config.backends.iter().any(|(name, entry)| {
        Some(name.as_str()) != removed
            && entry.oauth.as_ref().is_some_and(|oauth| oauth.enabled)
            && !live.iter().any(|backend| backend.name == *name)
    });
    GoogleElsewhere::possible_if(
        configured
            || live
                .iter()
                .any(|backend| Some(backend.name.as_str()) != removed && backend.may_use_google()),
    )
}

/// Test-only: the client a server of this name signs in with, for a row whose
/// command builds its own [`Backend`].
#[cfg(all(test, feature = "webui"))]
static CLIENT_BY_NAME: parking_lot::Mutex<std::collections::BTreeMap<String, Arc<OAuthClient>>> =
    parking_lot::Mutex::new(std::collections::BTreeMap::new());

#[cfg(all(test, feature = "webui"))]
impl Backend {
    /// Test-only: as [`Self::install_oauth_client_for_test`], for any later
    /// backend called `name`; names are unique to a row.
    pub(crate) fn install_named_client_for_test(name: &str, client: OAuthClient) {
        CLIENT_BY_NAME
            .lock()
            .insert(name.to_owned(), Arc::new(client));
    }

    /// Test-only: the OAuth client the sign-in flow uses, in place of the one
    /// a start would build.
    pub(crate) fn install_oauth_client_for_test(&self, client: OAuthClient) {
        *self.sign_in.installed_client.lock() = Some(Arc::new(client));
    }

    /// Test-only: the installed client's in-memory token.
    pub(crate) fn installed_client_token_for_test(&self) -> Option<crate::oauth::TokenInfo> {
        let client = self.sign_in.installed_client.lock().clone()?;
        client.cached_token_for_test()
    }

    /// Test-only: record that this backend's slot now waits on a sign-in,
    /// bumping the wait's generation.
    pub(crate) fn note_auth_wait(&self) {
        self.shared_entry().set_auth_wait();
    }
}
