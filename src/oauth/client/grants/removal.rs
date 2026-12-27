// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Ending a server's sign-in: the marker that stops a login opened before the
//! server was removed from being stored afterwards, and the provider's revoke.

use std::time::Duration;

use tracing::{info, warn};

use super::super::super::storage::{RefreshState, TokenInfo};
use super::super::OAuthClient;
#[cfg(feature = "webui")]
use super::super::{
    generate_state,
    refresh_flight::{CREDENTIAL_LOCK_WAIT, Flight, hold_across_processes, lock_flight_until},
    sign_in::SignInEnd,
};
use crate::personal_accounts::{
    GOOGLE_NOT_ASKED, GoogleElsewhere, ProviderFamily, ProviderOutcome, RevocationMaterial,
};
use crate::{Error, Result};

/// Timeout of the client built for a revoke at a host of its own.
const REVOKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Whether a login's token was stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub(super) enum Saved {
    Stored,
    /// Somebody removed the server while the login was open.
    Removed,
}

impl OAuthClient {
    /// The marker of the most recent removal, `None` if there never was one.
    /// Logins take it down first thing. Unlocked on purpose: a stale answer
    /// makes the later comparison fail, which is the safe side.
    pub(super) fn removal_id(&self) -> Result<Option<String>> {
        let key = self.credential_key()?;
        Ok(self
            .storage
            .load_refresh_state(&key, &self.resource_url)
            .removed)
    }

    /// Store a login's `token` if the removal marker is still `began`. Call
    /// with both credential locks held.
    pub(super) fn store_unless_removed(
        &self,
        key: &str,
        token: &TokenInfo,
        began: Option<&str>,
    ) -> Result<Saved> {
        let state = self.storage.load_refresh_state(key, &self.resource_url);
        if state.removed.as_deref() != began {
            return Ok(Saved::Removed);
        }
        self.store_issued_locked(key, token, state)?;
        Ok(Saved::Stored)
    }

    /// Store a login's `token` with the credential's locks held, and repair a
    /// damaged refresh-state sidecar. `state` is that sidecar.
    pub(super) fn store_issued_locked(
        &self,
        key: &str,
        token: &TokenInfo,
        state: RefreshState,
    ) -> Result<()> {
        self.storage.save(key, &self.resource_url, token)?;
        // Every successful save tells the status, so a login or a grant that
        // installs a token no longer leaves the backend reading as signed out.
        self.publish_token_state(Some(token));
        // A token a login issues was never marked in flight, so a damaged
        // sidecar's lost marker cannot name it. Rewrite the sidecar
        // clean, keeping the rotation observation, or every fresh token would
        // be retired at its first refresh.
        if state.damaged {
            let repaired = RefreshState {
                damaged: false,
                ..state
            };
            if let Err(error) = self
                .storage
                .save_refresh_state(key, &self.resource_url, &repaired)
            {
                // The login stands: refusing it over a state file would leave
                // the user with nothing. The next refresh still fails closed;
                // the path names what to remove so the repair can happen.
                let backend = self.backend_name.as_str();
                let path = self.storage.refresh_state_path(key, &self.resource_url);
                let path = path.display();
                warn!(backend = %backend, path = %path, %error, "Could not repair the refresh state after a login; remove this path (a file or a directory) so the next login rebuilds it");
            }
        }
        Ok(())
    }

    /// The answer of a login that lost to a removal: a cancel.
    pub(super) fn cancelled_by_removal(&self) -> Error {
        Error::AuthorizationCancelled {
            backend: self.backend_name.clone(),
        }
    }

    /// End what a terminal or startup login was issued after it lost to a
    /// removal. What else uses Google is not known here, so Google is never
    /// asked, and the person at the terminal reads that the access stays.
    pub(super) async fn end_unsaved_at_terminal(&self, token: TokenInfo) {
        let ended = self.end_unsaved(token, GoogleElsewhere::Possible).await;
        if ended == Some(ProviderOutcome::NotSent) {
            (self.tell)(GOOGLE_NOT_ASKED);
        }
    }

    /// End freshly issued tokens nobody will store. Skipped (`None`) when a
    /// stored sign-in exists, because a provider may treat both as one grant.
    pub(crate) async fn end_unsaved(
        &self,
        token: TokenInfo,
        google: GoogleElsewhere,
    ) -> Option<ProviderOutcome> {
        let key = self.credential_key().ok()?;
        let backend = self.backend_name.as_str();
        if self.storage.load(&key, &self.resource_url).is_some() {
            info!(
                backend,
                "provider revocation withheld: another sign-in of this server is in use"
            );
            return None;
        }
        let ended = self.end_at_provider(&key, token, google).await;
        let outcome = ended.as_str();
        info!(
            backend,
            outcome, "revocation of a sign-in that was never stored"
        );
        Some(ended)
    }

    /// Delete the stored sign-in and end it at the provider; `None` when
    /// nothing was stored. The provider is asked with no lock held.
    #[cfg(feature = "webui")]
    pub(crate) async fn end_sign_in(&self, google: GoogleElsewhere) -> Option<SignInEnd> {
        let Ok(key) = self.credential_key() else {
            return Some(SignInEnd::NotFound);
        };
        let token = match self.take_stored(&key).await {
            Ok(token) => token?,
            Err(error) => {
                let backend = self.backend_name.as_str();
                warn!(backend, %error, "could not delete the saved sign-in of a removed server");
                return Some(SignInEnd::StillThere);
            }
        };
        let outcome = self.end_at_provider(&key, token, google).await;
        Some(SignInEnd::Deleted(outcome))
    }

    /// Take the stored token out, behind any refresh that is under way. A
    /// fresh marker is written before the delete, and even if there is nothing
    /// to delete: a crash in between must still defeat an open login.
    #[cfg(feature = "webui")]
    async fn take_stored(&self, key: &str) -> Result<Option<TokenInfo>> {
        let path = self.storage.token_path(key, &self.resource_url);
        let flight = Flight::of(&path);
        let deadline = tokio::time::Instant::now() + CREDENTIAL_LOCK_WAIT;
        let _guard = lock_flight_until(&flight, deadline).await?;
        let _across = hold_across_processes(&path, deadline).await?;
        let token = self.storage.load(key, &self.resource_url);
        let state = RefreshState {
            removed: Some(generate_state()),
            ..RefreshState::default()
        };
        self.storage
            .save_refresh_state(key, &self.resource_url, &state)?;
        self.storage.delete(key, &self.resource_url)?;
        // Counts as an install, so other clients of this server look at
        // storage again instead of using the token they remember.
        *self.current_token.write() = None;
        if let Some(status) = &self.sign_in_status {
            status.record_install(key);
        }
        Ok(token)
    }

    /// Ask the provider to end `token`, unless the Google rule forbids it or
    /// there is no address the gateway may use.
    async fn end_at_provider(
        &self,
        key: &str,
        token: TokenInfo,
        google: GoogleElsewhere,
    ) -> ProviderOutcome {
        let backend = self.backend_name.as_str();
        let Ok(meta) = self.auth_meta() else {
            return ProviderOutcome::Unsupported;
        };
        let Some(held) = RevocationMaterial::of_tokens(token.refresh_token, token.access_token)
        else {
            return ProviderOutcome::NotApplicable;
        };
        let held = held.unless_google(ProviderFamily::of_issuer(&meta.issuer), google);
        let Some(endpoint) = meta.revocation_endpoint.as_deref() else {
            info!(backend, "the provider lists no revocation endpoint");
            return ProviderOutcome::Unsupported;
        };
        let Ok(client) = self.revocation_client(endpoint, &meta.token_endpoint) else {
            warn!(
                backend,
                "provider revocation skipped: the gateway does not send tokens to the listed address"
            );
            return ProviderOutcome::Unsupported;
        };
        // Authenticated as the refresh request is.
        self.reload_registered_client_id(key);
        let mut credentials = Vec::with_capacity(2);
        if let Some(id) = self.client_id.read().clone() {
            credentials.push(("client_id".to_owned(), id));
        }
        if let Some(secret) = &self.client_secret {
            credentials.push(("client_secret".to_owned(), secret.clone()));
        }
        held.revoke_for_server(backend, &client, endpoint, &credentials)
            .await
    }

    /// The connection for a revoke at `endpoint`; it follows no redirect.
    /// At the token endpoint's own origin it is the refresh's connection,
    /// whatever that may reach. Elsewhere only a public https address will do.
    fn revocation_client(&self, endpoint: &str, token_endpoint: &str) -> Result<reqwest::Client> {
        self.check_destination(endpoint, "revocation_endpoint")?;
        let parsed = |url: &str| {
            url::Url::parse(url).map_err(|_| Error::OAuth("a provider address is not a URL".into()))
        };
        let (listed, token) = (parsed(endpoint)?, parsed(token_endpoint)?);
        // Scheme, host and port: another port is another service.
        if listed.origin() == token.origin() {
            return self.refresh_client_for(endpoint);
        }
        if listed.scheme() != "https" {
            return Err(Error::OAuth("the revocation endpoint is not https".into()));
        }
        // Judges an address written as a number; the pinned client judges
        // what a name resolves to.
        crate::security::ssrf::validate_url_not_ssrf(endpoint)?;
        crate::security::ssrf::pinned_client_builder()
            .map_err(|e| Error::OAuth(format!("Failed to create OAuth HTTP client: {e}")))?
            .timeout(REVOKE_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .https_only(true)
            .build()
            .map_err(|e| Error::OAuth(format!("Failed to create OAuth HTTP client: {e}")))
    }
}

#[cfg(feature = "webui")]
#[cfg(tp3)]
#[cfg(test)]
#[path = "removal_tests.rs"]
mod removal_tests;
