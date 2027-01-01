// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Ending a server's sign-in: the marker that stops a login opened before the
//! server was removed from being stored afterwards, and the provider's revoke.

use tracing::{info, warn};

use super::super::super::storage::{RefreshState, SaveFor, Stored, TokenInfo};
use super::super::OAuthClient;
#[cfg(feature = "webui")]
use super::super::{
    generate_state,
    refresh_flight::{CREDENTIAL_LOCK_WAIT, Flight, hold_across_processes, lock_flight_until},
    sign_in::SignInEnd,
};
use super::Adopt;
use crate::personal_accounts::{
    GOOGLE_NOT_ASKED, GoogleElsewhere, ProviderFamily, ProviderOutcome, RevocationMaterial,
};
use crate::{Error, Result};

/// Whether an issued token was stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub(super) enum Saved {
    Stored,
    /// Somebody removed the server, or its sign-in, since the request for the
    /// token began.
    Removed,
    /// Another sign-in was saved while a grant without a person was under way.
    Newer,
}

/// The removal marker, and the stored access and refresh token, before a grant
/// is sent.
pub(super) type Began = (Option<String>, Option<(String, Option<String>)>);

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
        self.store_issued_locked(key, token, state, SaveFor::NewSignIn)?;
        Ok(Saved::Stored)
    }

    /// What is stored now, for a later [`Self::store_unless_changed`].
    pub(super) fn stored_now(&self, key: &str) -> Began {
        let state = self.storage.load_refresh_state(key, &self.resource_url);
        let stored = self.storage.stored(key, &self.resource_url).token();
        let tokens = stored.map(|token| (token.access_token, token.refresh_token));
        (state.removed, tokens)
    }

    /// [`Self::stored_now`] for a grant without a person, which only renews:
    /// after a removal, also one by another gateway, nothing is sent.
    ///
    /// # Errors
    ///
    /// The sign-in was removed, and none has been saved since.
    pub(super) fn grant_may_begin(&self, key: &str) -> Result<Began> {
        let began = self.stored_now(key);
        if began.0.is_some() && began.1.is_none() {
            return Err(self.cancelled_by_removal());
        }
        Ok(began)
    }

    /// Store the `token` of a grant without a person, unless a person has
    /// changed something since `began`: a sign-in made meanwhile is worth more,
    /// and a removed one stays removed. Call with both credential locks held.
    ///
    /// # Errors
    ///
    /// The save fails, or an encrypted sign-in is there that does not open.
    pub(super) fn store_unless_changed(
        &self,
        key: &str,
        token: &TokenInfo,
        began: &Began,
    ) -> Result<Saved> {
        self.saved_one_opens()?;
        let now = self.stored_now(key);
        if now.0 != began.0 || (now.1.is_none() && began.1.is_some()) {
            return Ok(Saved::Removed);
        }
        if now.1 != began.1 {
            return Ok(Saved::Newer);
        }
        let state = self.storage.load_refresh_state(key, &self.resource_url);
        self.store_issued_locked(key, token, state, SaveFor::Renewal)?;
        Ok(Saved::Stored)
    }

    /// What a grant without a person comes to when its `token` was not stored:
    /// the newer sign-in, or the answer of a login that lost to a removal.
    pub(super) async fn after_unsaved_grant(
        &self,
        saved: Saved,
        token: TokenInfo,
    ) -> Result<String> {
        if saved == Saved::Newer {
            return match self.adopt_stored_login() {
                Adopt::Took(access) => Ok(access),
                Adopt::Moved | Adopt::Nothing => Err(self.issuer_wait()),
            };
        }
        self.end_unsaved(token, GoogleElsewhere::Possible).await;
        Err(self.cancelled_by_removal())
    }

    /// Store an issued `token` with the credential's locks held, and repair a
    /// damaged refresh-state sidecar. `state` is that sidecar.
    pub(super) fn store_issued_locked(
        &self,
        key: &str,
        token: &TokenInfo,
        state: RefreshState,
        what: SaveFor,
    ) -> Result<()> {
        let save_as = self.storage.settle(key, &self.resource_url, what)?;
        self.storage
            .save_settled(key, &self.resource_url, token, &save_as)?;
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
        // One that cannot be opened is stored too.
        let stored = self.storage.stored(&key, &self.resource_url);
        if !matches!(stored, Stored::Missing) {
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

    /// Delete the stored sign-in and end it at the provider, which is asked
    /// with no lock held. When nothing was stored: [`SignInEnd::NoneHere`] if
    /// the config names neither a client id nor a secret, so that no issuer is
    /// on record, else `None`.
    #[cfg(feature = "webui")]
    pub(crate) async fn end_sign_in(&self, google: GoogleElsewhere) -> Option<SignInEnd> {
        let Ok(key) = self.credential_key() else {
            return Some(SignInEnd::NotFound);
        };
        self.end_sign_in_at(&key, google).await
    }

    /// [`Self::end_sign_in`] for the sign-in stored under `key`. Without
    /// provider metadata it is only deleted.
    #[cfg(feature = "webui")]
    pub(in crate::oauth::client) async fn end_sign_in_at(
        &self,
        key: &str,
        google: GoogleElsewhere,
    ) -> Option<SignInEnd> {
        let (stored, certain) = match self.take_stored(key).await {
            Ok(taken) => taken,
            Err(error) => {
                let backend = self.backend_name.as_str();
                warn!(backend, %error, "could not delete the saved sign-in of a removed server");
                return Some(SignInEnd::StillThere);
            }
        };
        let outcome = match stored {
            Stored::Sealed(token) | Stored::Plain(token) => {
                self.end_at_provider(key, token, google).await
            }
            Stored::Missing => {
                let unrecorded = self.issuer_record().is_none();
                return unrecorded.then_some(SignInEnd::NoneHere);
            }
            Stored::Unreadable(why) => {
                // Without the token the provider cannot be asked, and the
                // access may still be there.
                let backend = self.backend_name.as_str();
                warn!(backend, %why, "deleted a saved sign-in without ending it at the provider");
                ProviderOutcome::Failed
            }
        };
        Some(if certain {
            SignInEnd::Deleted(outcome)
        } else {
            SignInEnd::Uncertain(outcome)
        })
    }

    /// Take the stored token out, behind any refresh that is under way, and
    /// whether it is certain to stay deleted after a power cut. A fresh marker
    /// is written before the delete, and even if there is nothing to delete: a
    /// crash in between must still defeat an open login.
    #[cfg(feature = "webui")]
    async fn take_stored(&self, key: &str) -> Result<(Stored, bool)> {
        let path = self.storage.token_path(key, &self.resource_url);
        let flight = Flight::of(&path);
        let deadline = tokio::time::Instant::now() + CREDENTIAL_LOCK_WAIT;
        let _guard = lock_flight_until(&flight, deadline).await?;
        let _across = hold_across_processes(&path, deadline).await?;
        let stored = self.storage.stored(key, &self.resource_url);
        let state = RefreshState {
            removed: Some(generate_state()),
            ..RefreshState::default()
        };
        self.storage
            .save_refresh_state(key, &self.resource_url, &state)?;
        let certain = self.storage.delete(key, &self.resource_url)?;
        // Counts as an install, so other clients of this server look at
        // storage again instead of using the token they remember.
        *self.current_token.write() = None;
        if let Some(status) = &self.sign_in_status {
            status.record_install(key);
        }
        Ok((stored, certain))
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

    /// The connection for a revoke at `endpoint`: the refresh's own, and only
    /// at the token endpoint's origin, the one place this sign-in is held to.
    /// The server names both addresses, so another host gets no token.
    fn revocation_client(&self, endpoint: &str, token_endpoint: &str) -> Result<reqwest::Client> {
        self.check_destination(endpoint, "revocation_endpoint")?;
        let parsed = |url: &str| {
            url::Url::parse(url).map_err(|_| Error::OAuth("a provider address is not a URL".into()))
        };
        let (listed, token) = (parsed(endpoint)?, parsed(token_endpoint)?);
        // Scheme, host and port: another port is another service.
        if listed.origin() != token.origin() {
            return Err(Error::OAuth(
                "the revocation endpoint is not at the token endpoint's host".into(),
            ));
        }
        self.refresh_client_for(endpoint)
    }
}

#[cfg(feature = "webui")]
#[cfg(tp3)]
#[cfg(test)]
#[path = "removal_tests.rs"]
mod removal_tests;
