// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Getting a usable access token: cached, refreshed, or a fresh login.

use super::grants::Adopt;
use super::{OAuthClient, refresh_buffer};
use crate::security::ssrf::is_ssrf_refusal;
use crate::{Error, Result};

impl OAuthClient {
    /// Get a valid access token, refreshing or re-authorizing as needed
    ///
    /// # Errors
    ///
    /// Returns an error if token refresh and re-authorization both fail.
    pub async fn get_token(&self) -> Result<String> {
        // The install was saved under another issuer: no credential of either
        // issuer is used until the transport's token step has re-discovered.
        if self.issuer_differs() {
            return Err(self.issuer_wait());
        }
        // A sign-in confirmed elsewhere since this client last adopted: the
        // cache may be an older token, so take the stored one first.
        if self.install_stale() {
            match self.adopt_installed() {
                Adopt::Took(access) => return Ok(access),
                Adopt::Moved => return Err(self.issuer_wait()),
                Adopt::Nothing => {}
            }
        }
        // Check if we have a valid cached token
        {
            let token = self.current_token.read();
            if let Some(ref t) = *token
                && !t.is_expired()
            {
                return Ok(t.access_token.clone());
            }
        }

        if let Some(refreshed) = self
            .refresh_before_login(crate::oauth::login_gate::FlightWait::Queue)
            .await
        {
            return refreshed;
        }

        // Need to authorize from scratch
        let token = self
            .authorize_shared(super::super::login_gate::interactive(), None)
            .await?;
        self.handed_back(token)
    }

    /// A token obtained across an await, about to be handed back: refused if a
    /// sign-in under another issuer was confirmed meanwhile, as the entry
    /// check would have refused it.
    fn handed_back(&self, token: String) -> Result<String> {
        if self.issuer_differs() {
            return Err(self.issuer_wait());
        }
        Ok(token)
    }

    /// The refresh a caller tries before it would log in: `None` when there is no grant to refresh or the refresh
    /// failed in a way a login can fix; otherwise the refreshed token, or the error that a login must not walk past.
    /// The token step and a backend start both call it, so they treat a lapsed grant alike.
    pub(crate) async fn refresh_before_login(
        &self,
        wait: crate::oauth::login_gate::FlightWait,
    ) -> Option<Result<String>> {
        // Try to refresh if we have a refresh token
        // A refresh sends the stored refresh token; a cached one
        // only says this client has a grant to refresh.
        if self.has_refresh_token() {
            let refreshed = self.refresh_token(wait).await;
            self.publish_sign_in();
            match refreshed {
                Ok(new_token) => return Some(self.handed_back(new_token)),
                // A policy refusal is not an expired grant: re-authorizing
                // would only walk past it.
                Err(e) if is_ssrf_refusal(&e) => return Some(Err(e)),
                // A busy lock is not an expired grant either: no login starts.
                Err(e) if super::refresh_flight::is_credential_lock_busy(&e) => {
                    return Some(Err(e));
                }
                Err(_) => {}
            }
        }
        None
    }

    /// The cached access token, if it is unexpired: one read of the cell, so
    /// no expiry can land between the check and the copy (MIK-8339).
    pub(crate) fn live_token(&self) -> Option<String> {
        if self.install_stale() || self.issuer_differs() {
            return None;
        }
        self.current_token
            .read()
            .as_ref()
            .filter(|token| !token.is_expired())
            .map(|token| token.access_token.clone())
    }

    /// Whether the cached token holds a refresh token.
    fn has_refresh_token(&self) -> bool {
        self.current_token
            .read()
            .as_ref()
            .is_some_and(|t| t.refresh_token.is_some())
    }

    /// The token step a detached request-time task runs (MIK-8339), for a
    /// caller that captured `since` (its cancel epoch) and `cohort` before
    /// it queued. Before a login is led or joined, the refresh observes a
    /// restart or stop (`AuthorizationCancelled`) and ends at
    /// [`OAUTH_AUTHORIZATION_WINDOW`](super::grants::OAUTH_AUTHORIZATION_WINDOW) through
    /// [`LoginGate::classify`](super::super::login_gate::LoginGate::classify),
    /// never falling into a login after its bound. A cached, adopted or
    /// refreshed token is not handed back after a revocation.
    pub(crate) async fn get_token_detached(
        &self,
        interactive: bool,
        since: u64,
        cohort: &std::sync::Arc<super::super::login_gate::Cohort>,
        deadline: tokio::time::Instant,
    ) -> Result<String> {
        if let Some(access) = self.live_token() {
            return self.held_back(access, since);
        }
        if self.issuer_differs() {
            return Err(self.issuer_wait());
        }
        if self.install_stale() {
            match self.adopt_installed() {
                Adopt::Took(access) => return self.held_back(access, since),
                Adopt::Moved => return Err(self.issuer_wait()),
                Adopt::Nothing => {}
            }
        }
        if self.has_refresh_token() {
            let refreshed = match &self.login_gate {
                Some(gate) => {
                    let backend = &self.backend_name;
                    gate.bounded(
                        since,
                        cohort,
                        backend,
                        deadline,
                        self.refresh_token(crate::oauth::login_gate::FlightWait::Queue),
                    )
                    .await?
                }
                None => {
                    self.refresh_token(crate::oauth::login_gate::FlightWait::Queue)
                        .await
                }
            };
            // Every outcome republishes, as in `get_token`.
            self.publish_sign_in();
            match refreshed {
                Ok(token) => return self.held_back(token, since),
                Err(e) if is_ssrf_refusal(&e) => return Err(e),
                // A busy lock is not an expired grant either: no login starts.
                Err(e) if super::refresh_flight::is_credential_lock_busy(&e) => return Err(e),
                Err(_) => {}
            }
        }
        // A login settles its own race with a revocation.
        let token = self
            .authorize_shared_with(interactive, Some(since), Some(cohort), Some(deadline))
            .await?;
        self.handed_back(token)
    }

    /// A cached, adopted or refreshed token of the detached step that set out
    /// at `since`: refused after a revocation, then as [`Self::handed_back`].
    fn held_back(&self, token: String, since: u64) -> Result<String> {
        if self
            .login_gate
            .as_ref()
            .is_some_and(|gate| gate.is_revoked(since))
        {
            return Err(Error::AuthorizationCancelled {
                backend: self.backend_name.clone(),
            });
        }
        self.handed_back(token)
    }

    /// Return the backend name (used by the background refresh task for logging).
    #[must_use]
    pub fn backend_name(&self) -> &str {
        &self.backend_name
    }

    /// Check if the client has a valid token
    pub fn has_valid_token(&self) -> bool {
        let token = self.current_token.read();
        token.as_ref().is_some_and(|t| !t.is_expired())
    }

    /// Return true if the token should be proactively refreshed.
    ///
    /// Triggers when the remaining lifetime is below [`refresh_buffer`]: a set
    /// buffer, else max(300 s, 10 % of the token lifetime).
    #[must_use]
    pub fn needs_proactive_refresh(&self) -> bool {
        let token = self.current_token.read();
        let Some(ref t) = *token else { return false };

        // Tokens with no expiry never need proactive refresh
        let Some(expires_at) = t.expires_at else {
            return false;
        };

        // A scheduler: on a clock that cannot be read the proactive pass is
        // skipped; `is_expired` still guards every use (MIK-8202).
        let Ok(now) = crate::clock::unix_secs() else {
            return false;
        };

        let remaining = expires_at.saturating_sub(now);

        remaining < refresh_buffer(self.token_refresh_buffer_secs, t.lifetime_secs)
    }
}
