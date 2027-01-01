// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Background token renewal: the headless grants tried before a token
//! expires, and the task that tries them.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Mutex as TokioMutex;
use tracing::{debug, warn};

use super::OAuthClient;
use crate::security::ssrf::is_ssrf_refusal;

/// What one background renewal attempt came to.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Renewal {
    /// A headless grant issued a new token.
    Renewed,
    /// The destination policy refused a grant's endpoint. Every later attempt
    /// meets the same policy, and re-authorizing is not the remedy (MIK-7701).
    Refused,
    /// Every headless grant failed: the person must authorize again.
    Exhausted,
    /// Nothing was renewed and nothing new is due from the person: the
    /// credential lock was busy (nothing ran), a sign-in under another issuer
    /// was confirmed before the grant or while it was in flight (its answer is
    /// not this backend's credential), or the sign-in was removed meanwhile.
    /// The loop retries next period without trying another grant on the same
    /// lease.
    Deferred,
}

impl OAuthClient {
    /// Try the headless renewal strategies (`refresh_token`, then
    /// `client_credentials`), stopping at a policy refusal.
    pub(super) async fn attempt_background_renewal(&self) -> Renewal {
        // A sign-in confirmed under another issuer: this client's credential
        // is not spent until the token step has re-discovered.
        let Ok(allowed) = self.issuer_current() else {
            return Renewal::Deferred;
        };
        // A refresh sends the stored refresh token (MIK-8018); a cached one
        // only says this client has a grant to refresh.
        let has_refresh_token = self
            .current_token
            .read()
            .as_ref()
            .is_some_and(|t| t.refresh_token.is_some());

        if has_refresh_token {
            let refreshed = self
                .refresh_token(crate::oauth::login_gate::FlightWait::Queue)
                .await;
            // Every outcome: a refresh that failed may have retired the stored
            // refresh token, which the status must show without a dispatch.
            self.publish_sign_in();
            match refreshed {
                Ok(_) => return Renewal::Renewed,
                Err(e) if is_ssrf_refusal(&e) => return self.refused(&e),
                // A busy lock skips `client_credentials`, which takes the same
                // lease and would wait another bound, then mislog as exhausted.
                Err(e) if super::refresh_flight::is_credential_lock_busy(&e) => {
                    debug!(
                        backend = %self.backend_name,
                        error = %e,
                        "Token refresh deferred: the credential lock is busy"
                    );
                    return Renewal::Deferred;
                }
                Err(e) => {
                    debug!(
                        backend = %self.backend_name,
                        error = %e,
                        "Token refresh failed, trying client_credentials"
                    );
                }
            }
        }

        // Headless, for Beeper-style tokens.
        #[cfg(all(test, feature = "webui"))]
        self.renewal_pause.pause().await;
        match self.try_client_credentials(allowed).await {
            Ok(_) => Renewal::Renewed,
            // A sign-in under another issuer landed while the grant was in
            // flight: as at the entry check above, nothing is renewed and the
            // token step re-discovers. Not exhausted: no new sign-in is due.
            Err(_) if self.issuer_differs() => Renewal::Deferred,
            // The sign-in was removed while the grant was in flight.
            Err(crate::Error::AuthorizationCancelled { .. }) => Renewal::Deferred,
            // The sign-in folder cannot be used, and the log has said so. A new
            // sign-in would be refused too.
            Err(crate::Error::SignInMoved(_)) => Renewal::Deferred,
            Err(e) if is_ssrf_refusal(&e) => self.refused(&e),
            // Its save met the busy lease: deferred, not exhausted, so no
            // misleading re-authorization warning follows.
            Err(e) if super::refresh_flight::is_credential_lock_busy(&e) => {
                debug!(
                    backend = %self.backend_name,
                    error = %e,
                    "Token renewal deferred: the credential lock is busy"
                );
                Renewal::Deferred
            }
            Err(e) => {
                debug!(
                    backend = %self.backend_name,
                    error = %e,
                    "client_credentials renewal failed"
                );
                Renewal::Exhausted
            }
        }
    }

    fn refused(&self, error: &crate::Error) -> Renewal {
        warn!(
            backend = %self.backend_name,
            error = %error,
            "Background token renewal stopped: the destination policy refused it"
        );
        Renewal::Refused
    }

    /// Spawn a background task that proactively refreshes the token before it
    /// expires.  The task runs for the lifetime of the provided `Arc`, or
    /// until the destination policy refuses a renewal.
    ///
    /// The returned `JoinHandle` can be aborted to cancel the task.
    ///
    /// # Panics
    ///
    /// Does not panic.
    pub fn spawn_refresh_task(
        client: Arc<TokioMutex<Self>>,
        backend_name: String,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(Self::refresh_loop(
            client,
            backend_name,
            Self::RENEWAL_CHECK_PERIOD,
        ))
    }

    /// How often the background renewal task checks its token. The first
    /// check comes one full period after the task is spawned (MIK-8258 RACE.1
    /// relies on that to tell its refreshes from a caller's).
    pub(crate) const RENEWAL_CHECK_PERIOD: Duration = Duration::from_secs(60);

    /// The refresh task's body, checking every `period`.
    pub(super) async fn refresh_loop(
        client: Arc<TokioMutex<Self>>,
        backend_name: String,
        period: Duration,
    ) {
        loop {
            tokio::time::sleep(period).await;

            // The task holds a strong `Arc`: dropping the transport does not
            // end it. Only a refusal or `abort()` on the handle does.
            let needs_refresh = {
                let guard = client.lock().await;
                guard.needs_proactive_refresh()
            };

            if needs_refresh {
                let renewal = {
                    let guard = client.lock().await;
                    guard.attempt_background_renewal().await
                };

                match renewal {
                    Renewal::Refused => return,
                    // Already logged at debug where it deferred; the loop
                    // retries next period with no warning.
                    Renewal::Renewed | Renewal::Deferred => {}
                    Renewal::Exhausted => {
                        warn!(
                            backend = %backend_name,
                            "All automatic token renewal strategies failed — \
                             manual re-authorization required"
                        );
                    }
                }
            }
        }
    }
}

#[cfg(tp3)]
#[cfg(test)]
#[path = "no_key_tests.rs"]
mod no_key_tests;
