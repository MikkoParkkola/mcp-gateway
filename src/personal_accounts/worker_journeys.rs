// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `JourneyService`: the router's handle on the consent-journey table (design
//! §5.3, §6.4). Object-safe, like `AccountRevocation`, so the router holds it
//! without naming the provider transport. Every call is offloaded exactly as
//! `commit_grant_if` is: the synchronous store never runs on the event loop.

use std::sync::Arc;

use super::{CallbackOutcome, CallbackRequest, CustodyError, CustodyHandle};
use crate::key_server::email_trust::GoogleDomains;
use crate::personal_accounts::AccountKey;
use crate::personal_accounts::AccountRevocation;
use crate::personal_accounts::config::{AccountDescriptor, AccountsLimits};
use crate::personal_accounts::provider::{Clock, PersonalOAuthRefresh, ProviderHttp, SecretSource};
use crate::personal_accounts::service::{CredentialReleaseObserver, ProviderRefreshError};
use crate::personal_accounts::storage::journey::{
    JourneyError, JourneyId, JourneyLimits, JourneyRefusal, JourneyView, START_WINDOW, StartSecrets,
};
use crate::personal_accounts::{AccountError, PersonalAccountStore};

/// The custody halves the accounts routes hold, object-safe so the router
/// never names the provider transport.
#[derive(Clone)]
pub(crate) struct AccountHandles {
    pub(crate) revocation: Arc<dyn AccountRevocation>,
    pub(crate) journeys: Arc<dyn JourneyService>,
}

/// A created journey: its id and its `start_by` deadline (unix seconds).
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct JourneyCreated {
    pub(crate) journey_id: JourneyId,
    pub(crate) expires_at: u64,
}

/// A started journey, as the browser needs it. The PKCE verifier never leaves
/// custody; `binding` goes only into the journey's `Set-Cookie`.
pub(crate) struct JourneyStarted {
    pub(crate) authorize_url: url::Url,
    pub(crate) binding: String,
    /// Seconds until `callback_by`, from the same `now` that armed it.
    pub(crate) max_age: u64,
}

/// The outer `CustodyError` is admission (busy, shutting down); the inner
/// `JourneyError` is the journey table's own answer.
pub(crate) type JourneyResult<T> = Result<Result<T, JourneyError>, CustodyError>;

#[async_trait::async_trait]
pub(crate) trait JourneyService: Send + Sync {
    /// Create a journey for `owner` against the configured `descriptor`.
    async fn create(
        &self,
        limits: JourneyLimits,
        owner: AccountKey,
        descriptor: AccountDescriptor,
        return_path: String,
    ) -> JourneyResult<JourneyCreated>;

    /// The dispatch-site offer: reuse `owner`'s active journey for the
    /// account, or mint one when none can still complete (§9.3, H1).
    async fn offer(
        &self,
        limits: JourneyLimits,
        owner: AccountKey,
        descriptor: AccountDescriptor,
        return_path: String,
    ) -> JourneyResult<JourneyCreated>;

    /// Status of `id` for the principal `(authority, subject)` only.
    async fn status(
        &self,
        limits: JourneyLimits,
        id: String,
        principal: (String, String),
    ) -> JourneyResult<JourneyView>;

    /// Design §4.2 step 1: the account an active journey names. Runs before
    /// the browser's session is read, so a dead link asks Open `WebUI` nothing.
    async fn account_of(&self, limits: JourneyLimits, id: String) -> JourneyResult<String>;

    /// Steps 6-8: compare `owner` with the journey's owner, arm the journey,
    /// and build the authorize URL on the pinned endpoint from the minted
    /// state and verifier. `domains` is what a Google account will be held to.
    async fn start(
        &self,
        limits: JourneyLimits,
        id: String,
        owner: AccountKey,
        domains: GoogleDomains,
    ) -> JourneyResult<JourneyStarted>;

    /// `GET /accounts/v1/callback` (design §6.2): admit, exchange, commit.
    async fn callback(&self, request: CallbackRequest) -> CallbackOutcome;

    /// Whether any account holds token material that may be Google's. A store
    /// that cannot answer counts as holding: that only withholds a revoke.
    async fn google_held(&self) -> bool {
        true
    }
}

#[async_trait::async_trait]
impl<H, C, S, O> JourneyService for CustodyHandle<Arc<PersonalOAuthRefresh<H, C, S>>, O>
where
    H: ProviderHttp + 'static,
    C: Clock + 'static,
    S: SecretSource + 'static,
    O: CredentialReleaseObserver + Send + Sync + 'static,
{
    async fn create(
        &self,
        limits: JourneyLimits,
        owner: AccountKey,
        descriptor: AccountDescriptor,
        return_path: String,
    ) -> JourneyResult<JourneyCreated> {
        self.offload(move |service| {
            let now = match now_seconds() {
                Ok(now) => now,
                Err(error) => return Ok(Err(error)),
            };
            Ok(service
                .store()
                .create_connect_journey(now, &limits, owner, &descriptor, return_path)
                .map(|journey_id| JourneyCreated {
                    journey_id,
                    expires_at: now.saturating_add(START_WINDOW),
                }))
        })
        .await
    }

    async fn offer(
        &self,
        limits: JourneyLimits,
        owner: AccountKey,
        descriptor: AccountDescriptor,
        return_path: String,
    ) -> JourneyResult<JourneyCreated> {
        self.offload(move |service| {
            Ok(now_seconds().and_then(|now| {
                service
                    .store()
                    .offer_connect_journey(now, &limits, owner, &descriptor, return_path)
                    .map(|(journey_id, expires_at)| JourneyCreated {
                        journey_id,
                        expires_at,
                    })
            }))
        })
        .await
    }

    async fn status(
        &self,
        limits: JourneyLimits,
        id: String,
        principal: (String, String),
    ) -> JourneyResult<JourneyView> {
        self.offload(move |service| {
            let parts = (principal.0.as_str(), principal.1.as_str());
            Ok(now_seconds().and_then(|now| {
                service
                    .store()
                    .journey_status_owned(now, &limits, &id, parts)
            }))
        })
        .await
    }

    async fn account_of(&self, limits: JourneyLimits, id: String) -> JourneyResult<String> {
        self.offload(move |service| {
            Ok(now_seconds()
                .and_then(|now| service.store().active_journey_account(now, &limits, &id)))
        })
        .await
    }

    async fn start(
        &self,
        limits: JourneyLimits,
        id: String,
        owner: AccountKey,
        domains: GoogleDomains,
    ) -> JourneyResult<JourneyStarted> {
        let account = owner.backend_id.clone();
        let armed = self
            .offload(move |service| Ok(arm(service.store(), &limits, &id, &owner)))
            .await?;
        let (secrets, max_age) = match armed {
            Ok(armed) => armed,
            Err(error) => return Ok(Err(error)),
        };
        // The URL carries exactly the state the store sealed.
        let url = self.provider()?.authorize_url_for_verifier(
            &account,
            &secrets.state,
            &secrets.verifier,
            &domains,
        );
        Ok(url.map(|authorize_url| JourneyStarted {
            authorize_url,
            binding: secrets.binding,
            max_age,
        }))
    }

    async fn callback(&self, request: CallbackRequest) -> CallbackOutcome {
        self.complete_callback(request).await
    }

    async fn google_held(&self) -> bool {
        let answered = self
            .offload(|service| Ok(service.store().google_grant_held()))
            .await;
        !matches!(answered, Ok(Ok(false)))
    }
}

/// One `now` for the arm and the deadline read, so `max_age` is exactly
/// `callback_by - now`.
fn arm(
    store: &PersonalAccountStore,
    limits: &JourneyLimits,
    id: &str,
    owner: &AccountKey,
) -> Result<(StartSecrets, u64), JourneyError> {
    let now = now_seconds()?;
    let secrets = store.start_journey(now, limits, id, owner)?;
    let deadline = store.journey_status(now, limits, id)?.expires_at;
    Ok((secrets, deadline.unwrap_or(now).saturating_sub(now)))
}

/// An authorize URL the provider cannot build is a descriptor fault, not the
/// user's.
impl From<ProviderRefreshError> for JourneyError {
    fn from(_: ProviderRefreshError) -> Self {
        Self::Storage(AccountError::InvalidConfiguration)
    }
}

impl From<&AccountsLimits> for JourneyLimits {
    fn from(limits: &AccountsLimits) -> Self {
        Self {
            journeys_total: limits.journeys_total,
            journeys_per_user: limits.journeys_per_user,
            starts_per_minute_per_user: limits.starts_per_minute_per_user,
            journeys_created_per_minute: limits.journeys_created_per_minute,
        }
    }
}

/// Every journey step judges a deadline (or sets one) against this. A clock
/// before 1970 refuses the step as an expired journey (MIK-8202): no journey
/// is offered, started or read, and no binding cookie is issued.
fn now_seconds() -> Result<u64, JourneyError> {
    crate::clock::unix_secs().map_err(|_| JourneyError::Refused(JourneyRefusal::Expired))
}
