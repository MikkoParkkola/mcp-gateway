// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `GET /accounts/v1/callback` inside custody (design §6.2 steps 1-11, §6.3,
//! §7). Store work is offloaded; provider calls run outside the store
//! authority lock and inside the account's callback lock. Tokens never leave this module: the router gets a closed outcome.
//! `now` is the provider's clock, the time base of every deadline it checks.

use std::collections::BTreeMap;
use std::sync::Arc;

use super::CustodyHandle;
use crate::personal_accounts::config::{AccessType, AccountDescriptor};
use crate::personal_accounts::consent::FenceCause;
use crate::personal_accounts::provider::{
    Clock, ConsentIdentity, PersonalOAuthRefresh, ProviderHttp, ProviderRevocation, SecretSource,
    TokenTypeHint,
};
use crate::personal_accounts::revoke::within_cutoff;
use crate::personal_accounts::scope::{ScopeComparison, compare_google, is_google};
use crate::personal_accounts::service::{
    CredentialReleaseObserver, ProviderRefreshError, TokenRefresh,
};
use crate::personal_accounts::storage::journey::{
    Admitted, JourneyCommit, JourneyError, JourneyGrant, JourneyLimits, JourneyReason,
    JourneyRefusal, JourneyStatus,
};
use crate::personal_accounts::{AccountKey, GrantRecord, PersonalAccountStore, ProviderFamily};
use crate::security::TransparencyLogger;

#[cfg(tp5)]
#[cfg(test)]
#[path = "worker_callback_scope_tests.rs"]
mod scope_tests;

/// A minted state or binding is 43 characters (mirrors the store's own cap,
/// which a binding for another journey never reaches).
const CALLBACK_SECRET_MAX: usize = 64;

/// One callback as the router parsed it. Raw provider text is matched here
/// and never stored or rendered.
pub(crate) struct CallbackRequest {
    pub(crate) limits: JourneyLimits,
    pub(crate) state: String,
    pub(crate) code: Option<String>,
    pub(crate) error: Option<String>,
    pub(crate) iss: Option<String>,
    /// Journey id to binding cookie value, one per journey cookie sent.
    pub(crate) bindings: BTreeMap<String, String>,
    /// The live descriptors, for the revision (`config_changed`) and grant checks.
    pub(crate) descriptors: BTreeMap<String, AccountDescriptor>,
    pub(crate) audit: Option<Arc<TransparencyLogger>>,
}

/// What the page says. `message` is gateway text built from closed reasons.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum CallbackOutcome {
    /// No journey this request can name: `invalid_request`.
    Invalid,
    /// The store or custody could not answer.
    Unavailable,
    Page {
        journey_id: String,
        message: String,
        return_path: String,
    },
}

/// Whether an abort must still record the journey's terminal reason, or the
/// store already did in the write that refused the commit.
#[derive(Clone, Copy)]
enum Mark {
    Record,
    AlreadyRecorded,
}

/// What an abort does with the fresh tokens. Revoking one token at Google
/// revokes the user's whole grant to the project, the connection they already
/// had included, so only a disconnect of this account revokes, and then only
/// when nothing else may depend on the grant. The choice is made, and audited,
/// before any provider call.
#[derive(Clone, Copy)]
enum Fresh {
    /// Revoke the fresh tokens; a Google revoke holds Google exchanges back.
    Revoke(ProviderFamily),
    /// A disconnect fenced the sign-in, but another entry may hold a grant at
    /// the same Google project: the tokens are dropped and Google is not asked.
    NotSent,
    Drop,
}

/// Every step either continues or ends the callback with its outcome.
type Step<T> = Result<T, CallbackOutcome>;

/// Owner authority, owner subject and account id: one callback lock's scope.
type CallbackAccount = (String, String, String);

/// The one gate every Google account of the store shares. A real key never
/// collides with it: all three fields of an account key are nonempty, and this
/// one's first two are empty.
fn google_gate_key() -> CallbackAccount {
    (String::new(), String::new(), "google".to_owned())
}

#[path = "worker_callback_gate.rs"]
mod gate;
use gate::{Gate, bounded, budget_left, gate_verdict, plan_hold};

#[cfg(tp5)]
#[cfg(test)]
#[path = "worker_callback_gate_tests.rs"]
mod gate_tests;

/// An account's lock, alive only while a callback holds or awaits it.
type TurnLock = std::sync::Weak<tokio::sync::Mutex<()>>;

/// One async lock per account (see `CallbackAccount`), except that every
/// Google account shares ONE lock. A consent callback
/// holds its account's lock from the code exchange to its last provider call.
/// At Google a revoke ends the user's whole grant to the project, so a callback
/// fenced by a disconnect must finish revoking its fresh tokens before a newer
/// sign-in for the same account exchanges its code and is saved; otherwise the
/// late revoke would end that newer connection. A disconnect holds the same
/// lock across its own provider revoke, for the same reason. The Google lock is
/// shared because Google ends a user's grant for the whole project, and the
/// gateway cannot tell from an entry which Google user holds it: the check for
/// "is another Google connection held" is store-wide and conservative (it does
/// not claim other entries share one upstream grant), so no sign-in or revoke of
/// one account may overlap the decision another makes about asking Google.
#[derive(Default)]
pub(super) struct CallbackSerial {
    locks: std::sync::Mutex<BTreeMap<CallbackAccount, TurnLock>>,
    /// The monotonic time before which no Google code exchange may run. Sign-ins
    /// read only this; the persisted wall time is read once, at startup.
    hold: std::sync::Mutex<Option<tokio::time::Instant>>,
    /// Test seam: fires when a caller has to queue behind a held lock.
    #[cfg(test)]
    queued: Arc<tokio::sync::Notify>,
    /// Test seam: a shorter hold than the real window, for ordering rows.
    #[cfg(test)]
    window: std::sync::Mutex<Option<std::time::Duration>>,
    /// Test seam: a shorter revoke cutoff than the real cap, for cut-off rows.
    #[cfg(test)]
    cap: std::sync::Mutex<Option<std::time::Duration>>,
}

impl CallbackSerial {
    /// Wait for the account's turn. An entry lives only while some callback
    /// holds or awaits its lock; dead entries are pruned on every call.
    pub(super) async fn turn(
        &self,
        authority: &str,
        owner: &str,
        account: &str,
        family: ProviderFamily,
    ) -> tokio::sync::OwnedMutexGuard<()> {
        let lock = {
            let mut locks = self
                .locks
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            locks.retain(|_, lock| lock.strong_count() > 0);
            let key = match family {
                ProviderFamily::Other => {
                    (authority.to_owned(), owner.to_owned(), account.to_owned())
                }
                ProviderFamily::Google => google_gate_key(),
            };
            if let Some(lock) = locks.get(&key).and_then(std::sync::Weak::upgrade) {
                lock
            } else {
                let lock = Arc::new(tokio::sync::Mutex::new(()));
                locks.insert(key, Arc::downgrade(&lock));
                lock
            }
        };
        #[cfg(test)]
        if lock.try_lock().is_err() {
            self.queued.notify_one();
        }
        lock.lock_owned().await
    }

    /// Test seam: see `queued`.
    #[cfg(test)]
    pub(super) fn queued(&self) -> Arc<tokio::sync::Notify> {
        Arc::clone(&self.queued)
    }
}

/// The admitted journey plus what its page links back to.
struct Journey {
    now: u64,
    limits: JourneyLimits,
    admitted: Admitted,
}

impl Journey {
    fn page(&self, message: String) -> CallbackOutcome {
        CallbackOutcome::Page {
            journey_id: self.admitted.journey_id.clone(),
            message,
            return_path: self.admitted.return_path.clone(),
        }
    }
}

/// The closed wire name of a reason (its serde form).
fn reason_text(reason: JourneyReason) -> String {
    serde_json::to_value(reason)
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_default()
}

/// The page for a sign-in that ended without saving anything: the account
/// keeps whatever connection it already had.
fn not_saved(reason: JourneyReason) -> String {
    format!(
        "{}; new sign-in not saved, existing connection unchanged",
        reason_text(reason)
    )
}

fn plain_page(journey_id: &str, message: &str) -> CallbackOutcome {
    CallbackOutcome::Page {
        journey_id: journey_id.to_owned(),
        message: message.to_owned(),
        return_path: "/".to_owned(),
    }
}

/// A store refusal of an identified journey. Replays keep their original
/// status; only the page says why nothing happened.
fn refused(journey_id: &str, error: JourneyError) -> CallbackOutcome {
    match error {
        JourneyError::Refused(JourneyRefusal::Replay) => plain_page(journey_id, "already used"),
        JourneyError::Refused(JourneyRefusal::Expired) => plain_page(journey_id, "expired"),
        JourneyError::Refused(JourneyRefusal::BrowserMismatch) => {
            plain_page(journey_id, "browser_mismatch")
        }
        JourneyError::Refused(_) => CallbackOutcome::Invalid,
        JourneyError::Storage(_) => CallbackOutcome::Unavailable,
    }
}

/// Design §7: the raw `error` is only matched, never carried.
fn provider_error(error: &str) -> (JourneyStatus, JourneyReason) {
    match error {
        "access_denied" => (JourneyStatus::Cancelled, JourneyReason::UserDenied),
        "consent_required"
        | "interaction_required"
        | "login_required"
        | "account_selection_required" => {
            (JourneyStatus::Cancelled, JourneyReason::ConsentNotCompleted)
        }
        "temporarily_unavailable" | "server_error" => {
            (JourneyStatus::Failed, JourneyReason::ProviderUnavailable)
        }
        _ => (JourneyStatus::Failed, JourneyReason::ProviderError),
    }
}

/// The scope half of step 9. A Google descriptor follows the shared rule
/// (`scope.rs`); any other keeps the requested-subset rule.
fn scope_refusal(
    descriptor: &AccountDescriptor,
    requested: &[String],
    granted: &[String],
) -> Option<JourneyReason> {
    if !is_google(descriptor) {
        let short = !requested.iter().all(|scope| granted.contains(scope));
        return short.then_some(JourneyReason::ScopeMissing);
    }
    match compare_google(granted, requested) {
        ScopeComparison::Equal => None,
        ScopeComparison::Short => Some(JourneyReason::ScopeMissing),
        ScopeComparison::Extra | ScopeComparison::Unmapped => Some(JourneyReason::ScopeMismatch),
    }
}

/// Step 9. An omitted `scope` means the requested scopes (RFC 6749 §5.1).
fn invalid_grant(descriptor: &AccountDescriptor, tokens: &TokenRefresh) -> Option<JourneyReason> {
    let requested = descriptor.scopes.as_deref().unwrap_or_default();
    let granted = tokens.scopes.as_deref().unwrap_or(requested);
    let offline = descriptor
        .authorize_extra
        .as_ref()
        .and_then(|extra| extra.access_type)
        == Some(AccessType::Offline);
    if let Some(reason) = scope_refusal(descriptor, requested, granted) {
        Some(reason)
    } else if !tokens.token_type.eq_ignore_ascii_case("bearer") || tokens.access_token.is_empty() {
        Some(JourneyReason::UnexpectedTokenForm)
    } else if offline && tokens.refresh_token.is_none() {
        Some(JourneyReason::NoRefreshToken)
    } else {
        None
    }
}

/// Step 9 with the identity judged first: the Google account the grant may
/// name (`None` when none was asked for), or why nothing may be saved.
fn admissible(
    descriptor: &AccountDescriptor,
    tokens: &TokenRefresh,
    identity: ConsentIdentity,
) -> Result<Option<String>, JourneyReason> {
    let subject = match identity {
        ConsentIdentity::NotRequired => None,
        ConsentIdentity::Verified(sub) => Some(sub),
        ConsentIdentity::Unverified => return Err(JourneyReason::IdentityUnverified),
    };
    invalid_grant(descriptor, tokens).map_or(Ok(subject), Err)
}

/// The owner's key and the first-generation grant (step 11), naming the
/// verified Google `subject` when there is one. `None` when the
/// descriptor cannot name the key or the grant, which the commit could not
/// store either.
fn grant_of(
    journey: &Journey,
    descriptor: &AccountDescriptor,
    tokens: &TokenRefresh,
    subject: Option<String>,
) -> Option<(AccountKey, GrantRecord)> {
    let admitted = &journey.admitted;
    let key = AccountKey {
        principal_authority: admitted.owner_authority.clone(),
        principal_subject: admitted.owner_subject.clone(),
        backend_id: admitted.account_id.clone(),
        resource: descriptor.resource.clone()?,
        oauth_issuer: admitted.issuer.clone(),
    };
    let requested = descriptor.scopes.clone().unwrap_or_default();
    let mut scopes = tokens.scopes.clone().unwrap_or(requested);
    scopes.sort();
    scopes.dedup();
    let record = GrantRecord {
        generation: crate::personal_accounts::storage::random_hex().ok()?,
        token_revision: 1,
        authorization_epoch: 1,
        descriptor_revision: admitted.descriptor_revision.clone(),
        scopes,
        access_token: tokens.access_token.clone(),
        refresh_token: tokens.refresh_token.clone(),
        token_type: tokens.token_type.clone(),
        expires_at: tokens.expires_at,
        provider_account_id: subject,
        client_id: descriptor.client_id.clone()?,
    };
    Some((key, record))
}

fn revocation_text(outcome: ProviderRevocation) -> &'static str {
    match outcome {
        ProviderRevocation::Confirmed => "provider_revoked",
        ProviderRevocation::Failed => "provider_revoke_failed",
        ProviderRevocation::Unsupported => "provider_revoke_unsupported",
    }
}

type Provider<H, C, S> = Arc<PersonalOAuthRefresh<H, C, S>>;

impl<H, C, S, O> CustodyHandle<Provider<H, C, S>, O>
where
    H: ProviderHttp + 'static,
    C: Clock + 'static,
    S: SecretSource + 'static,
    O: CredentialReleaseObserver + Send + Sync + 'static,
{
    /// The whole callback; every exit is an outcome the router renders.
    pub(super) async fn complete_callback(&self, request: CallbackRequest) -> CallbackOutcome {
        match self.run_callback(request).await {
            Ok(outcome) | Err(outcome) => outcome,
        }
    }

    /// One journey-table operation off the event loop.
    async fn journey_op<T, F>(&self, work: F) -> Step<Result<T, JourneyError>>
    where
        T: Send + 'static,
        F: FnOnce(&PersonalAccountStore) -> Result<T, JourneyError> + Send + 'static,
    {
        self.offload(move |service| Ok(work(service.store())))
            .await
            .map_err(|_| CallbackOutcome::Unavailable)
    }

    /// Steps 1-4: the caps come before any store work, then the state names
    /// the journey whose binding cookie is judged.
    async fn admit_journey(&self, request: &CallbackRequest, now: u64) -> Step<Journey> {
        let over = |value: &String| value.len() > CALLBACK_SECRET_MAX;
        if over(&request.state) || request.bindings.values().any(over) {
            return Err(CallbackOutcome::Invalid);
        }
        let (limits, state) = (request.limits, request.state.clone());
        let id = self
            .journey_op(move |store| store.callback_journey(now, &limits, &state))
            .await?
            .map_err(|error| match error {
                JourneyError::Storage(_) => CallbackOutcome::Unavailable,
                JourneyError::Refused(_) => CallbackOutcome::Invalid,
            })?;
        let binding = request.bindings.get(&id).cloned();
        let state = request.state.clone();
        let admitted = self
            .journey_op(move |store| store.admit_callback(now, &limits, &state, binding.as_deref()))
            .await?
            .map_err(|error| refused(&id, error))?;
        Ok(Journey {
            now,
            limits,
            admitted,
        })
    }

    /// Records a terminal reason and renders it. A journey the store will not
    /// finish any more (swept meanwhile) still gets its reason on the page.
    async fn finish(
        &self,
        journey: &Journey,
        status: JourneyStatus,
        reason: JourneyReason,
    ) -> CallbackOutcome {
        let (now, limits) = (journey.now, journey.limits);
        let id = journey.admitted.journey_id.clone();
        let finished = self
            .journey_op(move |store| store.finish_journey(now, &limits, &id, status, Some(reason)))
            .await;
        match finished {
            Ok(Err(JourneyError::Storage(_))) | Err(_) => CallbackOutcome::Unavailable,
            Ok(_) => journey.page(reason_text(reason)),
        }
    }

    /// Steps 5-6 and 7, in that order; `Ok` carries the consumed verifier
    /// and the live descriptor the exchange result is checked against.
    async fn pre_exchange<'r>(
        &self,
        request: &'r CallbackRequest,
        journey: &Journey,
    ) -> Step<(String, String, &'r AccountDescriptor)> {
        if let Some(error) = &request.error {
            let (status, reason) = provider_error(error);
            return Err(self.finish(journey, status, reason).await);
        }
        let failed = |reason| self.finish(journey, JourneyStatus::Failed, reason);
        let Some(code) = request.code.clone() else {
            return Err(failed(JourneyReason::ProviderError).await);
        };
        let admitted = &journey.admitted;
        if crate::oauth::client::validate_issuer(request.iss.as_deref(), &admitted.issuer).is_err()
        {
            return Err(failed(JourneyReason::IssuerMismatch).await);
        }
        let descriptor = request
            .descriptors
            .get(&admitted.account_id)
            .filter(|live| admitted.created_against(live));
        let Some(descriptor) = descriptor else {
            return Err(failed(JourneyReason::ConfigChanged).await);
        };
        let (now, limits) = (journey.now, journey.limits);
        let (state, binding) = (
            request.state.clone(),
            request.bindings.get(&admitted.journey_id).cloned(),
        );
        let consumed = self
            .journey_op(move |store| {
                store.consume_callback(now, &limits, &state, binding.as_deref())
            })
            .await?
            .map_err(|error| refused(&admitted.journey_id, error))?;
        Ok((code, consumed.verifier, descriptor))
    }

    /// Waits for this callback's gate, never past the journey's deadline, and
    /// judges the deadline again once the gate is held, before anything is
    /// sent. A callback that queued too long ends its journey with a retryable
    /// answer; it never makes a late exchange. The guard releases the gate.
    async fn enter_gate(
        &self,
        provider: &Provider<H, C, S>,
        journey: &mut Journey,
        family: ProviderFamily,
    ) -> Step<tokio::sync::OwnedMutexGuard<()>> {
        // One monotonic end, measured from now, covers the gate wait, any hold
        // wait and the recheck; only the deadline test reads a wall clock.
        let start = provider
            .now_unix()
            .map_err(|_| CallbackOutcome::Unavailable)?;
        journey.now = start;
        let deadline = journey.admitted.deadline;
        let end = deadline.map(|deadline| {
            tokio::time::Instant::now()
                + std::time::Duration::from_secs(deadline.saturating_sub(start))
        });
        loop {
            let admitted = &journey.admitted;
            let wait = end.map(|end| end.saturating_duration_since(tokio::time::Instant::now()));
            let waited = bounded(
                self.callbacks.turn(
                    &admitted.owner_authority,
                    &admitted.owner_subject,
                    &admitted.account_id,
                    family,
                ),
                wait,
            )
            .await;
            // One reading serves both ways out: the wait ran out, or the gate
            // came late. Either ends the journey as expired, recorded at the
            // time it ended (an unreadable clock keeps the last reading).
            let now = provider.now_unix().ok();
            if let Some(now) = now {
                journey.now = now;
            }
            let turn = match gate_verdict(waited, now, deadline) {
                Gate::Proceed(turn) => turn,
                Gate::ClockLost => return Err(CallbackOutcome::Unavailable),
                Gate::Expired => return Err(self.expire(journey).await),
            };
            if end.is_some_and(|end| tokio::time::Instant::now() >= end) {
                return Err(self.expire(journey).await);
            }
            // A Google sign-in waits out the hold after a revoke OUTSIDE the
            // gate (a disconnect must never queue behind a sleeping sign-in),
            // then takes the gate again and looks once more.
            let hold = self.callbacks.hold_until();
            let Some(until) = hold
                .filter(|u| family == ProviderFamily::Google && *u > tokio::time::Instant::now())
            else {
                return Ok(turn);
            };
            drop(turn);
            tracing::info!("a Google sign-in waits for the hold after a revoke");
            tokio::time::sleep_until(end.map_or(until, |end| until.min(end))).await;
            if end.is_some_and(|end| tokio::time::Instant::now() >= end) {
                // Recorded when the journey ended, not before the wait.
                journey.now = provider.now_unix().unwrap_or(journey.now);
                return Err(self.expire(journey).await);
            }
        }
    }

    /// Ends the journey as expired and answers with the retryable page.
    async fn expire(&self, journey: &Journey) -> CallbackOutcome {
        let (status, reason) = (JourneyStatus::Expired, JourneyReason::Expired);
        self.finish(journey, status, reason).await
    }

    async fn run_callback(&self, request: CallbackRequest) -> Step<CallbackOutcome> {
        let provider = self.provider().map_err(|_| CallbackOutcome::Unavailable)?;
        // An unreadable clock cannot judge the journey's deadline: refuse
        // (MIK-8202).
        let now = provider
            .now_unix()
            .map_err(|_| CallbackOutcome::Unavailable)?;
        let mut journey = self.admit_journey(&request, now).await?;
        let (code, verifier, descriptor) = self.pre_exchange(&request, &journey).await?;
        let family = descriptor
            .issuer
            .as_deref()
            .map_or(ProviderFamily::Other, ProviderFamily::of_issuer);
        // Held to the end of this callback: through the exchange, the commit
        // and any revoke (see `CallbackSerial`).
        let _turn = self.enter_gate(&provider, &mut journey, family).await?;
        let account = journey.admitted.account_id.as_str();
        let exchanged = provider.exchange_code(account, &code, &verifier).await;
        // The exchange can outlast the journey's window: every later store
        // write sweeps at the time it ended, so a lapsed journey is never
        // committed (R2-2).
        // A clock lost during the exchange keeps the admission reading for
        // the terminal write; the grant itself is refused below (MIK-8202).
        let after = provider.now_unix();
        if let Ok(now) = after {
            journey.now = now;
        }
        let (tokens, identity) = match exchanged {
            Ok(exchanged) => (exchanged.tokens, exchanged.identity),
            Err(error) => {
                let reason = if matches!(error, ProviderRefreshError::InvalidGrant) {
                    JourneyReason::ProviderError
                } else {
                    JourneyReason::ProviderUnavailable
                };
                // Tokens may have been issued before the failure (a clock lost
                // while mapping the response): they are dropped like any other
                // unsaved sign-in, and the existing connection stays. A store
                // that could not record the failure still answers unavailable.
                return Ok(
                    match self.finish(&journey, JourneyStatus::Failed, reason).await {
                        CallbackOutcome::Unavailable => CallbackOutcome::Unavailable,
                        _ => journey.page(not_saved(reason)),
                    },
                );
            }
        };
        let abort = |reason, mark| {
            self.abort_after_exchange(&provider, &journey, reason, mark, Fresh::Drop, &tokens)
        };
        let revoke = |reason, fresh| {
            let mark = Mark::AlreadyRecorded;
            self.abort_after_exchange(&provider, &journey, reason, mark, fresh, &tokens)
        };
        // Without a clock we can't know if the journey expired mid-exchange,
        // so the new tokens are discarded and nothing is saved.
        if after.is_err() {
            return Ok(abort(JourneyReason::ProviderUnavailable, Mark::Record).await);
        }
        // Google must say which account consented, and the grant must have a
        // shape this account can store; otherwise nothing is saved.
        let subject = match admissible(descriptor, &tokens, identity) {
            Ok(subject) => subject,
            Err(reason) => return Ok(abort(reason, Mark::Record).await),
        };
        let audit = |action, reason| {
            crate::identity_propagation::audit_identity_propagation(
                request.audit.as_ref(),
                action,
                &journey.admitted.owner_subject,
                account,
                None,
                reason,
            )
        };
        if audit("account_grant_attempt", None).await.is_err() {
            return Ok(abort(JourneyReason::AuditUnavailable, Mark::Record).await);
        }
        let Some((key, record)) = grant_of(&journey, descriptor, &tokens, subject) else {
            return Ok(abort(JourneyReason::StorageUnavailable, Mark::Record).await);
        };
        let committed = self.commit(&provider, &journey, key, record, family).await;
        // Best effort after the fact (§6.2 step 10); a failure is already logged.
        let (cause, reason) = match committed {
            Ok(JourneyCommit::Committed) => {
                let _ = audit("account_grant", None).await;
                return Ok(journey.page("connected".to_owned()));
            }
            Ok(JourneyCommit::CommittedStatusUnavailable) => {
                let _ = audit("account_grant", None).await;
                return Ok(journey.page("connected; status unavailable".to_owned()));
            }
            Ok(JourneyCommit::Fenced(cause)) => (cause, JourneyReason::SupersededGrant),
            // The fence stands even though recording it failed.
            Ok(JourneyCommit::FencedStatusUnavailable(cause)) => {
                (cause, JourneyReason::StorageUnavailable)
            }
            Ok(JourneyCommit::JourneyGone) => {
                return Ok(abort(JourneyReason::JourneyGone, Mark::AlreadyRecorded).await);
            }
            // Another Google account: nothing saved, and its fresh tokens
            // are dropped like any other refused consent's.
            Ok(JourneyCommit::AccountMismatch) => {
                return Ok(abort(JourneyReason::AccountMismatch, Mark::AlreadyRecorded).await);
            }
            Err(()) => {
                return Ok(abort(JourneyReason::StorageUnavailable, Mark::AlreadyRecorded).await);
            }
        };
        // The audit row names the decision actually taken, which is made here,
        // under the gate, before any provider call; the page reports how a
        // revoke went.
        if let FenceCause::Disconnected = cause {
            let (fresh, note) = self.fenced_choice(family).await;
            let _ = audit("account_grant_fenced", Some(note)).await;
            return Ok(revoke(reason, fresh).await);
        }
        let _ = audit("account_grant_fenced", Some("drop_fresh_tokens")).await;
        Ok(abort(reason, Mark::AlreadyRecorded).await)
    }

    /// Step 11 in one store acquisition, judged on the provider's clock read
    /// under that acquisition. `Err` is any storage answer: the store has
    /// already ended the journey `storage_unavailable`.
    async fn commit(
        &self,
        provider: &Provider<H, C, S>,
        journey: &Journey,
        key: AccountKey,
        record: GrantRecord,
        family: ProviderFamily,
    ) -> Result<JourneyCommit, ()> {
        let (clock, limits) = (Arc::clone(provider), journey.limits);
        let (expected, id) = (
            journey.admitted.expected.clone(),
            journey.admitted.journey_id.clone(),
        );
        let committed = self
            .journey_op(move |store| {
                let now = move || clock.now_unix().ok();
                let committing = JourneyGrant {
                    account: &key,
                    expected: &expected,
                    record: &record,
                    family,
                };
                store.commit_journey_grant_if(now, &limits, &committing, &id)
            })
            .await;
        match committed {
            Ok(Ok(outcome)) => Ok(outcome),
            Ok(Err(_)) | Err(_) => Err(()),
        }
    }

    /// What a disconnect-fenced sign-in does with its fresh tokens, and the
    /// audit reason that names it: for Google, withhold the revoke while
    /// another entry may hold a grant, else revoke. Called under the gate.
    async fn fenced_choice(&self, family: ProviderFamily) -> (Fresh, &'static str) {
        if family == ProviderFamily::Google && self.google_grant_held().await {
            (Fresh::NotSent, "withhold_fresh_tokens")
        } else {
            (Fresh::Revoke(family), "revoke_fresh_tokens")
        }
    }

    /// Whether any entry of the store holds Google token material. A store
    /// that cannot answer counts as holding: that only withholds a revoke.
    async fn google_grant_held(&self) -> bool {
        let answered = self
            .journey_op(|store| store.google_grant_held().map_err(JourneyError::Storage))
            .await;
        !matches!(answered, Ok(Ok(false)))
    }

    /// Hold every Google code exchange back for a window, durably and in
    /// memory, BEFORE a Google revoke is sent. Returns the monotonic time the
    /// revoke calls must be over by, or `Err` when the hold could not be
    /// written or the write spent the budget (the caller then sends nothing).
    pub(in crate::personal_accounts) async fn hold_before_revoke(
        &self,
        provider: &Provider<H, C, S>,
    ) -> Result<tokio::time::Instant, ()> {
        // One sample, taken before the write (monotonic first, then the wall
        // clock), gives the stored hold, the live hold and the cutoff, so a slow
        // write can only shorten the time left to send, never leave the stored
        // hold behind the live one.
        let start = tokio::time::Instant::now();
        let wall = provider.now_unix().map_err(|_| ())?;
        let plan = plan_hold(wall, start, self.callbacks.window(), self.callbacks.cap());
        let until = plan.stored_until;
        let written = self
            .journey_op(move |store| store.hold_google(until).map_err(JourneyError::Storage))
            .await;
        if !matches!(written, Ok(Ok(()))) {
            return Err(());
        }
        self.callbacks.extend_hold(plan.live_until);
        // A write that used up the sequence budget leaves nothing to send in.
        if !budget_left(plan.cutoff, tokio::time::Instant::now()) {
            return Err(());
        }
        Ok(plan.cutoff)
    }

    /// The single path out when the exchange worked but nothing gets saved
    /// (H2). It records the reason unless the store already did. Any failure
    /// leaves the user's existing connection alone and just discards the new
    /// tokens, because revoking at Google would kill that connection too.
    /// The one exception is a fence caused by a disconnect: the account is
    /// already gone, so the new tokens are revoked (refresh token if there is
    /// one, else the access token) and the outcome shown on the page.
    async fn abort_after_exchange(
        &self,
        provider: &Provider<H, C, S>,
        journey: &Journey,
        reason: JourneyReason,
        mark: Mark,
        fresh: Fresh,
        tokens: &TokenRefresh,
    ) -> CallbackOutcome {
        if let Mark::Record = mark {
            // Best effort: the page reports the reason even if the write fails.
            let _ = self.finish(journey, JourneyStatus::Failed, reason).await;
        }
        let family = match fresh {
            Fresh::Drop => return journey.page(not_saved(reason)),
            Fresh::NotSent => {
                return journey.page(format!("{}; provider_not_sent", reason_text(reason)));
            }
            Fresh::Revoke(family) => family,
        };
        let account = journey.admitted.account_id.as_str();
        // A Google revoke's exchange hold is durable before the provider is
        // asked; if it cannot be written, nothing is sent. Other providers
        // neither need nor set it.
        let cutoff = if family == ProviderFamily::Google {
            match self.hold_before_revoke(provider).await {
                Ok(cutoff) => Some(cutoff),
                Err(()) => {
                    let failed = revocation_text(ProviderRevocation::Failed);
                    return journey.page(format!("{}; {failed}", reason_text(reason)));
                }
            }
        } else {
            None
        };
        let (token, hint) = tokens.refresh_token.as_ref().map_or(
            (&tokens.access_token, TokenTypeHint::AccessToken),
            |refresh| (refresh, TokenTypeHint::RefreshToken),
        );
        let revocation = within_cutoff(cutoff, provider.revoke_token(account, token, hint)).await;
        journey.page(format!(
            "{}; {}",
            reason_text(reason),
            revocation_text(revocation)
        ))
    }
}
