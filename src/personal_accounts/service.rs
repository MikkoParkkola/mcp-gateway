// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! In-process account service: leases, single-flight refresh, release recheck.
//!
//! Three rules the whole module follows.
//!
//! A LEASE IS A CLAIM, NEVER AN AUTHORITY. Every release re-reads the store and
//! compares the whole lease against what is authoritative now. Nothing is
//! published on the strength of what the caller is holding.
//!
//! AN ACCOUNT IS THE WHOLE FIVE-FIELD KEY. Single-flight, provider round trips
//! and durable writes all partition on `AccountKey::digest`, so two accounts
//! that share a subject and differ in backend, resource, authority or issuer
//! never serialise behind, or write over, one another.
//!
//! THE STORE'S OWN LOCK IS NEVER HELD ACROSS AN AWAIT. Rotations serialise on a
//! per-key async lock; each store call takes the authority lock, finishes and
//! returns. A provider that never answers stalls one account, not the store.
//!
//! Conditional consent (`commit_grant_if`) cannot be built from
//! `PersonalAccountStore::commit_grant`. That API is unconditional, and
//! `lookup` drops the authority lock before returning, so the pair leaves a
//! window a competing grant or revoke is lost in. It routes through
//! `PersonalAccountStore::commit_grant_if_unchanged`, whose single-acquisition
//! contract the `consent` module states and its witness observes.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

#[cfg(test)]
use super::consent::{GuardedCommit, GuardedCommitError};
use super::revoke::RevocationMaterial;
use super::scope::{ScopeComparison, compare_google};
use super::{
    AccountError, AccountKey, AccountLookup, FenceOutcome, ForceClaim, GrantRecord, GrantVersion,
    PersonalAccountStore, ProviderFamily, RefreshOutcome,
};

/// Provider-side token rotation result. Omitted refresh token or scope must be
/// preserved by the service, not dropped.
#[derive(Clone, Eq, PartialEq)]
pub(crate) struct TokenRefresh {
    pub(crate) access_token: String,
    /// `None` means the provider omitted the field (RFC 6749 §5.1/§6).
    pub(crate) refresh_token: Option<String>,
    /// `None` means the provider omitted `scope`.
    pub(crate) scopes: Option<Vec<String>>,
    pub(crate) token_type: String,
    pub(crate) expires_at: u64,
}

impl std::fmt::Debug for TokenRefresh {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenRefresh").finish_non_exhaustive()
    }
}

/// Refresh-provider failure. `InvalidGrant` must become reconnect-required.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ProviderRefreshError {
    InvalidGrant,
    Unavailable,
}

/// Counting, holdable refresh seam. One round trip per in-flight account key.
pub(crate) trait RefreshProvider: Send + Sync {
    fn refresh(
        &self,
        account: &AccountKey,
        current: &GrantRecord,
    ) -> impl Future<Output = Result<TokenRefresh, ProviderRefreshError>> + Send;

    /// The scopes the account's CURRENT descriptor configures, when that
    /// descriptor follows the Google scope rule (`scope.rs`). `None` keeps the
    /// provider-neutral refresh rule.
    fn google_scopes(&self, _account: &AccountKey) -> Option<Vec<String>> {
        None
    }
}

/// Lets custody and the consent journey share ONE provider, so a code exchange
/// uses exactly the metadata snapshot refresh uses.
impl<T: RefreshProvider> RefreshProvider for Arc<T> {
    fn refresh(
        &self,
        account: &AccountKey,
        current: &GrantRecord,
    ) -> impl Future<Output = Result<TokenRefresh, ProviderRefreshError>> + Send {
        T::refresh(self, account, current)
    }

    fn google_scopes(&self, account: &AccountKey) -> Option<Vec<String>> {
        T::google_scopes(self, account)
    }
}

/// Stable authorization binding plus the volatile token-revision guard.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct CredentialLease {
    pub(crate) account: AccountKey,
    pub(crate) generation: String,
    pub(crate) authorization_epoch: u64,
    pub(crate) scopes: Vec<String>,
    pub(crate) descriptor_revision: String,
    pub(crate) token_revision: u64,
}

/// What a forced refresh after an upstream 401 did (A11-c′). `InvalidGrant`
/// is not an outcome: it fences, and comes back as `Err(ReconnectRequired)`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RejectionOutcome {
    /// The provider rotated the token; the next call presents the new one.
    Rotated,
    /// The lease was already superseded, so nobody was asked.
    Stale,
    /// The provider could not be reached; the revision is still marked.
    Unavailable,
    /// This revision was already force-tried; the backend still refuses it.
    AlreadyForced,
}

/// Transport credentials, produced only after a successful release recheck.
#[derive(Clone, Eq, PartialEq)]
pub(crate) struct ReleasedCredentials {
    pub(crate) access_token: String,
    pub(crate) token_type: String,
    /// When the released access token stops working (unix seconds), as the
    /// durable grant records it. A send checks it again, because a lease that
    /// still matches says nothing about a token that has since run out.
    pub(crate) expires_at: u64,
}

impl std::fmt::Debug for ReleasedCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReleasedCredentials")
            .finish_non_exhaustive()
    }
}

/// Observes a credential that has passed the lease-boundary recheck.
///
/// This is the dispatch seam for account-service tests. It is not HTTP, cache
/// invalidation, or connection retirement.
pub(crate) trait CredentialReleaseObserver: Send + Sync {
    fn on_release(
        &self,
        account: &AccountKey,
        lease: &CredentialLease,
        credentials: &ReleasedCredentials,
    );
}

/// Non-secret prior state a consent journey captured before talking to a provider.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub(crate) enum ConsentExpectation {
    Absent,
    Connected(GrantVersion),
    Revoked(GrantVersion),
    ReconnectRequired(GrantVersion),
}

impl ConsentExpectation {
    /// Snapshot lookup without retaining credential bytes.
    pub(crate) fn captured(lookup: &AccountLookup) -> Self {
        match lookup {
            AccountLookup::Absent => Self::Absent,
            AccountLookup::Connected(record) => Self::Connected(GrantVersion {
                generation: record.generation.clone(),
                token_revision: record.token_revision,
                authorization_epoch: record.authorization_epoch,
                descriptor_revision: record.descriptor_revision.clone(),
            }),
            AccountLookup::Revoked(version) => Self::Revoked(version.clone()),
            AccountLookup::ReconnectRequired(version) => Self::ReconnectRequired(version.clone()),
        }
    }
}

/// Typed refusals at the account-service boundary.
///
/// `RuntimeNotImplemented` is the scaffold. Domain cases must not match it.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub(crate) enum AccountServiceError {
    #[error("account service runtime is not implemented")]
    #[expect(
        dead_code,
        reason = "never constructed since the guarded commit landed; the tests' refuse_scaffold still names it (MIK-8300)"
    )]
    RuntimeNotImplemented,
    #[error("account is not connected — connect the account for this backend, then retry")]
    ConnectOffer,
    #[error("account grant is revoked")]
    Revoked,
    #[error("account must reconnect")]
    ReconnectRequired,
    #[error("refresh would broaden granted scopes")]
    ScopeBroadeningRefused,
    #[error("credential lease is no longer valid")]
    LeaseRetired,
    #[error("stale consent was fenced by a later grant or revoke")]
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "built only by the test-only commit_grant_if; production consent fences in consent::commit_if_unchanged_locked"
        )
    )]
    StaleConsentFenced,
    #[error("refresh provider is unavailable")]
    ProviderUnavailable,
    #[error("personal account store refused the operation")]
    Store(#[from] AccountError),
}

/// The non-secret binding a lease publishes. Built from the durable record, so
/// a lease can never claim a field the store did not commit.
fn lease_of(account: &AccountKey, record: &GrantRecord) -> CredentialLease {
    CredentialLease {
        account: account.clone(),
        generation: record.generation.clone(),
        authorization_epoch: record.authorization_epoch,
        scopes: record.scopes.clone(),
        descriptor_revision: record.descriptor_revision.clone(),
        token_revision: record.token_revision,
    }
}

fn version_of(record: &GrantRecord) -> GrantVersion {
    GrantVersion {
        generation: record.generation.clone(),
        token_revision: record.token_revision,
        authorization_epoch: record.authorization_epoch,
        descriptor_revision: record.descriptor_revision.clone(),
    }
}

/// A clock that cannot read backwards into "still valid": an unreadable clock
/// means refresh, never serve.
fn expired(record: &GrantRecord) -> bool {
    let now = crate::clock::unix_secs().unwrap_or(u64::MAX);
    record.expires_at <= now
}

/// The provider-neutral refresh rule, for descriptors the Google rule does
/// not cover: the authorization epoch the refreshed grant carries.
fn neutral_epoch(current: &GrantRecord, scopes: &[String]) -> Result<u64, AccountServiceError> {
    if scopes.iter().any(|scope| !current.scopes.contains(scope)) {
        // A refresh may narrow what the user granted. It may never widen
        // it: that is a new consent, and the user has not given it.
        return Err(AccountServiceError::ScopeBroadeningRefused);
    }
    // Narrower is a DIFFERENT authorization, so the epoch moves and every
    // lease issued under the old one is retired by that alone.
    if scopes.len() < current.scopes.len() {
        Ok(current
            .authorization_epoch
            .checked_add(1)
            .ok_or(AccountError::StorageUnavailable)?)
    } else {
        Ok(current.authorization_epoch)
    }
}

/// In-process layer between the durable store and crate-internal callers.
pub(crate) struct AccountService<P, O> {
    store: PersonalAccountStore,
    provider: P,
    observer: O,
    /// One rotation at a time per COMPLETE account key.
    ///
    /// An async lock, because it is the one thing held across the provider
    /// round trip. The store's authority lock is not: every store call below
    /// takes it, finishes and returns before anything is awaited.
    ///
    /// ponytail: entries are never reclaimed, so this is bounded by the number
    /// of distinct accounts a process refreshes. Prune on last release if a
    /// long-lived process ever makes that a real number.
    flights: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
}

impl<P: RefreshProvider, O: CredentialReleaseObserver> AccountService<P, O> {
    pub(crate) fn new(store: PersonalAccountStore, provider: P, observer: O) -> Self {
        Self {
            store,
            provider,
            observer,
            flights: Mutex::new(HashMap::new()),
        }
    }

    pub(crate) fn store(&self) -> &PersonalAccountStore {
        &self.store
    }

    /// Account key → lease, or a typed refusal. Storage failure is never absence.
    pub(crate) fn resolve(
        &self,
        account: &AccountKey,
    ) -> Result<CredentialLease, AccountServiceError> {
        let record = self.connected(account)?;
        Ok(lease_of(account, &record))
    }

    /// Single-flight per account key. Applies through the store's version CAS.
    pub(crate) async fn refresh_if_expired(
        &self,
        account: &AccountKey,
    ) -> Result<CredentialLease, AccountServiceError> {
        let flight = self.flight(account)?;
        let _rotating = flight.lock().await;

        // Read again inside the flight: a waiter normally finds the leader's
        // rotation already durable and unexpired, which is why one round trip
        // serves both and neither serves a token the other replaced.
        let current = self.connected(account)?;
        if !expired(&current) {
            return Ok(lease_of(account, &current));
        }
        let expected = version_of(&current);
        if let Some(fenced) = self.fence_held_drift(account, &current, &expected) {
            return fenced;
        }
        match self.provider.refresh(account, &current).await {
            Ok(rotated) => self.apply(account, &current, &expected, rotated),
            // Transient. Nothing durable moves, so the account stays connected
            // and the next attempt costs the user nothing.
            Err(ProviderRefreshError::Unavailable) => Err(AccountServiceError::ProviderUnavailable),
            Err(ProviderRefreshError::InvalidGrant) => {
                self.fence_after_invalid_grant(account, &expected)
            }
        }
    }

    /// A11-c: the backend refused this lease's token with HTTP 401.
    ///
    /// At most one provider round trip per token revision. The revision is
    /// marked force-tried BEFORE the provider is asked, whatever it answers,
    /// so neither an unavailable provider nor a restart buys a second one. A
    /// lease the store has already rotated past asks nobody: the next call
    /// presents the newer token. A 401 alone never fences the account. Two
    /// things can: the provider rejecting the grant, and, for a Google
    /// account, held scopes that already differ from the current descriptor,
    /// which fence it here before any provider call (`fence_held_drift`).
    pub(crate) async fn refresh_after_rejection(
        &self,
        lease: &CredentialLease,
    ) -> Result<RejectionOutcome, AccountServiceError> {
        let account = &lease.account;
        let flight = self.flight(account)?;
        let _rotating = flight.lock().await;

        let current = self.connected(account)?;
        if lease_of(account, &current) != *lease {
            return Ok(RejectionOutcome::Stale);
        }
        let expected = version_of(&current);
        // The fence only ever answers with a refusal, as below.
        if let Some(fenced) = self.fence_held_drift(account, &current, &expected) {
            return fenced.map(|_| RejectionOutcome::Stale);
        }
        match self.store.claim_forced_refresh(account, &expected)? {
            ForceClaim::Claimed => {}
            ForceClaim::AlreadyForced => return Ok(RejectionOutcome::AlreadyForced),
            ForceClaim::Superseded => return Ok(RejectionOutcome::Stale),
        }
        match self.provider.refresh(account, &current).await {
            Ok(rotated) => {
                let next = self.apply(account, &current, &expected, rotated)?;
                // The rotated revision is force-tried too, or a backend that
                // refuses every token would earn one refresh per call from a
                // provider that rotates on every refresh.
                // ponytail: a second authority write; a crash between the two
                // costs one extra provider call, never a missed fence.
                self.store.claim_forced_refresh(
                    account,
                    &GrantVersion {
                        generation: next.generation,
                        token_revision: next.token_revision,
                        authorization_epoch: next.authorization_epoch,
                        descriptor_revision: next.descriptor_revision,
                    },
                )?;
                Ok(RejectionOutcome::Rotated)
            }
            Err(ProviderRefreshError::Unavailable) => Ok(RejectionOutcome::Unavailable),
            // The fence only ever answers with a refusal: ReconnectRequired,
            // or why the rejected version was already superseded.
            Err(ProviderRefreshError::InvalidGrant) => self
                .fence_after_invalid_grant(account, &expected)
                .map(|_| RejectionOutcome::Stale),
        }
    }

    /// Recheck the whole lease against current authority, then publish once.
    pub(crate) fn release(
        &self,
        lease: &CredentialLease,
    ) -> Result<ReleasedCredentials, AccountServiceError> {
        let current = match self.store.lookup(&lease.account)? {
            AccountLookup::Connected(record) => record,
            AccountLookup::ReconnectRequired(_) => {
                return Err(AccountServiceError::ReconnectRequired);
            }
            // Holding a lease is not an invitation to connect one, so absence
            // is a retired lease here and never a connect offer.
            AccountLookup::Revoked(_) | AccountLookup::Absent => {
                return Err(AccountServiceError::LeaseRetired);
            }
        };
        // The WHOLE lease, not the token revision alone: a superseded
        // generation, authorization or descriptor is just as retired.
        if lease_of(&lease.account, &current) != *lease {
            return Err(AccountServiceError::LeaseRetired);
        }
        let credentials = ReleasedCredentials {
            access_token: current.access_token.clone(),
            token_type: current.token_type.clone(),
            expires_at: current.expires_at,
        };
        // Exactly once, and only past the recheck above.
        self.observer
            .on_release(&lease.account, lease, &credentials);
        Ok(credentials)
    }

    /// Durably revoke, then bar new leases and release eligibility. Returns
    /// the provider tokens the grant still held, for the caller to revoke.
    /// [`Self::invalidate_for`] for a provider that revokes per token.
    #[cfg(test)]
    pub(crate) fn invalidate(
        &self,
        account: &AccountKey,
    ) -> Result<Option<RevocationMaterial>, AccountServiceError> {
        self.invalidate_for(account, ProviderFamily::Other)
    }

    /// Durably revoke, then bar new leases and release eligibility. Returns
    /// the provider tokens the grant still held, for the caller to revoke, or
    /// none when `family` says another connection shares the provider's grant.
    pub(crate) fn invalidate_for(
        &self,
        account: &AccountKey,
        family: ProviderFamily,
    ) -> Result<Option<RevocationMaterial>, AccountServiceError> {
        Ok(self.store.revoke_capturing_for(account, family)?)
    }

    /// The refresh provider, for the revoke route's RFC 7009 calls.
    pub(crate) fn provider(&self) -> &P {
        &self.provider
    }

    /// Commit a grant only if `expected` still holds under the authority lock.
    ///
    /// One store call, on purpose. Reading the state here and committing after
    /// would be the TOCTOU the guarded entrypoint exists to remove.
    // Test-only: production consent commits inside the journey callback
    // through `consent::commit_if_unchanged_locked`. Tests use this to publish
    // a grant through live custody, which holds the store exclusively.
    #[cfg(test)]
    pub(crate) fn commit_grant_if(
        &self,
        account: &AccountKey,
        expected: &ConsentExpectation,
        record: &GrantRecord,
    ) -> Result<(), AccountServiceError> {
        // `None`: a consent journey never sets the migration marker. Only the
        // 3.x migration supplies one, and it commits through the store directly
        // rather than through this service (design 7.1a).
        match self
            .store
            .commit_grant_if_unchanged(account, expected, record, None)
        {
            Ok(GuardedCommit::Committed) => Ok(()),
            Ok(GuardedCommit::Fenced(_)) => Err(AccountServiceError::StaleConsentFenced),
            Err(GuardedCommitError::Store(error)) => Err(AccountServiceError::Store(error)),
        }
    }

    /// The current grant, or the typed reason there is none. A storage failure
    /// propagates as itself: it is never reported as absence.
    fn connected(&self, account: &AccountKey) -> Result<GrantRecord, AccountServiceError> {
        match self.store.lookup(account)? {
            AccountLookup::Connected(record) => Ok(record),
            AccountLookup::Absent => Err(AccountServiceError::ConnectOffer),
            AccountLookup::Revoked(_) => Err(AccountServiceError::Revoked),
            AccountLookup::ReconnectRequired(_) => Err(AccountServiceError::ReconnectRequired),
        }
    }

    /// The rotation lock for one complete account key.
    fn flight(
        &self,
        account: &AccountKey,
    ) -> Result<Arc<tokio::sync::Mutex<()>>, AccountServiceError> {
        let digest = account.digest()?;
        let mut flights = self
            .flights
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(Arc::clone(flights.entry(digest).or_default()))
    }

    /// Turn a provider rotation into a durable replacement, or refuse it.
    fn apply(
        &self,
        account: &AccountKey,
        current: &GrantRecord,
        expected: &GrantVersion,
        rotated: TokenRefresh,
    ) -> Result<CredentialLease, AccountServiceError> {
        // An omitted scope list means "unchanged", never "none".
        let mut scopes = rotated.scopes.unwrap_or_else(|| current.scopes.clone());
        scopes.sort();
        scopes.dedup();
        let authorization_epoch = match self.google_comparison(account, &scopes) {
            // The Google rule (`scope.rs`): the held set was checked against
            // the CURRENT descriptor before the provider was asked
            // (`fence_held_drift`); the new set must match it too. Anything
            // else needs a new consent, so the grant is fenced the way a
            // rejected one is.
            Some(ScopeComparison::Equal) => current.authorization_epoch,
            Some(comparison) => {
                tracing::warn!(
                    ?comparison,
                    set = "refreshed",
                    scopes = ?scopes,
                    "refresh scopes differ from the account descriptor; fencing"
                );
                return self.fence_after_invalid_grant(account, expected);
            }
            None => neutral_epoch(current, &scopes)?,
        };
        let next = GrantRecord {
            token_revision: current
                .token_revision
                .checked_add(1)
                .ok_or(AccountError::StorageUnavailable)?,
            authorization_epoch,
            scopes,
            access_token: rotated.access_token,
            // An omitted refresh token means "keep using the one you have".
            refresh_token: rotated
                .refresh_token
                .or_else(|| current.refresh_token.clone()),
            token_type: rotated.token_type,
            expires_at: rotated.expires_at,
            ..current.clone()
        };
        match self.store.refresh_tokens(account, expected, &next)? {
            RefreshOutcome::Committed => Ok(lease_of(account, &next)),
            // The grant moved while the provider was answering. Theirs is the
            // live one; this rotation has nothing left to apply to, and must
            // not be written over it.
            RefreshOutcome::Rejected => Err(self.superseded(account)),
        }
    }

    /// The provider rejected the grant this refresh was rotating.
    ///
    /// The account must be fenced durably BEFORE the refusal is reported, or a
    /// user told to reconnect keeps resolving and releasing as connected. The
    /// fence is a compare-and-swap on the whole expected version, so a grant
    /// re-authorized while the provider was answering is never tombstoned.
    fn fence_after_invalid_grant(
        &self,
        account: &AccountKey,
        expected: &GrantVersion,
    ) -> Result<CredentialLease, AccountServiceError> {
        match self.store.fence_expected_version(account, expected)? {
            FenceOutcome::Fenced => Err(AccountServiceError::ReconnectRequired),
            // The rejected generation is no longer the live one, so the
            // rejection has nothing to apply to and nothing was written.
            FenceOutcome::Superseded => Err(self.superseded(account)),
        }
    }

    /// The Google rule's verdict on `scopes` against the account's CURRENT
    /// descriptor; `None` when that descriptor does not follow the rule.
    fn google_comparison(
        &self,
        account: &AccountKey,
        scopes: &[String],
    ) -> Option<ScopeComparison> {
        let configured = self.provider.google_scopes(account)?;
        Some(compare_google(scopes, &configured))
    }

    /// Fence a Google grant whose HELD scopes already differ from the
    /// descriptor, before any provider round trip: the drift is known now, so
    /// an unavailable provider must not keep the grant connected. `None`
    /// means the refresh carries on.
    fn fence_held_drift(
        &self,
        account: &AccountKey,
        current: &GrantRecord,
        expected: &GrantVersion,
    ) -> Option<Result<CredentialLease, AccountServiceError>> {
        let comparison = self.google_comparison(account, &current.scopes)?;
        if comparison == ScopeComparison::Equal {
            return None;
        }
        tracing::warn!(
            ?comparison,
            set = "held",
            scopes = ?current.scopes,
            "held scopes differ from the account descriptor; fencing"
        );
        Some(self.fence_after_invalid_grant(account, expected))
    }

    /// Why a rotation lost, in the caller's vocabulary. The compare-and-swap
    /// already refused; this only decides which refusal to report.
    fn superseded(&self, account: &AccountKey) -> AccountServiceError {
        match self.store.lookup(account) {
            Ok(AccountLookup::Revoked(_)) => AccountServiceError::Revoked,
            Ok(AccountLookup::ReconnectRequired(_)) => AccountServiceError::ReconnectRequired,
            Ok(AccountLookup::Connected(_) | AccountLookup::Absent) => {
                AccountServiceError::LeaseRetired
            }
            Err(error) => AccountServiceError::Store(error),
        }
    }
}

#[cfg(tp5)]
#[cfg(test)]
#[path = "service_tests.rs"]
mod service_tests;
