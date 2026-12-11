// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The journey grant commit (design §6.2 step 11): validate the journey,
//! compare-and-commit the grant, and finish the journey, all under ONE
//! authority-lock acquisition, so a journey swept or superseded during the
//! exchange window is never resurrected and a fenced grant writes nothing.

use super::JourneyReason;
use super::persist::Transition;
use super::{
    AccountKey, DigestKind, JourneyError, JourneyLimits, JourneyRecord, JourneyStatus,
    digests_equal,
};
use crate::personal_accounts::consent::{FenceCause, fenced_locked};
use crate::personal_accounts::service::ConsentExpectation;
use crate::personal_accounts::storage::commit::commit_grant;
use crate::personal_accounts::storage::{lookup, retained_record};
use crate::personal_accounts::{
    AccountError, AccountLookup, Authority, GrantRecord, PersonalAccountStore, StoreConfig,
};

/// Outcome of a journey grant commit. Only `Committed` and
/// `CommittedStatusUnavailable` published a grant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum JourneyCommit {
    /// Grant published, journey `Connected`.
    Committed,
    /// Grant published and durable; the `journeys.json` write that followed
    /// failed, so only the journey slot is stale (review R2-1).
    CommittedStatusUnavailable,
    /// The generation fence refused; journey `Failed/superseded_grant`.
    Fenced(FenceCause),
    /// The fence refused, but the `journeys.json` write that records it
    /// failed. The fence and its cause still stand: nothing was published.
    FencedStatusUnavailable(FenceCause),
    /// No committable journey (swept, superseded, not consumed, another
    /// owner): nothing written, and the journey is not touched. Also a
    /// journey whose deadline passed while the commit read the store: it
    /// ends `expired`, as a sweep would have ended it, and nothing is written.
    JourneyGone,
    /// The account already holds a grant for another Google account (its
    /// stored `sub`): nothing written, journey `Failed/account_mismatch`.
    AccountMismatch,
}

/// The grant a callback is committing, with the owner digest it rebuilt.
struct Grant<'a> {
    account: &'a AccountKey,
    digest: String,
    expected: &'a ConsentExpectation,
    record: &'a GrantRecord,
}

/// Started and consumed, same account and owner, same captured expectation.
fn committable(journey: &JourneyRecord, grant: &Grant<'_>) -> bool {
    journey.status == JourneyStatus::Started
        && journey.consumed
        && journey.account_id == grant.account.backend_id
        && journey.expected == *grant.expected
        && digests_equal(DigestKind::Owner, &journey.owner_digest, &grant.digest)
}

/// Whether the account's live grant (connected, or awaiting a reconnect)
/// names a Google account other than the one this grant verified. Read under
/// the commit's own acquisition, so no grant can land in between. Only a
/// grant that names a verified account is checked. A revoked account keeps
/// no grant, so connecting again is a first connect; a grant stored before
/// accounts were recorded names none and accepts this one. A store that
/// cannot say what the account holds is a storage failure, never "no grant".
fn names_another_account(
    config: &StoreConfig,
    authority: Option<&Authority>,
    grant: &Grant<'_>,
) -> Result<bool, AccountError> {
    let Some(verified) = grant.record.provider_account_id.as_ref() else {
        return Ok(false);
    };
    let held = authority.ok_or(AccountError::StorageUnavailable)?;
    let stored = match lookup(config, held, &grant.digest, grant.account)? {
        AccountLookup::Absent | AccountLookup::Revoked(_) => None,
        AccountLookup::Connected(current) => current.provider_account_id,
        AccountLookup::ReconnectRequired(_) => {
            retained_record(config, held, &grant.digest, grant.account)
                .ok_or(AccountError::StorageUnavailable)?
                .provider_account_id
        }
    };
    Ok(stored.is_some_and(|stored| &stored != verified))
}

/// Runs under the transition's acquisition. A failed grant commit ends the
/// journey `Failed/storage_unavailable` in the same journeys write. `now` is
/// the transition's reading; `clock` is read again right before publishing.
fn settle(
    config: &StoreConfig,
    tx: &mut Transition<'_>,
    authority: &mut Option<Authority>,
    grant: &Grant<'_>,
    journey_id: &str,
    now: u64,
    clock: &dyn Fn() -> Option<u64>,
) -> Result<JourneyCommit, AccountError> {
    let Some(journey) = tx
        .table
        .journeys
        .get_mut(journey_id)
        .filter(|journey| committable(journey, grant))
    else {
        return Ok(JourneyCommit::JourneyGone);
    };
    let (account, expected, record) = (grant.account, grant.expected, grant.record);
    // Test seam: a stall here sits after the lock's clock reading and before
    // the grant reads, as a slow disk would.
    #[cfg(test)]
    crate::personal_accounts::store_probe::entered(
        crate::personal_accounts::store_probe::StoreOp::Lookup,
        &config.store_dir,
    );
    match names_another_account(config, authority.as_ref(), grant) {
        Ok(false) => {}
        Ok(true) => {
            journey.terminate(
                JourneyStatus::Failed,
                Some(JourneyReason::AccountMismatch),
                now,
            );
            return Ok(JourneyCommit::AccountMismatch);
        }
        Err(error) => {
            let reason = Some(JourneyReason::StorageUnavailable);
            journey.terminate(JourneyStatus::Failed, reason, now);
            return Err(error);
        }
    }
    match fenced_locked(config, authority.as_ref(), &grant.digest, account, expected) {
        Ok(None) => {}
        Ok(Some(cause)) => {
            journey.terminate(
                JourneyStatus::Failed,
                Some(JourneyReason::SupersededGrant),
                now,
            );
            return Ok(JourneyCommit::Fenced(cause));
        }
        Err(error) => {
            let reason = Some(JourneyReason::StorageUnavailable);
            journey.terminate(JourneyStatus::Failed, reason, now);
            return Err(error);
        }
    }
    // The reads above may have stalled: the deadline is judged again, on a
    // fresh reading, with nothing left between it and the publish.
    let Some(at) = clock() else {
        let reason = Some(JourneyReason::StorageUnavailable);
        journey.terminate(JourneyStatus::Failed, reason, now);
        return Err(AccountError::StorageUnavailable);
    };
    if journey.deadline().is_some_and(|deadline| at >= deadline) {
        journey.terminate(JourneyStatus::Expired, Some(JourneyReason::Expired), at);
        return Ok(JourneyCommit::JourneyGone);
    }
    match commit_grant(config, authority, account, record, None) {
        Ok(_) => {
            tx.stale_on_write_failure = true;
            journey.terminate(JourneyStatus::Connected, None, at);
            Ok(JourneyCommit::Committed)
        }
        Err(error) => {
            let reason = Some(JourneyReason::StorageUnavailable);
            journey.terminate(JourneyStatus::Failed, reason, at);
            Err(error)
        }
    }
}

impl PersonalAccountStore {
    /// Commit `record` for `account` if the journey is still committable and
    /// `expected` is still the authoritative state, then finish the journey.
    /// `account` is the owner's key the caller rebuilt; its digest must equal
    /// the journey's `owner_digest`. `now` is read under the store lock, and
    /// again right before the grant is published, so a commit that waited
    /// past the journey's deadline publishes nothing.
    pub(crate) fn commit_journey_grant_if(
        &self,
        now: impl Fn() -> Option<u64>,
        limits: &JourneyLimits,
        account: &AccountKey,
        expected: &ConsentExpectation,
        record: &GrantRecord,
        journey_id: &str,
    ) -> Result<JourneyCommit, JourneyError> {
        let digest = account.digest().map_err(JourneyError::Storage)?;
        let grant = Grant {
            account,
            digest,
            expected,
            record,
        };
        let mut settled = None;
        let clock = &now;
        let result = self.journey_transition_with_authority(clock, limits, |tx, authority, now| {
            let outcome = settle(&self.config, tx, authority, &grant, journey_id, now, clock);
            settled = outcome.as_ref().ok().copied();
            Ok(outcome)
        });
        match (result, settled) {
            (Ok(outcome), _) => outcome.map_err(JourneyError::Storage),
            (Err(JourneyError::Storage(_)), Some(JourneyCommit::Committed)) => {
                Ok(JourneyCommit::CommittedStatusUnavailable)
            }
            (Err(JourneyError::Storage(_)), Some(JourneyCommit::Fenced(cause))) => {
                Ok(JourneyCommit::FencedStatusUnavailable(cause))
            }
            (Err(error), _) => Err(error),
        }
    }
}
