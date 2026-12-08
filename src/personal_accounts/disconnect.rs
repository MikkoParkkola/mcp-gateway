// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Per-provider-subject disconnect: one durable transition revokes every grant
//! holding the subject and opens its fence, and a later settle closes it.
//!
//! A child of `commit` for the manifest writers. Upstream revocation, pooled
//! session aborts and late-token revocation are not here.

use super::{
    ManifestRefusal, advance_generation, refusal_as_fault, remove_unreferenced, seal_authority,
    subject_digest, successor, write_manifest,
};
use crate::personal_accounts::storage::{connected_record, entry_version};
use crate::personal_accounts::{
    AccountError, AccountKey, Authority, GrantRecord, GrantState, PersonalAccountStore,
    StoreConfig, SubjectFence,
};

#[cfg(test)]
#[path = "disconnect_tests.rs"]
mod disconnect_tests;

#[cfg(test)]
#[path = "disconnect_review_tests.rs"]
mod disconnect_review_tests;

/// What a started disconnect must hand back to settle it: the subject's
/// digest and the sequence value its fence took. Non-secret.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct DisconnectTicket {
    pub(crate) subject: String,
    pub(crate) sequence: u64,
}

/// Outcome of a settle. A later disconnect of the same subject supersedes an
/// earlier ticket, and settling the earlier one then changes nothing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SettleOutcome {
    Settled,
    Superseded,
}

impl Authority {
    /// Whether `record`'s provider subject is fenced against an offer that
    /// captured `captured` as the revocation sequence. Any issuer's record
    /// lacking a subject counts as fenced, since no fence can be checked
    /// for it and dropping the subject must not step around a disconnect.
    pub(in crate::personal_accounts) fn subject_fenced(
        &self,
        issuer: &str,
        record: &GrantRecord,
        captured: u64,
    ) -> Result<bool, AccountError> {
        let Some(subject) = record.provider_account_id.as_deref() else {
            return Ok(true);
        };
        let digest = subject_digest(issuer, subject)?;
        Ok(self
            .subject_fences
            .get(&digest)
            .is_some_and(|fence| fence.pending || fence.moved_at > captured))
    }

    /// Whether the grant at `digest` belongs to a subject whose revocation is
    /// still pending. Its sealed record holds the refresh token that revoke
    /// posts, so a commit replacing it would delete the only copy.
    pub(in crate::personal_accounts) fn awaits_revocation(&self, digest: &str) -> bool {
        self.entries
            .get(digest)
            .and_then(|entry| entry.provider_subject.as_ref())
            .and_then(|subject| self.subject_fences.get(subject))
            .is_some_and(|fence| fence.pending)
    }
}

/// Move every grant holding `subject` to `target`, advancing each one's
/// generation. Revoking takes any holder and KEEPS its sealed record: the
/// refresh token in it is what upstream revocation posts, and `Revoked` is
/// never released, so it is retained, not usable. Settling takes only the
/// revoked ones and drops their records, which revocation has now covered.
/// Returns the records now unreferenced.
fn transition(
    next: &mut Authority,
    subject: &str,
    target: &GrantState,
) -> Result<Vec<(String, String)>, ManifestRefusal> {
    let settling = matches!(target, GrantState::ReconnectRequired);
    let holders: Vec<String> = next
        .entries
        .iter()
        .filter(|(_, entry)| entry.provider_subject.as_deref() == Some(subject))
        .filter(|(_, entry)| !settling || matches!(entry.state, GrantState::Revoked))
        .map(|(digest, _)| digest.clone())
        .collect();
    let mut retired = Vec::new();
    for digest in holders {
        advance_generation(next, &digest)?;
        let entry = next
            .entries
            .get_mut(&digest)
            .ok_or(ManifestRefusal::Staged(AccountError::StorageUnavailable))?;
        if settling {
            if let Some(basename) = entry.record_basename.take() {
                retired.push((digest.clone(), basename));
            }
            entry.record_sha256 = None;
        }
        entry.state = target.clone();
    }
    Ok(retired)
}

/// Seal and publish `next`, then remove the records it no longer names.
fn publish_retiring(
    config: &StoreConfig,
    slot: &mut Option<Authority>,
    next: Authority,
    retired: &[(String, String)],
) -> Result<(), ManifestRefusal> {
    let encoded = seal_authority(config, &next)?;
    write_manifest(config, slot, &encoded, next)?;
    for (digest, basename) in retired {
        remove_unreferenced(config, digest, basename);
    }
    Ok(())
}

/// The subject digest of `account`'s grant. A grant written before the
/// manifest indexed subjects is read from its sealed record; one that cannot
/// be opened refuses, because skipping it would leave it connected.
fn subject_of(
    config: &StoreConfig,
    authority: &Authority,
    digest: &str,
    account: &AccountKey,
) -> Result<Option<String>, AccountError> {
    let Some(entry) = authority.entries.get(digest) else {
        return Ok(None);
    };
    if entry.provider_subject.is_some() || entry.record_basename.is_none() {
        return Ok(entry.provider_subject.clone());
    }
    let version = entry_version(entry)?;
    let record = connected_record(config, authority, entry, &version, digest, account)?;
    record
        .provider_account_id
        .as_deref()
        .map(|subject| subject_digest(&account.oauth_issuer, subject))
        .transpose()
}

fn begin(
    config: &StoreConfig,
    slot: &mut Option<Authority>,
    account: &AccountKey,
) -> Result<Option<DisconnectTicket>, AccountError> {
    let digest = account.digest()?;
    let authority = slot.as_ref().ok_or(AccountError::StorageUnavailable)?;
    let Some(subject) = subject_of(config, authority, &digest, account)? else {
        // No grant, or one that never recorded a subject: nothing to fence.
        return Ok(None);
    };
    let started = (|| {
        let authority = slot
            .as_ref()
            .ok_or(ManifestRefusal::Staged(AccountError::StorageUnavailable))?;
        let mut next = successor(authority)?;
        let sequence = next
            .revocation_sequence
            .checked_add(1)
            .ok_or(ManifestRefusal::Staged(AccountError::StorageUnavailable))?;
        next.revocation_sequence = sequence;
        let fence = SubjectFence {
            moved_at: sequence,
            pending: true,
            ticket: sequence,
        };
        next.subject_fences.insert(subject.clone(), fence);
        // Backfills an unindexed grant in the same write that revokes it.
        if let Some(entry) = next.entries.get_mut(&digest) {
            entry.provider_subject = Some(subject.clone());
        }
        let retired = transition(&mut next, &subject, &GrantState::Revoked)?;
        publish_retiring(config, slot, next, &retired)?;
        Ok(sequence)
    })();
    let sequence = started.map_err(|e| refusal_as_fault(&e))?;
    Ok(Some(DisconnectTicket { subject, sequence }))
}

fn settle(
    config: &StoreConfig,
    slot: &mut Option<Authority>,
    ticket: &DisconnectTicket,
) -> Result<SettleOutcome, AccountError> {
    let authority = slot.as_ref().ok_or(AccountError::StorageUnavailable)?;
    match authority.subject_fences.get(&ticket.subject) {
        Some(fence) if fence.ticket != ticket.sequence => return Ok(SettleOutcome::Superseded),
        // Already settled under this ticket: nothing left to do, and no IO.
        Some(fence) if !fence.pending => return Ok(SettleOutcome::Settled),
        Some(_) => {}
        None => return Ok(SettleOutcome::Superseded),
    }
    let settled = (|| {
        let authority = slot
            .as_ref()
            .ok_or(ManifestRefusal::Staged(AccountError::StorageUnavailable))?;
        let mut next = successor(authority)?;
        // Settling moves the subject's watermark too, so an offer captured
        // while the fence was pending cannot publish once it clears.
        let sequence = next
            .revocation_sequence
            .checked_add(1)
            .ok_or(ManifestRefusal::Staged(AccountError::StorageUnavailable))?;
        next.revocation_sequence = sequence;
        if let Some(fence) = next.subject_fences.get_mut(&ticket.subject) {
            fence.pending = false;
            fence.moved_at = sequence;
        }
        let retired = transition(&mut next, &ticket.subject, &GrantState::ReconnectRequired)?;
        publish_retiring(config, slot, next, &retired)
    })();
    settled.map_err(|e| refusal_as_fault(&e))?;
    Ok(SettleOutcome::Settled)
}

impl PersonalAccountStore {
    /// Revoke every grant holding `account`'s provider subject and open the
    /// subject's fence, in one durable write. `None` when the account holds no
    /// grant with a known subject.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "wired by the disconnect journey")
    )]
    pub(crate) fn begin_disconnect(
        &self,
        account: &AccountKey,
    ) -> Result<Option<DisconnectTicket>, AccountError> {
        let mut authority = self.lock_authority();
        begin(&self.config, &mut authority, account)
    }

    /// Close the fence `ticket` opened, once upstream revocation answered
    /// `200`. Its revoked grants then offer a reconnect.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "wired by the disconnect journey")
    )]
    pub(crate) fn settle_disconnect(
        &self,
        ticket: &DisconnectTicket,
    ) -> Result<SettleOutcome, AccountError> {
        let mut authority = self.lock_authority();
        settle(&self.config, &mut authority, ticket)
    }
}
