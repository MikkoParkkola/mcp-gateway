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
use crate::personal_accounts::{
    AccountError, AccountKey, Authority, GrantRecord, GrantState, PersonalAccountStore,
    StoreConfig, SubjectFence,
};

#[cfg(test)]
#[path = "disconnect_tests.rs"]
mod disconnect_tests;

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
    /// captured `captured` as the revocation sequence. A Google record without
    /// a subject is refused outright: losing the subject must not be a way
    /// around a disconnect.
    pub(in crate::personal_accounts) fn subject_fenced(
        &self,
        account: &AccountKey,
        record: &GrantRecord,
        captured: u64,
    ) -> Result<bool, AccountError> {
        let Some(subject) = record.provider_account_id.as_deref() else {
            return Ok(is_google(account));
        };
        let digest = subject_digest(subject)?;
        Ok(self
            .subject_fences
            .get(&digest)
            .is_some_and(|fence| fence.pending || fence.moved_at > captured))
    }
}

/// Google's issuer, compared exactly as configured, with or without the
/// trailing slash its discovery document omits.
fn is_google(account: &AccountKey) -> bool {
    account.oauth_issuer.trim_end_matches('/') == "https://accounts.google.com"
}

/// Move every grant holding `subject` to `target`, advancing each one's
/// generation. Revoking takes any holder and drops its record pointer;
/// settling takes only the revoked ones. Returns the records now unreferenced.
fn transition(
    next: &mut Authority,
    subject: &str,
    target: &GrantState,
) -> Result<Vec<(String, String)>, ManifestRefusal> {
    let holders: Vec<String> = next
        .entries
        .iter()
        .filter(|(_, entry)| entry.provider_subject.as_deref() == Some(subject))
        .filter(|(_, entry)| {
            matches!(target, GrantState::Revoked) || matches!(entry.state, GrantState::Revoked)
        })
        .map(|(digest, _)| digest.clone())
        .collect();
    let mut retired = Vec::new();
    for digest in holders {
        advance_generation(next, &digest)?;
        let entry = next
            .entries
            .get_mut(&digest)
            .ok_or(ManifestRefusal::Staged(AccountError::StorageUnavailable))?;
        if let Some(basename) = entry.record_basename.take() {
            retired.push((digest.clone(), basename));
        }
        entry.record_sha256 = None;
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

fn begin(
    config: &StoreConfig,
    slot: &mut Option<Authority>,
    account: &AccountKey,
) -> Result<Option<DisconnectTicket>, AccountError> {
    let digest = account.digest()?;
    let authority = slot.as_ref().ok_or(AccountError::StorageUnavailable)?;
    let Some(subject) = authority
        .entries
        .get(&digest)
        .and_then(|entry| entry.provider_subject.clone())
    else {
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
        };
        next.subject_fences.insert(subject.clone(), fence);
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
        Some(fence) if fence.moved_at != ticket.sequence => return Ok(SettleOutcome::Superseded),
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
        if let Some(fence) = next.subject_fences.get_mut(&ticket.subject) {
            fence.pending = false;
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
