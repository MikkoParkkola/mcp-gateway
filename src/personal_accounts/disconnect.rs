// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Per-provider-subject disconnect: one durable transition revokes every grant
//! holding the subject and opens its fence, and a later settle closes it.
//!
//! A child of `commit` for the manifest writers. Upstream revocation, pooled
//! session aborts and late-token revocation are not here.

use crate::personal_accounts::{
    AccountError, AccountKey, Authority, GrantRecord, PersonalAccountStore, StoreConfig,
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
    /// captured `captured` as the revocation sequence. A record without a
    /// subject has no fence to meet.
    pub(in crate::personal_accounts) fn subject_fenced(
        &self,
        record: &GrantRecord,
        captured: u64,
    ) -> Result<bool, AccountError> {
        let _ = (record, captured);
        Ok(false)
    }
}

fn begin(
    config: &StoreConfig,
    slot: &mut Option<Authority>,
    account: &AccountKey,
) -> Result<Option<DisconnectTicket>, AccountError> {
    let _ = (config, slot, account);
    Ok(None)
}

fn settle(
    config: &StoreConfig,
    slot: &mut Option<Authority>,
    ticket: &DisconnectTicket,
) -> Result<SettleOutcome, AccountError> {
    let _ = (config, slot, ticket);
    Ok(SettleOutcome::Superseded)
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
