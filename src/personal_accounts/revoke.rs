// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Revoke with token capture (MIK-6745 design §8.1).
//!
//! `commit::revoke` deletes the record once the tombstone is durable, so the
//! provider tokens must be read out under the SAME authority acquisition that
//! publishes the tombstone. Read before and revoke after would be two
//! acquisitions, and a grant committed between them would be revoked locally
//! while its predecessor's tokens were sent to the provider.

use std::sync::Arc;

use super::provider::{Clock, PersonalOAuthRefresh, ProviderHttp, SecretSource};
use super::provider::{ProviderRevocation, TokenTypeHint};
use super::service::{AccountServiceError, CredentialReleaseObserver};
use super::worker::{CustodyError, CustodyHandle};
use super::{AccountError, AccountKey, GrantRecord, PersonalAccountStore};
use crate::wiped_bytes::WipedBytes;

/// Every provider token a revoked grant still held, refresh first. Each is
/// copied out of the retained record and overwritten on drop. Built only from
/// a `String`, so its bytes are UTF-8 by construction.
pub(crate) struct RevocationMaterial {
    tokens: Vec<(WipedBytes, TokenTypeHint)>,
}

impl std::fmt::Debug for RevocationMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RevocationMaterial")
            .field("tokens", &self.tokens.len())
            .finish()
    }
}

impl RevocationMaterial {
    /// Moves the tokens out; the record's own copies are left empty.
    fn take_from(mut record: GrantRecord) -> Option<Self> {
        let mut tokens = Vec::with_capacity(2);
        if let Some(refresh) = record.refresh_token.take().filter(|t| !t.is_empty()) {
            tokens.push((
                WipedBytes::new(refresh.into_bytes()),
                TokenTypeHint::RefreshToken,
            ));
        }
        let access = std::mem::take(&mut record.access_token);
        if !access.is_empty() {
            tokens.push((
                WipedBytes::new(access.into_bytes()),
                TokenTypeHint::AccessToken,
            ));
        }
        (!tokens.is_empty()).then_some(Self { tokens })
    }

    /// Tokens and hints in send order, for assertions only.
    #[cfg(test)]
    pub(crate) fn tokens_for_test(&self) -> Vec<(String, TokenTypeHint)> {
        self.tokens
            .iter()
            .map(|(token, hint)| {
                (
                    // Decoded as the send path decodes it.
                    std::str::from_utf8(token.expose_bytes())
                        .unwrap_or_default()
                        .to_owned(),
                    *hint,
                )
            })
            .collect()
    }
}

/// The `provider_revocation` field of the DELETE response (design §8.2).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ProviderOutcome {
    Confirmed,
    Failed,
    Unsupported,
    NotApplicable,
}

impl ProviderOutcome {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Confirmed => "confirmed",
            Self::Failed => "failed",
            Self::Unsupported => "unsupported",
            Self::NotApplicable => "not_applicable",
        }
    }
}

impl PersonalAccountStore {
    /// Tombstone the account and return the provider tokens it still held.
    ///
    /// ONE authority acquisition covers the read and the tombstone. `Revoked`
    /// and `Absent` yield `None` and stay idempotent no-ops.
    pub(crate) fn revoke_capturing(
        &self,
        account: &AccountKey,
    ) -> Result<Option<RevocationMaterial>, AccountError> {
        let digest = account.digest()?;
        let mut authority = self.lock_authority();
        #[cfg(test)]
        super::store_probe::entered(super::store_probe::StoreOp::Revoke, &self.config.store_dir);
        // Read while the pointer still names the record: `commit::revoke`
        // deletes the file once the tombstone is durable.
        let retained = authority.as_ref().and_then(|current| {
            super::storage::retained_record(&self.config, current, &digest, account)
        });
        super::storage::commit::revoke(&self.config, &mut authority, account)?;
        Ok(retained.and_then(RevocationMaterial::take_from))
    }
}

/// The revoke half of custody, object-safe so the router holds it without
/// naming the provider transport.
#[async_trait::async_trait]
pub(crate) trait AccountRevocation: Send + Sync {
    /// Durable tombstone; the material is whatever the grant still held.
    async fn invalidate(
        &self,
        account: &AccountKey,
    ) -> Result<Option<RevocationMaterial>, CustodyError>;

    /// One RFC 7009 request per token, refresh first. `Confirmed` only if
    /// every request was answered 200, or 400 `invalid_token` (already dead).
    async fn revoke_at_provider(
        &self,
        account_id: &str,
        material: Option<RevocationMaterial>,
    ) -> ProviderOutcome;

    /// Whether `account` holds a live grant now, connected under
    /// `descriptor_revision`: a grant from another revision is refused at
    /// dispatch (#2249), so it does not count (#2327). A store read only: it
    /// never refreshes, mints, or calls the provider.
    async fn connected(
        &self,
        account: &AccountKey,
        descriptor_revision: &str,
    ) -> Result<bool, CustodyError>;

    /// Waits until no consent callback for `account` is in its guarded phase,
    /// from the code exchange through the commit and any provider revoke, and
    /// keeps callbacks out of that phase while the guard lives. A callback's
    /// admission and verifier consumption come before the phase and are not
    /// held back. At Google one revoke ends the user's whole grant, so a disconnect holds this from the tombstone to its
    /// last provider call; a callback saved meanwhile would be ended with it.
    /// `None` from an implementor that runs no callbacks.
    async fn turn(&self, _account: &AccountKey) -> Option<tokio::sync::OwnedMutexGuard<()>> {
        None
    }
}

#[async_trait::async_trait]
impl<H, C, S, O> AccountRevocation for CustodyHandle<Arc<PersonalOAuthRefresh<H, C, S>>, O>
where
    H: ProviderHttp + 'static,
    C: Clock + 'static,
    S: SecretSource + 'static,
    O: CredentialReleaseObserver + 'static,
{
    async fn invalidate(
        &self,
        account: &AccountKey,
    ) -> Result<Option<RevocationMaterial>, CustodyError> {
        CustodyHandle::invalidate(self, account).await
    }

    async fn turn(&self, account: &AccountKey) -> Option<tokio::sync::OwnedMutexGuard<()>> {
        Some(self.callback_turn(account).await)
    }

    async fn connected(
        &self,
        account: &AccountKey,
        descriptor_revision: &str,
    ) -> Result<bool, CustodyError> {
        match CustodyHandle::resolve(self, account).await {
            Ok(lease) => Ok(lease.descriptor_revision == descriptor_revision),
            Err(CustodyError::Account(
                AccountServiceError::ConnectOffer
                | AccountServiceError::Revoked
                | AccountServiceError::ReconnectRequired,
            )) => Ok(false),
            Err(other) => Err(other),
        }
    }

    async fn revoke_at_provider(
        &self,
        account_id: &str,
        material: Option<RevocationMaterial>,
    ) -> ProviderOutcome {
        let Some(material) = material else {
            return ProviderOutcome::NotApplicable;
        };
        let Ok(provider) = self.provider() else {
            return ProviderOutcome::Failed;
        };
        let mut outcome = ProviderOutcome::Confirmed;
        // Every token is attempted even after a failure: a dead refresh token
        // says nothing about whether the access token is still live (R3-3).
        for (token, hint) in &material.tokens {
            let token = std::str::from_utf8(token.expose_bytes()).unwrap_or_default();
            match provider.revoke_token(account_id, token, *hint).await {
                ProviderRevocation::Confirmed => {}
                ProviderRevocation::Unsupported => return ProviderOutcome::Unsupported,
                ProviderRevocation::Failed => outcome = ProviderOutcome::Failed,
            }
        }
        outcome
    }
}
