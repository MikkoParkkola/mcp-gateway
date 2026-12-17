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
use super::{
    AccountError, AccountKey, Authority, GrantRecord, PersonalAccountStore, ProviderFamily,
};
use crate::wiped_bytes::WipedBytes;

/// Every provider token a revoked grant still held, refresh first. Each is
/// copied out of the retained record and overwritten on drop. Built only from
/// a `String`, so its bytes are UTF-8 by construction.
pub(crate) struct RevocationMaterial {
    tokens: Vec<(WipedBytes, TokenTypeHint)>,
    sending: Sending,
    /// Whose revoke it is: a Google one holds every Google exchange back.
    family: ProviderFamily,
}

/// Whether the provider is to be asked at all. `Withhold`: the tokens were
/// removed here and wiped, and another connection still depends on the
/// provider's grant, so the provider must not be told to end it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Sending {
    Send,
    Withhold,
}

impl std::fmt::Debug for RevocationMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RevocationMaterial")
            .field("tokens", &self.tokens.len())
            .field("sending", &self.sending)
            .field("family", &self.family)
            .finish()
    }
}

impl RevocationMaterial {
    /// Moves the tokens out; the record's own copies are left empty.
    fn take_from(mut record: GrantRecord, family: ProviderFamily) -> Option<Self> {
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
        (!tokens.is_empty()).then_some(Self {
            tokens,
            sending: Sending::Send,
            family,
        })
    }

    /// The same disconnect with the provider left out: `held` is wiped now and
    /// only the fact that the provider was not asked remains.
    fn withheld(held: Option<Self>) -> Self {
        drop(held);
        Self {
            tokens: Vec::new(),
            sending: Sending::Withhold,
            family: ProviderFamily::Google,
        }
    }

    /// Whether the provider was left out of this disconnect, for assertions only.
    #[cfg(test)]
    pub(crate) fn withheld_for_test(&self) -> bool {
        self.sending == Sending::Withhold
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
    /// The tokens are gone here and the provider was deliberately not asked,
    /// because another entry may depend on the provider's grant.
    NotSent,
}

impl ProviderOutcome {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Confirmed => "confirmed",
            Self::Failed => "failed",
            Self::Unsupported => "unsupported",
            Self::NotApplicable => "not_applicable",
            Self::NotSent => "not_sent",
        }
    }
}

/// Runs one provider revoke call, ended at `cutoff` when there is one. The
/// call is not started at all once the cutoff has passed, and one still running
/// at it is dropped: the gateway stops waiting and reports `Failed` (outcome
/// unknown; the provider may still process it, and the hold stays in force).
pub(in crate::personal_accounts) async fn within_cutoff(
    cutoff: Option<tokio::time::Instant>,
    call: impl std::future::Future<Output = ProviderRevocation>,
) -> ProviderRevocation {
    match cutoff {
        Some(cutoff) if tokio::time::Instant::now() >= cutoff => ProviderRevocation::Failed,
        Some(cutoff) => tokio::time::timeout_at(cutoff, call)
            .await
            .unwrap_or(ProviderRevocation::Failed),
        None => call.await,
    }
}

impl PersonalAccountStore {
    /// Tombstone the account and return the provider tokens it still held.
    ///
    /// ONE authority acquisition covers the read, the decision and the
    /// tombstone. `Revoked` and `Absent` yield `None` and stay idempotent
    /// no-ops. When `family` is Google and any OTHER entry still holds Google
    /// token material, the tokens are wiped and the returned material says the
    /// provider is not to be asked, because Google may end that other
    /// connection's grant too (a conservative store-wide check; the entries
    /// are not known to share one upstream grant).
    pub(crate) fn revoke_capturing(
        &self,
        account: &AccountKey,
        family: ProviderFamily,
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
        let withhold = family == ProviderFamily::Google
            && authority.as_ref().is_some_and(|current| {
                let own = current.entries.get(&digest);
                own.is_some_and(|entry| entry.state.holds_tokens()) && held_beside(current, &digest)
            });
        super::storage::commit::revoke(&self.config, &mut authority, account)?;
        let material = retained.and_then(|record| RevocationMaterial::take_from(record, family));
        Ok(if withhold {
            Some(RevocationMaterial::withheld(material))
        } else {
            material
        })
    }
}

/// Whether any entry other than `digest` holds token material that may belong
/// to the same Google grant. An entry that does not say it is not Google's
/// counts: it can only hold a revoke back.
fn held_beside(authority: &Authority, digest: &str) -> bool {
    authority.entries.iter().any(|(other, entry)| {
        other != digest && entry.state.holds_tokens() && entry.family != Some(ProviderFamily::Other)
    })
}

impl PersonalAccountStore {
    /// Whether any entry at all holds Google token material: the question a
    /// callback asks before it revokes fresh tokens that were never stored, so
    /// no entry of its own is left out of the count.
    pub(crate) fn google_grant_held(&self) -> Result<bool, AccountError> {
        let authority = self.lock_authority();
        let current = authority.as_ref().ok_or(AccountError::StorageUnavailable)?;
        Ok(held_beside(current, ""))
    }

    /// Raise the store-wide hold on Google code exchanges to `until` (unix
    /// seconds), durably, before a Google revoke is sent. It never moves
    /// earlier and is never cleared.
    pub(crate) fn hold_google(&self, until: u64) -> Result<(), AccountError> {
        let mut authority = self.lock_authority();
        super::storage::commit::hold_google(&self.config, &mut authority, until)
    }

    /// The stored hold, unix seconds, or `None` when none was ever written.
    pub(crate) fn google_hold(&self) -> Result<Option<u64>, AccountError> {
        let authority = self.lock_authority();
        let current = authority.as_ref().ok_or(AccountError::StorageUnavailable)?;
        Ok(current.google_hold_until)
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
        family: ProviderFamily,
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
    async fn turn(
        &self,
        _account: &AccountKey,
        _family: ProviderFamily,
    ) -> Option<tokio::sync::OwnedMutexGuard<()>> {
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
        family: ProviderFamily,
    ) -> Result<Option<RevocationMaterial>, CustodyError> {
        CustodyHandle::invalidate(self, account, family).await
    }

    async fn turn(
        &self,
        account: &AccountKey,
        family: ProviderFamily,
    ) -> Option<tokio::sync::OwnedMutexGuard<()>> {
        Some(self.callback_turn(account, family).await)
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
        if material.sending == Sending::Withhold {
            return ProviderOutcome::NotSent;
        }
        let Ok(provider) = self.provider() else {
            return ProviderOutcome::Failed;
        };
        // A Google revoke holds every Google exchange back first, durably, and
        // fixes the cutoff the whole sequence must finish by; if the hold
        // cannot be written nothing is sent.
        let cutoff = if material.family == ProviderFamily::Google {
            match self.hold_before_revoke(&provider).await {
                Ok(cutoff) => Some(cutoff),
                Err(()) => return ProviderOutcome::Failed,
            }
        } else {
            None
        };
        let mut outcome = ProviderOutcome::Confirmed;
        // Every token is attempted even after a failure: a dead refresh token
        // says nothing about whether the access token is still live (R3-3).
        // A call that cannot start inside the cutoff is skipped, and one still
        // running at it is cut off: either way the outcome is unknown, `Failed`.
        for (token, hint) in &material.tokens {
            if cutoff.is_some_and(|cutoff| tokio::time::Instant::now() >= cutoff) {
                outcome = ProviderOutcome::Failed;
                break;
            }
            let token = std::str::from_utf8(token.expose_bytes()).unwrap_or_default();
            let call = provider.revoke_token(account_id, token, *hint);
            match within_cutoff(cutoff, call).await {
                ProviderRevocation::Confirmed => {}
                ProviderRevocation::Unsupported => return ProviderOutcome::Unsupported,
                ProviderRevocation::Failed => outcome = ProviderOutcome::Failed,
            }
        }
        outcome
    }
}
