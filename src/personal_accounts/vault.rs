// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The managed-account propagation strategy: custody behind the EXISTING
//! [`IdentityPropagation`] trait.
//!
//! ONE RESOLVER, ONE STORE. A `personal_managed` descriptor compiles to
//! [`PropagationStrategyKind::Vault`], and this is the strategy installed for
//! that kind. Every consumer — `gateway_invoke` and the direct backend route —
//! reaches it through the same `resolve_caller_credential`, so there is no
//! second managed branch, no second store, no second encoder. The account key
//! is built by the existing `identity::account_key`, hashed by the existing
//! `AccountKey::digest`, and served by the existing `CustodyHandle`.
//!
//! A LEASE IS NEVER AUTHORITY. `refresh_if_expired` yields a lease — a
//! non-secret binding — and the credential itself only exists past
//! `release`, which rechecks the WHOLE lease against current durable state
//! first. A revoked, superseded or reconnect-required account therefore fails
//! at the boundary rather than after the token is already on the wire.
//!
//! NOTHING FALLS BACK. Every refusal below is `PropagationError::Refuse` (or
//! its typed `ConnectRequired` form), which the resolver turns into a closed
//! request for a required backend. There is no
//! path here that answers "no account" with the gateway's own credential.

use std::sync::Arc;

use crate::identity_propagation::{
    BackendDescriptor, IdentityPropagation, PropagatedCredential, PropagationError,
};
use crate::key_server::oidc::VerifiedIdentity;

use super::AccountKey;
use super::identity::{AccountDescriptor, account_key};
use super::service::{
    AccountServiceError, CredentialLease, CredentialReleaseObserver, RefreshProvider,
    ReleasedCredentials,
};
use super::worker::{CustodyError, CustodyHandle};

/// Which connect flow a custody refusal calls for. Only these two outcomes may
/// ever be answered with a connect offer; every other refusal stays plain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConnectKind {
    /// No grant exists for this account key yet.
    FirstConnect,
    /// A grant exists but custody requires the account to reconnect.
    Reconnect,
}

/// The two custody operations a dispatch needs, object-safe.
///
/// Type erasure only. The blanket implementation below delegates to the real
/// [`CustodyHandle`] without adding behaviour, so the production gateway
/// installs its own `GatewayCustody` and a test installs a handle whose
/// refresh PROVIDER is scripted — the same worker, the same service, the same
/// store in both. Nothing here is a seam for a second resolution path.
#[async_trait::async_trait]
pub(crate) trait AccountCustody: Send + Sync {
    /// Refresh when the durable grant has expired, then hand back the lease.
    async fn refresh_if_expired(
        &self,
        account: &AccountKey,
    ) -> Result<CredentialLease, CustodyError>;

    /// Recheck the lease against current state and release the credential.
    async fn release(&self, lease: &CredentialLease) -> Result<ReleasedCredentials, CustodyError>;

    /// The pool fence this custody retires advanced generations into, for the
    /// backends it serves to attach to. `None` for a custody with no store.
    fn retirements(&self) -> Option<Arc<crate::backend::GrantRetirements>> {
        None
    }
}

#[async_trait::async_trait]
impl<P, O> AccountCustody for CustodyHandle<P, O>
where
    P: RefreshProvider + 'static,
    O: CredentialReleaseObserver + 'static,
{
    async fn refresh_if_expired(
        &self,
        account: &AccountKey,
    ) -> Result<CredentialLease, CustodyError> {
        CustodyHandle::refresh_if_expired(self, account).await
    }

    async fn release(&self, lease: &CredentialLease) -> Result<ReleasedCredentials, CustodyError> {
        CustodyHandle::release(self, lease).await
    }

    fn retirements(&self) -> Option<Arc<crate::backend::GrantRetirements>> {
        Some(CustodyHandle::retirements(self))
    }
}

/// Managed personal-account custody as an identity-propagation strategy.
///
/// Installed PER BACKEND, because the descriptor is what the account key is
/// built from and a process-wide instance could not tell two descriptors of one
/// provider apart. The descriptor is immutable for the life of the install: it
/// is the configuration the gateway validated before it started serving.
pub(crate) struct VaultStrategy {
    custody: Arc<dyn AccountCustody>,
    descriptor: AccountDescriptor,
}

impl VaultStrategy {
    /// Bind one configured descriptor to the gateway's one custody.
    pub(crate) fn new(custody: Arc<dyn AccountCustody>, descriptor: AccountDescriptor) -> Self {
        Self {
            custody,
            descriptor,
        }
    }

    /// The pool fence of this strategy's custody, if it has a store.
    pub(crate) fn retirements(&self) -> Option<Arc<crate::backend::GrantRetirements>> {
        self.custody.retirements()
    }

    /// The WHOLE of `propagate`, plus the lease the credential was released
    /// under.
    ///
    /// Factored out rather than duplicated: [`IdentityPropagation::propagate`]
    /// below is this function with the lease dropped, so the MCP route's trait
    /// behaviour is byte for byte what it was. A consumer that must RECHECK the
    /// credential later — the REST account registry, which resolves before its
    /// cache lookup and rechecks before egress — keeps the lease instead, so the
    /// recheck can be the real custody boundary rather than an expiry
    /// comparison. The lease is a non-secret binding: it authorizes nothing on
    /// its own, and holding it is not holding a token.
    ///
    /// # Errors
    ///
    /// [`PropagationError::Misconfigured`] when the backend audience and the
    /// descriptor resource have drifted; [`PropagationError::ConnectRequired`]
    /// when custody finds no grant or requires a reconnect;
    /// [`PropagationError::Refuse`] for an unusable account key, any other
    /// unusable account (revoked, superseded) or a refused release. Nothing
    /// here falls back.
    pub(crate) async fn prepare(
        &self,
        identity: &VerifiedIdentity,
        backend: &BackendDescriptor,
    ) -> Result<(PropagatedCredential, CredentialLease), PropagationError> {
        // The installed descriptor and the backend's compiled propagation
        // config are produced together by `config::account_bindings`. A
        // mismatch means an install and a configuration have drifted, and
        // minting under the wrong audience is exactly the substitution the
        // per-backend install exists to prevent.
        if backend.audience != self.descriptor.resource {
            return Err(PropagationError::Misconfigured(format!(
                "backend '{}' expects audience '{}' but account descriptor '{}' is scoped to \
                 a different resource",
                backend.id, backend.audience, self.descriptor.descriptor_id
            )));
        }

        // Verified issuer + verified subject + the CONFIGURED resource and
        // issuer. No display name, no email, nothing from the request body.
        let account = account_key(Some(identity), &self.descriptor).map_err(|error| {
            PropagationError::Refuse(format!("account identity binding refused: {error}"))
        })?;

        let lease = self
            .custody
            .refresh_if_expired(&account)
            .await
            .map_err(|error| custody_refusal("managed account is not usable", &error))?;
        let binding = cache_binding(&account, &lease)?;
        // The lease alone authorizes nothing. This is the recheck against
        // current durable state, and the only point a credential exists.
        let credentials = self.custody.release(&lease).await.map_err(|error| {
            custody_refusal("managed account credential was not released", &error)
        })?;

        let credential = PropagatedCredential {
            headers: vec![(
                "Authorization".to_string(),
                authorization_value(&credentials),
            )],
            // Resolved per dispatch and deliberately not reusable: custody
            // rechecks the whole lease on every release, so a credential
            // carried past this dispatch would be one nothing rechecked. The
            // durable grant's own expiry stays inside custody, where the
            // refresh decision is made.
            expires_at: now_secs(),
            subject_key: binding.clone(),
            audience: backend.audience.clone(),
            // Scope authority lives on the lease, which is built from the
            // durable record — never from a claim the caller made.
            scopes: lease.scopes.clone(),
            cache_binding: binding,
        };
        Ok((credential, lease))
    }

    /// Re-run the REAL release recheck for a lease released earlier in this
    /// dispatch, and discard what it releases.
    ///
    /// This is the durable-custody half of a credential recheck: it asks the
    /// store, under its authority lock, whether THIS lease — this generation,
    /// this authorization epoch, this token revision, this descriptor revision
    /// — is still the current grant. A revocation, a reconnect requirement, a
    /// re-authorization or a rotation committed after the credential was
    /// prepared therefore refuses HERE, before a cache entry may be selected
    /// and before anything reaches the wire.
    ///
    /// It never refreshes and never re-mints: a recheck that could mint would
    /// answer "still valid" for a lease that is not, by quietly acquiring a
    /// different one. The released credential is dropped immediately; the
    /// credential this dispatch presents is the one prepared with it.
    ///
    /// # Errors
    ///
    /// [`PropagationError::Refuse`] naming the custody refusal.
    pub(crate) async fn recheck(&self, lease: &CredentialLease) -> Result<(), PropagationError> {
        // Bound to this statement: the released token is never bound to a name
        // that outlives the check it exists for (CWE-226).
        self.custody.release(lease).await.map_err(|error| {
            PropagationError::Refuse(format!(
                "managed account credential is no longer releasable: {error}"
            ))
        })?;
        Ok(())
    }
}

/// A custody refusal, keeping its type where a connect could answer it.
///
/// Only "no grant" and "reconnect required" become
/// [`PropagationError::ConnectRequired`]; every other outcome (revoked, lease
/// retirement, store failure, busy) stays a plain refusal. A refresh whose
/// scopes left the validated set is fenced, so it arrives as reconnect. The
/// message is the same either way.
fn custody_refusal(context: &str, error: &CustodyError) -> PropagationError {
    let reason = format!("{context}: {error}");
    let kind = match error {
        CustodyError::Account(AccountServiceError::ConnectOffer) => ConnectKind::FirstConnect,
        CustodyError::Account(AccountServiceError::ReconnectRequired) => ConnectKind::Reconnect,
        _ => return PropagationError::Refuse(reason),
    };
    PropagationError::ConnectRequired(kind, reason)
}

/// What a cache or an upstream session may be keyed on.
///
/// The five account-key fields, separated by the existing versioned
/// length-prefixed digest, plus the grant authority the credential was released
/// under: a re-authorized, fenced or disconnected account gets
/// a different binding, while a routine token refresh keeps its own, and with
/// it the upstream session and cached results. No
/// token material, and no raw subject: the digest already distinguishes
/// principals without publishing them into cache keys and log lines.
fn cache_binding(
    account: &AccountKey,
    lease: &CredentialLease,
) -> Result<String, PropagationError> {
    let digest = account
        .digest()
        .map_err(|error| PropagationError::Refuse(format!("account key is unusable: {error}")))?;
    Ok(format!(
        "{BINDING_PREFIX}{digest}:{}:{}:{}:{}:{}:{}",
        lease.generation.len(),
        lease.generation,
        lease.authorization_epoch,
        lease.authorization_generation,
        lease.descriptor_revision.len(),
        lease.descriptor_revision,
    ))
}

/// Version tag of [`cache_binding`]; v2 carries the authorization generation
/// where v1 carried the token revision.
const BINDING_PREFIX: &str = "acct:v2:";

/// Whether `binding` claims to be a [`cache_binding`], decodable or not.
pub(crate) fn is_account_binding(binding: &str) -> bool {
    binding.starts_with(BINDING_PREFIX)
}

/// The account digest and authorization generation a [`cache_binding`] names,
/// or `None` for any other binding. It sits beside the encoder so the format
/// has one owner: the pool fence reads it, and nothing else parses a binding.
pub(crate) fn grant_of_binding(binding: &str) -> Option<(&str, u64)> {
    let rest = binding.strip_prefix(BINDING_PREFIX)?;
    let (digest, rest) = rest.split_once(':')?;
    let (length, rest) = rest.split_once(':')?;
    let rest = rest
        .get(length.parse::<usize>().ok()?..)?
        .strip_prefix(':')?;
    let (_epoch, rest) = rest.split_once(':')?;
    let (generation, _) = rest.split_once(':')?;
    Some((digest, generation.parse().ok()?))
}

#[async_trait::async_trait]
impl IdentityPropagation for VaultStrategy {
    /// Unchanged behaviour for every existing consumer: [`Self::prepare`] with
    /// the lease dropped. The MCP route's credential, headers, binding, expiry
    /// and refusals are exactly what they were.
    async fn propagate(
        &self,
        identity: &VerifiedIdentity,
        backend: &BackendDescriptor,
    ) -> Result<PropagatedCredential, PropagationError> {
        let (credential, _lease) = self.prepare(identity, backend).await?;
        Ok(credential)
    }
}

/// `token_type` as the provider returned it, with the RFC 6749 default for a
/// provider that returned nothing usable. The token itself is never inspected,
/// reformatted or logged.
fn authorization_value(credentials: &ReleasedCredentials) -> String {
    let scheme = credentials.token_type.trim();
    let scheme = if scheme.is_empty() { "Bearer" } else { scheme };
    format!("{scheme} {}", credentials.access_token)
}

fn now_secs() -> i64 {
    chrono::Utc::now().timestamp()
}

#[cfg(test)]
#[path = "vault_tests.rs"]
mod vault_tests;

#[cfg(all(test, unix))]
#[path = "pool_retirement_tests.rs"]
mod pool_retirement_tests;
