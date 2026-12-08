// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Pool slots keyed on the authorization generation: a refresh keeps the
//! upstream session, every generation advance retires it, and a request racing
//! the retirement never gets a slot under the retired generation.

use std::future::{self, Future};
use std::sync::Arc;
use std::time::Duration;

use serde_json::json;

use super::cache_binding;
use crate::backend::{Backend, PoolKey};
use crate::config::{BackendConfig, FailsafeConfig, TransportConfig};
use crate::identity_propagation::{
    IdentityPropagationConfig, PropagationStrategyKind, SessionMode,
};
use crate::personal_accounts::service::{
    AccountService, CredentialLease, CredentialReleaseObserver, ProviderRefreshError,
    RefreshProvider, ReleasedCredentials, TokenRefresh,
};
use crate::personal_accounts::storage::commit::generation_tests::{alice, grant, initialized};
use crate::personal_accounts::{AccountKey, GrantRecord, PersonalAccountStore};

#[path = "pool_peer.rs"]
mod pool_peer;
use pool_peer::Peer;

const DRIVE: &str = "https://www.googleapis.com/auth/drive.readonly";
const CALENDAR: &str = "https://www.googleapis.com/auth/calendar.readonly";
const BOUND: Duration = Duration::from_secs(10);

/// Answers every refresh with a new token and the scripted scope list.
struct Rotation(Option<Vec<String>>);

impl RefreshProvider for Rotation {
    fn refresh(
        &self,
        _account: &AccountKey,
        _current: &GrantRecord,
    ) -> impl Future<Output = Result<TokenRefresh, ProviderRefreshError>> + Send {
        future::ready(Ok(TokenRefresh {
            access_token: "synthetic-rotated-access".into(),
            refresh_token: None,
            scopes: self.0.clone(),
            token_type: "Bearer".into(),
            expires_at: u64::MAX,
        }))
    }
}

struct Quiet;

impl CredentialReleaseObserver for Quiet {
    fn on_release(&self, _: &AccountKey, _: &CredentialLease, _: &ReleasedCredentials) {}
}

/// Real custody, a real per-user HTTP backend attached to custody's fence, and
/// the peer behind it.
struct Rig {
    _root: tempfile::TempDir,
    service: AccountService<Rotation, Quiet>,
    backend: Arc<Backend>,
    peer: Arc<Peer>,
}

async fn rig(scopes: &[&str], refreshed: Option<&[&str]>) -> Rig {
    let (root, _config, store) = initialized();
    let mut record = grant("synthetic-seeded-access");
    record.scopes = scopes.iter().map(|scope| (*scope).to_owned()).collect();
    store.commit_grant(&alice(), &record).expect("seed a grant");
    let peer = Arc::new(Peer::default());
    let url = pool_peer::spawn(Arc::clone(&peer)).await;
    let backend = Arc::new(Backend::new(
        "drive",
        per_user_config(&url),
        &FailsafeConfig::default(),
        Duration::from_secs(60),
    ));
    backend.attach_retirements(store.retirements());
    let refreshed = refreshed.map(|scopes| scopes.iter().map(|s| (*s).to_owned()).collect());
    let service = AccountService::new(store, Rotation(refreshed), Quiet);
    Rig {
        _root: root,
        service,
        backend,
        peer,
    }
}

fn per_user_config(url: &str) -> BackendConfig {
    BackendConfig {
        enabled: true,
        transport: TransportConfig::Http {
            http_url: url.to_owned(),
            streamable_http: true,
            protocol_version: None,
        },
        identity_propagation: Some(IdentityPropagationConfig {
            strategy: PropagationStrategyKind::Vault,
            audience: "https://www.googleapis.com/drive/v3".into(),
            required: true,
            session_mode: SessionMode::PerUser,
            token_exchange_endpoint: None,
            token_exchange_scope: None,
        }),
        ..BackendConfig::default()
    }
}

impl Rig {
    fn store(&self) -> &PersonalAccountStore {
        self.service.store()
    }

    /// The binding the vault publishes for alice's current lease.
    fn binding(&self) -> String {
        let lease = self.service.resolve(&alice()).expect("alice is connected");
        cache_binding(&alice(), &lease).expect("binding")
    }

    fn has_slot(&self, binding: &str) -> bool {
        self.backend.has_slot_for_test(&key(binding))
    }
}

fn key(binding: &str) -> PoolKey {
    PoolKey::PerUser {
        binding: binding.to_owned(),
    }
}

/// One client request through the production dispatch entry.
async fn call(backend: Arc<Backend>, binding: String) -> crate::Result<()> {
    backend
        .request_with_headers(
            "tools/call",
            Some(json!({ "name": "read" })),
            &[],
            Some(&binding),
        )
        .await
        .map(drop)
}

async fn bounded<T>(what: &str, future: impl Future<Output = T>) -> T {
    tokio::time::timeout(BOUND, future)
        .await
        .unwrap_or_else(|_| panic!("{what} did not happen within {BOUND:?}"))
}

/// Yield until `ready` holds. A state wait, not a sleep: it ends the moment
/// the condition is observable, and a stall fails.
async fn until(what: &str, ready: impl Fn() -> bool) {
    bounded(what, async {
        while !ready() {
            tokio::task::yield_now().await;
        }
    })
    .await;
}

#[path = "pool_retirement_path_tests.rs"]
mod paths;
/// The fence reads a binding only through `grant_of_binding`, and a `None`
/// leaves a slot unfenced, so the decoder must round-trip what the encoder
/// writes, including a generation that contains the separator.
#[test]
fn grant_of_binding_round_trips_the_encoder() {
    // GIVEN: a lease whose grant generation holds the separator
    let lease = CredentialLease {
        account: alice(),
        generation: "a:b:c".into(),
        authorization_epoch: 7,
        scopes: vec![DRIVE.into()],
        descriptor_revision: "rev:1".into(),
        token_revision: 9,
        authorization_generation: 42,
    };
    let digest = alice().digest().expect("digest");
    // WHEN: it is encoded and decoded
    let binding = cache_binding(&alice(), &lease).expect("binding");
    // THEN: the account and the authorization generation come back exactly,
    // and a binding of any other shape is not mistaken for one
    assert_eq!(
        crate::personal_accounts::grant_of_binding(&binding),
        Some((digest.as_str(), 42))
    );
    assert_eq!(
        crate::personal_accounts::grant_of_binding("oidc:11:https://idp:1:a"),
        None
    );
}

#[path = "pool_retirement_race_tests.rs"]
mod race;

#[path = "pool_retirement_poison_tests.rs"]
mod poison;
