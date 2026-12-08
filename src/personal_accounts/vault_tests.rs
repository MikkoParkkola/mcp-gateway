// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Custody outcomes keep their type through `VaultStrategy::prepare`: only "no
//! grant" and "reconnect required" may become a connect offer later; every
//! other custody refusal stays a plain refusal.

use super::*;
use crate::personal_accounts::AccountError;
use crate::personal_accounts::service::AccountServiceError;

const RESOURCE: &str = "https://www.googleapis.com/drive/v3";

/// Custody whose two operations fail with scripted errors.
struct Scripted {
    refresh: Option<CustodyError>,
    release: CustodyError,
}

#[async_trait::async_trait]
impl AccountCustody for Scripted {
    async fn refresh_if_expired(
        &self,
        account: &AccountKey,
    ) -> Result<CredentialLease, CustodyError> {
        match &self.refresh {
            Some(error) => Err(error.clone()),
            None => Ok(CredentialLease {
                account: account.clone(),
                generation: "g1".into(),
                authorization_epoch: 1,
                scopes: vec![],
                descriptor_revision: "d1".into(),
                token_revision: 1,
                authorization_generation: 1,
            }),
        }
    }

    async fn release(&self, _lease: &CredentialLease) -> Result<ReleasedCredentials, CustodyError> {
        Err(self.release.clone())
    }
}

fn identity() -> VerifiedIdentity {
    VerifiedIdentity {
        subject: "alice-subject-8f21".into(),
        email: "alice@example.com".into(),
        name: None,
        groups: vec![],
        issuer: "https://identity.example".into(),
    }
}

fn strategy(refresh: Option<CustodyError>, release: CustodyError) -> VaultStrategy {
    let descriptor = AccountDescriptor {
        descriptor_id: "google-workspace-personal".into(),
        provider: "google".into(),
        resource: RESOURCE.into(),
        issuer: "https://accounts.google.com".into(),
    };
    VaultStrategy::new(Arc::new(Scripted { refresh, release }), descriptor)
}

fn account(error: AccountServiceError) -> CustodyError {
    CustodyError::Account(error)
}

async fn prepare_error(refresh: Option<CustodyError>, release: CustodyError) -> PropagationError {
    let backend = BackendDescriptor {
        id: "google-workspace-personal".into(),
        audience: RESOURCE.into(),
        ..BackendDescriptor::default()
    };
    match strategy(refresh, release)
        .prepare(&identity(), &backend)
        .await
    {
        Ok(_) => panic!("scripted custody never releases a credential"),
        Err(error) => error,
    }
}

#[track_caller]
fn assert_connect(error: &PropagationError, expected: ConnectKind) {
    match error {
        PropagationError::ConnectRequired(kind, _) => assert_eq!(*kind, expected),
        other => panic!("expected ConnectRequired({expected:?}), got {other:?}"),
    }
}

#[tokio::test]
async fn prepare_no_grant_surfaces_first_connect() {
    // GIVEN custody that finds no grant WHEN prepare runs THEN it asks for a connect.
    let error = prepare_error(
        Some(account(AccountServiceError::ConnectOffer)),
        CustodyError::Busy,
    )
    .await;
    assert_connect(&error, ConnectKind::FirstConnect);
    assert!(
        error
            .to_string()
            .starts_with("identity propagation refused (fail-closed): ")
    );
}

#[tokio::test]
async fn prepare_reconnect_required_surfaces_reconnect() {
    let refresh = prepare_error(
        Some(account(AccountServiceError::ReconnectRequired)),
        CustodyError::Busy,
    )
    .await;
    assert_connect(&refresh, ConnectKind::Reconnect);
    // The same outcome at the release recheck is the same typed answer.
    let release = prepare_error(None, account(AccountServiceError::ReconnectRequired)).await;
    assert_connect(&release, ConnectKind::Reconnect);
}

#[tokio::test]
async fn prepare_other_custody_refusals_stay_plain() {
    let plain = [
        account(AccountServiceError::Revoked),
        account(AccountServiceError::ScopeBroadeningRefused),
        account(AccountServiceError::LeaseRetired),
        account(AccountServiceError::Store(AccountError::StorageUnavailable)),
        account(AccountServiceError::ProviderUnavailable),
        CustodyError::Busy,
    ];
    for error in plain {
        let at_refresh = prepare_error(Some(error.clone()), CustodyError::Busy).await;
        assert!(
            matches!(at_refresh, PropagationError::Refuse(_)),
            "{error:?}: {at_refresh:?}"
        );
        let at_release = prepare_error(None, error.clone()).await;
        assert!(
            matches!(at_release, PropagationError::Refuse(_)),
            "{error:?}: {at_release:?}"
        );
    }
}
