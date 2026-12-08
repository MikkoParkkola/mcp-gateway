// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A provider reply that lands after the grant was replaced by one carrying
//! identical version fields must not touch the replacement: both refresh
//! compare-and-swaps include the authorization generation.

use std::sync::Arc;

use super::*;

/// Hold alice's refresh at the provider, revoke and re-commit the SAME record
/// meanwhile, then let the provider answer `reply`. Returns the refresh
/// outcome and what custody holds for alice afterwards.
async fn replaced_mid_refresh(
    reply: Result<TokenRefresh, ProviderRefreshError>,
) -> (Result<CredentialLease, AccountServiceError>, AccountLookup) {
    let record = grant();
    let (_tmp, store) = seed(&[(&alice(), record.clone())]);
    let provider = ScriptedProvider::new();
    let (_calls, entered, release) = provider.hold(&alice(), reply);
    let (observer, _released) = counting_observer();
    let service = Arc::new(AccountService::new(store, provider, observer));
    let held = {
        let service = Arc::clone(&service);
        tokio::spawn(async move { service.refresh_if_expired(&alice()).await })
    };
    reached(entered, "provider entered").await.expect("entered");
    // The replacement: same generation string, revision, epoch, descriptor.
    service.store().revoke(&alice()).expect("revoke");
    service
        .store()
        .commit_grant(&alice(), &record)
        .expect("re-commit");
    release.send(()).expect("provider still held");
    let outcome = reached(async { held.await.expect("join") }, "refresh join").await;
    let now = service.store().lookup(&alice()).expect("lookup");
    (outcome, now)
}

#[test]
fn late_refresh_reply_does_not_overwrite_replacement_grant() {
    block_on(async {
        // GIVEN/WHEN: the grant is replaced while its refresh is at the provider
        let reply = Ok(rotation(
            "synthetic-alice-access-late-private-material-77f1",
            Some(grant().scopes.clone()),
        ));
        let (outcome, now) = replaced_mid_refresh(reply).await;
        // THEN: the late rotation is refused and the replacement is untouched
        assert!(outcome.is_err());
        assert_eq!(now, AccountLookup::Connected(grant()));
    });
}

#[test]
fn late_invalid_grant_does_not_fence_replacement_grant() {
    block_on(async {
        // GIVEN/WHEN: the replaced grant's old refresh is rejected late
        let (outcome, now) = replaced_mid_refresh(Err(ProviderRefreshError::InvalidGrant)).await;
        // THEN: the replacement stays connected
        assert!(outcome.is_err());
        assert_eq!(now, AccountLookup::Connected(grant()));
    });
}
