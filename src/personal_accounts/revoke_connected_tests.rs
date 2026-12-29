// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! #2327: the account connections page reports a grant as connected only when
//! a dispatch would serve it. A grant stored under another descriptor revision
//! is refused at dispatch (#2249), so the page must not list it as connected.
//! Also what a disconnect of a connected account reports when the gateway stops.

use super::revoke_fixture::{ISSUER, RevocationEndpoint, RevokeFixture, Seed, grant};
use super::{AccountKey, ProviderFamily, ProviderOutcome};

const ACCOUNT: &str = "work";
const RESOURCE: &str = "https://api.fixture.test/";

/// The key of the connected account, and the gateway part that holds it.
async fn connected_account() -> (AccountKey, RevokeFixture) {
    let key = AccountKey {
        principal_authority: "openwebui-adapter:20:fixture-installation".into(),
        principal_subject: "alice".into(),
        backend_id: ACCOUNT.into(),
        resource: RESOURCE.into(),
        oauth_issuer: ISSUER.into(),
    };
    let fixture = RevokeFixture::start(
        ACCOUNT,
        RESOURCE,
        &[(key.clone(), grant("alice"), Seed::Connected)],
        RevocationEndpoint::Configured,
    )
    .await;
    (key, fixture)
}

/// A gateway that stops between ending the grant here and asking the provider
/// has nothing left to ask with: the answer says the provider call failed.
#[tokio::test(flavor = "multi_thread")]
async fn a_disconnect_that_meets_a_stop_reports_the_provider_call_as_failed() {
    let (key, fixture) = connected_account().await;
    let revocation = fixture.handles().revocation;
    let held = revocation
        .invalidate(&key, ProviderFamily::Other)
        .await
        .expect("the store answers");
    assert!(held.is_some(), "premise: the grant held tokens");
    fixture.close().await;

    let outcome = revocation.revoke_at_provider(ACCOUNT, held).await;

    assert_eq!(outcome, ProviderOutcome::Failed);
    assert!(fixture.received().is_empty(), "the provider was asked");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_grant_from_another_descriptor_revision_is_not_connected() {
    let (key, fixture) = connected_account().await;
    let revocation = fixture.handles().revocation;

    assert!(
        revocation
            .connected(&key, &grant("alice").descriptor_revision)
            .await
            .expect("the store answers"),
        "positive control: the grant's own revision is connected"
    );
    assert!(
        !revocation
            .connected(&key, &"f".repeat(64))
            .await
            .expect("the store answers"),
        "a grant from another descriptor revision must not read as connected"
    );
}
