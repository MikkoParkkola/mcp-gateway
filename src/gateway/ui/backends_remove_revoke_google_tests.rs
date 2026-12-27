// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! One revoke at Google can cut off every grant of the project, so a Google
//! server is revoked only when it is the sole possible Google entry here.

use super::both;
use super::fixture::{GOOGLE, Rig, Server};
use crate::personal_accounts::AccountKey;
use crate::personal_accounts::revoke_fixture::{RevokeFixture, Seed, grant};

/// Remove `server`: its token file goes, Google hears nothing, and the answer
/// names the place where a person can end the access.
async fn assert_withheld(rig: &Rig, server: &Server) {
    let reply = rig.delete(server.name).await;
    reply.assert_removed();
    assert!(!server.token_path().exists(), "the token file stayed");
    assert!(server.provider.revoked().is_empty(), "Google was asked");
    let note = reply.note();
    assert!(note.contains("Google was not asked"), "{}", reply.body);
    assert!(
        note.contains("myaccount.google.com/connections"),
        "{}",
        reply.body
    );
}

#[tokio::test]
async fn a_google_server_is_not_revoked_while_another_google_server_is_configured() {
    let server = Server::google("g-one", "client-one").await;
    let other = Server::google("g-two", "client-two").await;
    server.sign_in();
    let rig = Rig::new(&[&server, &other]).await;
    assert_withheld(&rig, &server).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_google_server_is_not_revoked_while_a_google_account_is_connected() {
    const RESOURCE: &str = "https://mail.fixture.test/mcp";
    let server = Server::google("g-account", "client-one").await;
    server.sign_in();
    let alice = AccountKey {
        principal_authority: "https://idp.fixture.test".into(),
        principal_subject: "alice".into(),
        backend_id: "mail".into(),
        resource: RESOURCE.into(),
        oauth_issuer: GOOGLE.into(),
    };
    let held = [(alice, grant("alice"), Seed::Connected)];
    let accounts = RevokeFixture::start_google("workspace", RESOURCE, &held).await;
    let rig = Rig::with_accounts(&[&server], Some(accounts.handles())).await;
    assert_withheld(&rig, &server).await;
}

/// The other server was never reached, so its provider is not known.
#[tokio::test]
async fn a_google_server_is_not_revoked_while_another_servers_provider_is_unknown() {
    let server = Server::google("g-unknown", "client-one").await;
    let other = Server::new("g-unknown-other").await;
    server.sign_in();
    let rig = Rig::new(&[&server, &other]).await;
    assert_withheld(&rig, &server).await;
}

/// The other server's provider was read in this process, and is not Google.
#[tokio::test]
async fn the_only_google_server_is_revoked() {
    let server = Server::google("g-only", "client-one").await;
    let other = Server::new("g-only-other").await;
    server.sign_in();
    let rig = Rig::new(&[&server, &other]).await;
    let known = rig.backend(other.name).sign_in_client().await;
    assert!(known.is_ok(), "the other server's provider answers");
    rig.delete(server.name).await.assert_removed();
    assert!(!server.token_path().exists(), "the token file stayed");
    assert_eq!(server.provider.tokens(), both());
}
