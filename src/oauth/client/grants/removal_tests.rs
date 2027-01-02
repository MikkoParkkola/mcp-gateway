// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What ending a sign-in refuses to do. Nothing listens for HTTP here: a bare
//! socket stands where the provider would be, and no test may reach it.

use std::io::ErrorKind;
use std::net::TcpListener;
use std::path::PathBuf;

use crate::oauth::client::sign_in::SignInEnd;
use crate::oauth::client::token_server_fixture::client_with_metadata;
use crate::oauth::client::{OAuthClient, OAuthClientConfig};
use crate::oauth::{TokenInfo, TokenStorage};
use crate::personal_accounts::{GoogleElsewhere, ProviderOutcome};

/// The token endpoint the address rows compare with.
const TOKEN_ENDPOINT: &str = "https://auth.example.com/token";

struct Rig {
    client: OAuthClient,
    provider: TcpListener,
    dir: tempfile::TempDir,
}

#[path = "sealed_removal_tests.rs"]
mod sealed_removal_tests;

impl Rig {
    /// A client whose provider lists `revocation`, with `{at}` standing for
    /// the socket's address.
    fn listing(revocation: &str) -> Self {
        Self::over(revocation, |dir| {
            TokenStorage::new(dir).expect("a token folder")
        })
    }

    /// [`Self::listing`] over the storage `open` makes.
    fn over(revocation: &str, open: impl FnOnce(PathBuf) -> TokenStorage) -> Self {
        let provider = TcpListener::bind("127.0.0.1:0").expect("a free port");
        provider.set_nonblocking(true).expect("a socket to poll");
        let at = provider.local_addr().expect("an address").to_string();
        let dir = tempfile::tempdir().expect("a folder");
        let client = client_with_metadata(
            open(dir.path().to_path_buf()),
            "refusals",
            "https://mcp.example.com/mcp",
            OAuthClientConfig {
                client_id: Some("gateway".to_owned()),
                ..OAuthClientConfig::default()
            },
            serde_json::json!({
                "issuer": format!("http://{at}"),
                "authorization_endpoint": format!("http://{at}/authorize"),
                "token_endpoint": format!("http://{at}/token"),
                "revocation_endpoint": revocation.replace("{at}", &at),
                "code_challenge_methods_supported": ["S256"],
            }),
        );
        Self {
            client,
            provider,
            dir,
        }
    }

    /// The provider that would take a revoke at its token endpoint's origin.
    fn new() -> Self {
        Self::listing("http://{at}/revoke")
    }

    /// Store a sign-in and return the key it is under.
    fn signed_in(&self) -> String {
        let key = self.client.credential_key().expect("a known issuer");
        let storage = &self.client.storage;
        storage
            .save(&key, &self.client.resource_url, &token("stored"))
            .expect("the token is saved");
        key
    }

    /// The access token stored under `key`.
    fn stored(&self, key: &str) -> Option<String> {
        let found = self.client.storage.load(key, &self.client.resource_url);
        found.map(|token| token.access_token)
    }

    fn assert_not_contacted(&self) {
        let seen = self.provider.accept().map(|(_, from)| from);
        let error = seen.expect_err("the provider was contacted");
        assert_eq!(error.kind(), ErrorKind::WouldBlock, "{error}");
    }
}

fn token(access: &str) -> TokenInfo {
    TokenInfo::from_response(access.to_owned(), None, None, Some(3600), None)
}

/// The provider may treat both sign-ins as one grant, so ending the new one
/// could end the one in use.
#[tokio::test]
async fn an_unsaved_sign_in_is_not_ended_while_another_one_is_stored() {
    let rig = Rig::new();
    let key = rig.signed_in();
    let ended = rig
        .client
        .end_unsaved(token("fresh"), GoogleElsewhere::None)
        .await;
    assert_eq!(ended, None);
    rig.assert_not_contacted();
    assert_eq!(rig.stored(&key).as_deref(), Some("stored"));
}

#[tokio::test]
async fn a_sign_in_whose_provider_is_unknown_is_reported_as_not_found() {
    let mut rig = Rig::new();
    let key = rig.signed_in();
    rig.client.auth_metadata = None;
    let ended = rig.client.end_sign_in(GoogleElsewhere::None).await;
    assert_eq!(ended, Some(SignInEnd::NotFound));
    rig.assert_not_contacted();
    assert_eq!(rig.stored(&key).as_deref(), Some("stored"));
}

#[tokio::test]
async fn no_revoke_is_sent_without_the_providers_metadata() {
    let mut rig = Rig::new();
    rig.client.auth_metadata = None;
    let ended = rig
        .client
        .end_at_provider("key", token("fresh"), GoogleElsewhere::None)
        .await;
    assert_eq!(ended, ProviderOutcome::Unsupported);
    rig.assert_not_contacted();
}

#[tokio::test]
async fn an_empty_token_leaves_nothing_to_revoke() {
    let rig = Rig::new();
    let ended = rig
        .client
        .end_at_provider("key", token(""), GoogleElsewhere::None)
        .await;
    assert_eq!(ended, ProviderOutcome::NotApplicable);
    rig.assert_not_contacted();
}

/// A document that changes only this address would collect the refresh token and
/// the secret when the user removes the server. The first name exists nowhere,
/// so an attempt there reads as `Failed`; the second is the socket's own.
#[tokio::test]
async fn removal_sends_nothing_to_a_revocation_address_elsewhere() {
    for listed in ["https://revoke.invalid/revoke", "https://{at}/revoke"] {
        let rig = Rig::listing(listed);
        let key = rig.signed_in();
        let ended = rig.client.end_sign_in(GoogleElsewhere::None).await;
        let only_here = SignInEnd::Deleted(ProviderOutcome::Unsupported);
        assert_eq!(ended, Some(only_here), "{listed}");
        rig.assert_not_contacted();
        assert_eq!(rig.stored(&key), None, "{listed}: still saved");
    }
}

#[test]
fn a_revocation_address_away_from_the_token_host_gets_no_client() {
    let rig = Rig::new();
    for elsewhere in [
        "https://revoke.example.net/revoke",
        "https://auth.example.com:8443/revoke",
        "http://127.0.0.1:9/revoke",
    ] {
        let client = rig.client.revocation_client(elsewhere, TOKEN_ENDPOINT);
        assert!(client.is_err(), "{elsewhere}");
    }
    let beside = "https://auth.example.com/revoke";
    assert!(rig.client.revocation_client(beside, TOKEN_ENDPOINT).is_ok());
}

/// The last one is on the machine itself, where the socket would see it.
#[tokio::test]
async fn a_revocation_address_on_a_private_number_gets_no_token() {
    for listed in ["https://10.0.0.8/revoke", "https://{at}/revoke"] {
        let rig = Rig::listing(listed);
        let ended = rig
            .client
            .end_unsaved(token("fresh"), GoogleElsewhere::None)
            .await;
        assert_eq!(ended, Some(ProviderOutcome::Unsupported), "{listed}");
        rig.assert_not_contacted();
    }
}
