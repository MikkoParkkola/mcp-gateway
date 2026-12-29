// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `mcp-gateway remove` ends a server's sign-in as the dashboard does.

use std::path::PathBuf;
use std::process::ExitCode;

use super::both;
use super::fixture::{Answer, Server, approve, opening};
use crate::backend::Backend;
use crate::commands::config_write::RewriteMode;
use crate::commands::confirm::Consent;
use crate::config_persistence::CommentLoss;

/// A gateway.yaml of its own, holding `server` and, given an issuer, an
/// account whose provider that is.
fn config_of(server: &Server, account_issuer: Option<&str>) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().expect("a directory");
    let path = dir.path().join("gateway.yaml");
    let accounts = account_issuer.map_or_else(String::new, |issuer| accounts(dir.path(), issuer));
    let text = format!("{accounts}backends:\n{}", server.yaml());
    crate::gateway::test_helpers::write_owner_only(&path, text).expect("write config");
    (dir, path)
}

/// Run `remove`; the one place these rows call the command.
async fn remove(server: &Server, path: &std::path::Path, mode: RewriteMode) {
    let code = crate::commands::run_remove_command(
        server.name,
        path,
        CommentLoss::Refuse,
        Consent::Given,
        mode,
    )
    .await;
    assert_eq!(code, ExitCode::SUCCESS, "remove should succeed");
    let left = std::fs::read_to_string(path).expect("config reads");
    let named = left.contains(server.name);
    assert_eq!(named, mode == RewriteMode::DryRun, "{left}");
}

/// An accounts block with one managed provider under `issuer`, its directories
/// and what it encrypts with in `dir`: a config that lacks them is not written.
fn accounts(dir: &std::path::Path, issuer: &str) -> String {
    use base64::Engine as _;
    let env = dir.join("rows.env");
    let filler = base64::engine::general_purpose::STANDARD.encode([7_u8; 32]);
    let line = format!("REMOVE_ROWS_ACCOUNTS_KEY={filler}\n");
    crate::gateway::test_helpers::write_owner_only(&env, line).expect("write the env file");
    let (store, authority) = (dir.join("store"), dir.join("authority"));
    let (env, store, authority) = (env.display(), store.display(), authority.display());
    format!(
        "env_files:\n  - {env}\naccounts:\n  enabled: true\n  deployment: single_process\n  \
         instance_id: gateway-a\n  store_dir: {store}\n  authority_dir: {authority}\n  \
         current_key_id: current\n  keys:\n    current: env:REMOVE_ROWS_ACCOUNTS_KEY\n  \
         descriptors:\n    work:\n      mode: personal_managed\n      provider: work\n      \
         issuer: \"{issuer}\"\n      resource: \"https://mail.fixture.test/\"\n      \
         authorization_endpoint: \"{issuer}/authorize\"\n      token_endpoint: \"{issuer}/token\"\n      \
         client_id: \"work-client\"\n      client_secret_ref: \"env:REMOVE_ROWS_SECRET\"\n      \
         redirect_uri: \"https://chat.fixture.test/accounts/v1/callback\"\n      \
         scopes: [\"mail.read\"]\n      send_resource_parameter: false\n"
    )
}

#[tokio::test]
async fn remove_deletes_the_token_and_revokes() {
    let server = Server::new("cli-revokes").await;
    server.sign_in();
    let (_dir, path) = config_of(&server, None);
    remove(&server, &path, RewriteMode::Apply).await;
    assert!(!server.token_path().exists(), "the token file stayed");
    assert_eq!(server.provider.tokens(), both());
}

/// The gateway's own sign-in is open in a browser while the command runs:
/// two stores on one directory, as two processes have.
#[tokio::test]
async fn a_sign_in_open_in_another_process_saves_nothing_after_remove() {
    let server = Server::new("cli-open").await;
    server.sign_in();
    let (_dir, path) = config_of(&server, None);
    let (client, mut links) = opening(server.client());
    let login = tokio::spawn(async move {
        let cancel = tokio_util::sync::CancellationToken::new();
        client.authorize_until(&cancel, None).await
    });
    let link = links.recv().await.expect("a link opens");
    remove(&server, &path, RewriteMode::Apply).await;
    approve(&link, &server.provider.base).await;
    let ended = login.await.expect("the sign-in ends");
    assert!(server.stored().is_none(), "the late sign-in was saved");
    assert!(ended.is_err(), "the late sign-in reported success");
}

#[tokio::test]
async fn remove_withholds_a_google_revoke_while_an_account_provider_may_be_google() {
    let server = Server::google("cli-google-held", "client-one").await;
    server.sign_in();
    Backend::install_named_client_for_test(server.name, server.client());
    let (_dir, path) = config_of(&server, Some("https://accounts.google.com"));
    remove(&server, &path, RewriteMode::Apply).await;
    assert!(!server.token_path().exists(), "the token file stayed");
    assert!(server.provider.revoked().is_empty(), "Google was asked");
}

#[tokio::test]
async fn remove_revokes_when_every_account_provider_is_known_not_google() {
    let server = Server::google("cli-google-only", "client-one").await;
    server.sign_in();
    Backend::install_named_client_for_test(server.name, server.client());
    let (_dir, path) = config_of(&server, Some("https://login.fixture.test"));
    remove(&server, &path, RewriteMode::Apply).await;
    assert!(!server.token_path().exists(), "the token file stayed");
    assert_eq!(server.provider.tokens(), both());
}

/// The command prints the same sentence the dashboard's answer carries; the
/// log line beside it is what a row can read.
#[test]
fn remove_says_when_the_token_could_not_be_found() {
    let ((), log) = super::logged(async {
        let mut server = Server::new("cli-not-found").await;
        // A port nobody listens on: bound, read, and closed again.
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        server.provider.base = format!("http://{}", closed.local_addr().unwrap());
        drop(closed);
        server.sign_in();
        let (_dir, path) = config_of(&server, None);
        remove(&server, &path, RewriteMode::Apply).await;
        assert!(server.token_path().exists());
    });
    assert!(log.contains("saved sign-in could not be found"), "{log}");
}

/// Guard: a preview touches neither the file nor the provider.
#[tokio::test]
async fn a_dry_run_keeps_the_token() {
    let server = Server::new("cli-dry").await;
    server.sign_in();
    server.provider.answer(Answer::Ok);
    let (_dir, path) = config_of(&server, None);
    remove(&server, &path, RewriteMode::DryRun).await;
    assert!(server.stored().is_some());
    assert!(server.provider.revoked().is_empty());
}
