// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Removing a server ends its sign-in: the token file is deleted and the
//! provider is asked to end the access, refresh token first. Every row goes
//! through `DELETE /ui/api/backends/{name}`.

use std::sync::Arc;
use std::time::Duration;

#[path = "backends_remove_revoke_cli_tests.rs"]
mod cli_tests;
#[path = "backends_remove_revoke_fixture.rs"]
mod fixture;
#[path = "backends_remove_revoke_google_tests.rs"]
mod google_tests;
#[path = "backends_remove_revoke_signin_tests.rs"]
mod signin_tests;

use crate::gateway::test_helpers::write_owner_only;
use crate::oauth::TokenStorage;
use crate::personal_accounts::{GoogleElsewhere, ProviderOutcome};
use fixture::{ACCESS, Answer, CLIENT, REFRESH, Rig, Server, opening, store};

/// What the answer says when the token file could not be deleted or found.
const STILL_HERE: &str = "The token is still on the gateway's machine";

fn both() -> Vec<String> {
    vec![REFRESH.to_owned(), ACCESS.to_owned()]
}

/// `row` on a runtime of its own, with everything it logs.
fn logged<T>(row: impl std::future::Future<Output = T>) -> (T, String) {
    crate::test_log_capture::capture_at(tracing::Level::INFO, || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime")
            .block_on(row)
    })
}

#[tokio::test]
async fn removing_a_server_deletes_its_token_file() {
    let server = Server::new("rm-deletes").await;
    server.sign_in();
    let rig = Rig::new(&[&server]).await;
    let reply = rig.delete(server.name).await;
    reply.assert_removed();
    assert!(!rig.configured(server.name));
    assert!(!server.token_path().exists(), "the token file stayed");
}

#[tokio::test]
async fn removing_a_server_revokes_refresh_then_access() {
    let server = Server::new("rm-revokes").await;
    server.sign_in();
    let rig = Rig::new(&[&server]).await;
    let reply = rig.delete(server.name).await;
    reply.assert_removed();
    assert_eq!(server.provider.tokens(), both());
    let forms = server.provider.revoked();
    assert_eq!(forms[0]["token_type_hint"], "refresh_token");
    assert_eq!(forms[1]["token_type_hint"], "access_token");
    assert_eq!(forms[0]["client_id"], CLIENT);
    assert!(!forms[0].contains_key("grant_type") && !forms[0].contains_key("resource"));
    assert!(
        reply.note().contains("access at the provider has ended"),
        "{}",
        reply.body
    );
    assert!(!reply.note().contains("still open"), "{}", reply.body);
}

#[tokio::test]
async fn a_failed_revoke_still_removes_the_token() {
    let server = Server::new("rm-refused").await;
    server.sign_in();
    server.provider.answer(Answer::Refuse);
    let rig = Rig::new(&[&server]).await;
    let reply = rig.delete(server.name).await;
    reply.assert_removed();
    assert_eq!(server.provider.tokens(), both(), "both tokens are tried");
    assert!(!server.token_path().exists(), "the token file stayed");
    assert!(reply.note().contains("did not confirm"), "{}", reply.body);
}

#[test]
fn a_server_without_revocation_is_removed_and_logged() {
    let ((), log) = logged(async {
        let server = Server::new("rm-unsupported").await;
        server.sign_in();
        server.provider.advertise(None);
        let rig = Rig::new(&[&server]).await;
        rig.delete(server.name).await.assert_removed();
        assert!(!server.token_path().exists(), "the token file stayed");
        assert!(server.provider.revoked().is_empty());
    });
    assert!(log.contains("no revocation endpoint"), "{log}");
}

#[tokio::test]
async fn a_revoke_redirect_is_not_followed() {
    let server = Server::new("rm-redirect").await;
    server.sign_in();
    server.provider.answer(Answer::Redirect);
    let rig = Rig::new(&[&server]).await;
    let reply = rig.delete(server.name).await;
    reply.assert_removed();
    assert_eq!(server.provider.tokens(), both());
    assert_eq!(server.provider.redirected(), 0, "the redirect was followed");
    assert!(reply.note().contains("did not confirm"), "{}", reply.body);
}

/// Wait for revocation request `n`; an answer that comes first is a failure.
async fn revoke_before_answer(
    server: &Server,
    n: usize,
    removal: &mut tokio::task::JoinHandle<fixture::Reply>,
) {
    tokio::select! {
        biased;
        () = server.provider.saw_revokes(n) => {}
        reply = removal => panic!("answered before revocation request {n}: {reply:?}"),
    }
}

/// Each request gives up 10 s after it was sent, so two steps of 10 s end
/// the removal, and the second token is still tried after the first timeout.
#[tokio::test]
async fn a_revoke_that_never_answers_does_not_block_removal() {
    let server = Server::new("rm-never").await;
    server.sign_in();
    server.provider.answer(Answer::Never);
    let rig = Rig::new(&[&server]).await;
    let mut removal = tokio::spawn(rig.delete(server.name));
    for n in [1, 2] {
        revoke_before_answer(&server, n, &mut removal).await;
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(10)).await;
        tokio::time::resume();
    }
    let reply = removal.await.expect("the removal answers");
    reply.assert_removed();
    assert_eq!(server.provider.tokens(), both());
    assert!(!server.token_path().exists());
}

/// The provider double is a private host; its revocation endpoint shares the
/// token endpoint's host, which already receives the refresh token.
#[tokio::test]
async fn a_private_revocation_host_that_is_the_token_host_is_used() {
    let server = Server::new("rm-same-host").await;
    server.sign_in();
    let rig = Rig::new(&[&server]).await;
    rig.delete(server.name).await.assert_removed();
    assert_eq!(server.provider.tokens(), both());
}

#[test]
fn a_private_revocation_host_that_is_not_the_token_host_is_skipped_and_logged() {
    let ((), log) = logged(async {
        let server = Server::new("rm-other-host").await;
        server.sign_in();
        let elsewhere = server.provider.base.replace("127.0.0.1", "localhost");
        server
            .provider
            .advertise(Some(&format!("{elsewhere}/revoke")));
        let rig = Rig::new(&[&server]).await;
        rig.delete(server.name).await.assert_removed();
        assert!(!server.token_path().exists(), "the token file stayed");
        assert!(server.provider.revoked().is_empty(), "a token was sent");
    });
    assert!(log.contains("revocation skipped"), "{log}");
}

/// Another port on the token endpoint's private host is another service.
#[tokio::test]
async fn a_revocation_address_on_another_port_of_the_token_host_gets_no_token() {
    let server = Server::new("rm-other-port").await;
    let other = Server::new("rm-other-port-service").await;
    server.sign_in();
    let listed = format!("{}/revoke", other.provider.base);
    server.provider.advertise(Some(&listed));
    let rig = Rig::new(&[&server]).await;
    let reply = rig.delete(server.name).await;
    reply.assert_removed();
    assert!(!server.token_path().exists(), "the token file stayed");
    assert!(other.provider.revoked().is_empty(), "a token was sent");
    assert!(server.provider.revoked().is_empty(), "a token was sent");
    assert!(reply.note().contains("was not asked"), "{}", reply.body);
}

/// The provider double listens on the listed address, so a token sent there
/// in the clear would be seen.
#[tokio::test]
async fn a_plain_http_revocation_address_beside_an_https_token_address_gets_no_token() {
    let server = Server::new("rm-plain-http").await;
    let base = &server.provider.base;
    let secure = base.replace("http://", "https://");
    let client = crate::oauth::client::token_server_fixture::client_with_metadata(
        store(),
        server.name,
        &server.resource(),
        crate::oauth::OAuthClientConfig {
            client_id: Some(CLIENT.to_owned()),
            ..Default::default()
        },
        serde_json::json!({
            "issuer": base,
            "authorization_endpoint": format!("{secure}/authorize"),
            "token_endpoint": format!("{secure}/token"),
            "revocation_endpoint": format!("{base}/revoke"),
        }),
    );
    let token = crate::oauth::TokenInfo::from_response(
        ACCESS.to_owned(),
        Some("Bearer".to_owned()),
        Some(REFRESH.to_owned()),
        Some(3600),
        None,
    );
    let ended = client.end_unsaved(token, GoogleElsewhere::None).await;
    assert!(server.provider.revoked().is_empty(), "a token was sent");
    assert_eq!(ended, Some(ProviderOutcome::Unsupported));
}

/// The credential is held elsewhere until the browser is gone, so the drop
/// lands after the config write and before the delete.
///
/// On the real clock: the deletion first asks the provider who it is, over
/// HTTP and for at most 10 s, which a paused clock would skip.
#[test]
fn a_request_dropped_after_the_config_write_still_deletes_the_token_file() {
    let (deleted, log) = logged(async {
        let server = Server::new("rm-dropped").await;
        server.sign_in();
        let rig = Rig::new(&[&server]).await;
        let held = server.hold_lock().await;
        let removal = tokio::spawn(rig.delete(server.name));
        let gone = crate::test_wait::HANG_BOUND;
        tokio::time::timeout(gone, async {
            while rig.configured(server.name) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the config write lands");
        removal.abort();
        let _ = removal.await;
        drop(held);
        tokio::time::timeout(gone, async {
            while server.token_path().exists() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
    });
    let reached = |line: &str| log.contains(line);
    let stage = match (
        reached("Initializing OAuth client"),
        reached("OAuth client initialized"),
    ) {
        (false, _) => "the deletion never started",
        (true, false) => "the provider did not say who it is",
        (true, true) => "the deletion waited for the lock, or failed",
    };
    assert!(
        deleted.is_ok(),
        "the token file stayed: {stage}. Log:\n{log}"
    );
}

#[test]
fn no_token_in_logs_or_answer() {
    const SECRET: &str = "client-secret-41f0";
    for (case, answer) in [
        ("tokens revoked", Answer::Ok),
        ("revocation refused", Answer::Refuse),
    ] {
        let (reply, log) = logged(async {
            let server = Server::new("rm-secrecy").await.with_secret(SECRET);
            server.sign_in();
            server.provider.answer(answer);
            let rig = Rig::new(&[&server]).await;
            let reply = rig.delete(server.name).await;
            assert!(reply.status.is_success(), "{case}: {}", reply.status);
            assert!(server.provider.tokens() == both(), "{case}: not both sent");
            reply
        });
        // The messages name what leaked and never show it.
        for (what, value) in [
            ("the refresh token", REFRESH),
            ("the access token", ACCESS),
            ("the client secret", SECRET),
            ("the provider's error text", "body-never-logged"),
        ] {
            assert!(!log.contains(value), "{case}: {what} is in the log");
            assert!(!reply.body.contains(value), "{case}: {what} is in the page");
        }
    }
}

/// Discovery fails, so the file's name cannot be worked out.
#[tokio::test]
async fn removal_says_when_the_token_could_not_be_found() {
    let mut server = Server::new("rm-not-found").await;
    // A port nobody listens on: bound, read, and closed again.
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    server.provider.base = format!("http://{}", closed.local_addr().unwrap());
    drop(closed);
    server.sign_in();
    let kept = server.token_path();
    let rig = Rig::new(&[&server]).await;
    let reply = rig.delete(server.name).await;
    reply.assert_removed();
    assert!(kept.exists());
    assert!(
        reply.note().contains("could not be found") && reply.note().contains(STILL_HERE),
        "{}",
        reply.body
    );
}

/// The same, for a server whose client id has its sign-in server on record:
/// the file is found through that record, which itself stays.
#[tokio::test]
async fn removal_finds_the_token_through_the_recorded_sign_in_server() {
    let mut server = Server::new("rm-recorded").await;
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    server.provider.base = format!("http://{}", closed.local_addr().unwrap());
    drop(closed);
    server.sign_in();
    let record = store().issuer_path(server.name, &server.resource(), CLIENT);
    let issuer = server.provider.base.clone();
    write_owner_only(&record, serde_json::to_vec(&issuer).unwrap()).unwrap();
    let rig = Rig::new(&[&server]).await;
    let reply = rig.delete(server.name).await;
    reply.assert_removed();
    assert!(!server.token_path().exists(), "the token is still there");
    assert!(record.exists(), "the record is gone");
    assert!(reply.note().contains("provider was not asked"));
}

/// Delete `server` while its record is refused. The token stays, and the
/// reply points at the record.
async fn delete_with_refused_record(server: &Server, record: &std::path::Path) {
    let rig = Rig::new(&[server]).await;
    let reply = rig.delete(server.name).await;
    reply.assert_removed();
    assert!(
        server.token_path().exists(),
        "premise: no token was deleted"
    );
    let file = record.file_name().unwrap().to_str().unwrap();
    for part in [file, "cannot be used", STILL_HERE] {
        assert!(reply.note().contains(part), "{part:?} is missing");
    }
}

/// Half a record counts as neither a good one nor none.
#[test]
fn removal_names_a_damaged_record() {
    let ((), log) = logged(async {
        let server = Server::new("rm-half").await;
        server.sign_in();
        let record = store().issuer_path(server.name, &server.resource(), CLIENT);
        write_owner_only(&record, "{").unwrap();
        let unread = TokenStorage::load_record(&record).unwrap_err().kind();
        assert_ne!(
            unread,
            std::io::ErrorKind::PermissionDenied,
            "premise: only the content is wrong"
        );
        delete_with_refused_record(&server, &record).await;
    });
    assert!(log.contains("damaged"), "refused for another reason");
}

/// The right content does not help when group members may edit the file.
#[cfg(unix)]
#[test]
fn removal_names_a_record_others_can_change() {
    use std::os::unix::fs::PermissionsExt as _;

    let ((), log) = logged(async {
        let server = Server::new("rm-loose").await;
        server.sign_in();
        let record = store().issuer_path(server.name, &server.resource(), CLIENT);
        let issuer = serde_json::to_vec(&server.provider.base).unwrap();
        std::fs::write(&record, issuer).unwrap();
        let loose = std::fs::Permissions::from_mode(0o664);
        std::fs::set_permissions(&record, loose).unwrap();
        delete_with_refused_record(&server, &record).await;
    });
    assert!(log.contains("others could"), "refused for another reason");
}

#[tokio::test]
async fn removing_a_disabled_server_deletes_and_revokes() {
    let server = Server::new("rm-disabled").await.disabled();
    server.sign_in();
    let rig = Rig::new(&[&server]).await;
    rig.delete(server.name).await.assert_removed();
    assert!(!server.token_path().exists(), "the token file stayed");
    assert_eq!(server.provider.tokens(), both());
}

/// Hardened, the gateway may not ask a provider at a private address who it
/// is, so the token file cannot be named: the person is told.
#[tokio::test]
async fn removing_a_disabled_private_server_under_hardened_says_the_token_was_not_found() {
    let server = Server::new("rm-disabled-hardened").await.disabled();
    server.sign_in();
    let kept = server.token_path();
    let rig = Rig::new(&[&server]).await;
    rig.state.live_config.edit(|config| {
        config.security.posture = crate::security::SecurityPosture::Hardened;
    });
    let reply = rig.delete(server.name).await;
    assert_eq!(reply.status, axum::http::StatusCode::OK, "{}", reply.body);
    assert!(kept.exists());
    assert!(server.provider.revoked().is_empty(), "a token was sent");
    assert!(
        reply.note().contains("could not be found") && reply.note().contains(STILL_HERE),
        "{}",
        reply.body
    );
}

#[tokio::test]
async fn the_revoke_carries_the_configured_client_secret() {
    let server = Server::new("rm-secret").await.with_secret("s3-configured");
    server.sign_in();
    let rig = Rig::new(&[&server]).await;
    rig.delete(server.name).await.assert_removed();
    let forms = server.provider.revoked();
    assert_eq!(forms.len(), 2, "both tokens are sent");
    for form in forms {
        assert_eq!(form["client_id"], CLIENT);
        assert_eq!(form["client_secret"], "s3-configured");
    }
}

#[tokio::test]
async fn the_revoke_of_a_registered_client_sends_its_stored_id_and_no_secret() {
    let server = Server::new("rm-registered").await.registered_client();
    server.sign_in();
    store()
        .save_client_id(&server.key(), &server.resource(), "registered-77")
        .expect("the id saves");
    let rig = Rig::new(&[&server]).await;
    rig.delete(server.name).await.assert_removed();
    let forms = server.provider.revoked();
    assert_eq!(forms.len(), 2, "both tokens are sent");
    for form in forms {
        assert_eq!(form["client_id"], "registered-77");
        assert!(!form.contains_key("client_secret"));
    }
}

/// A client that already holds the token in memory rereads the file at its
/// next use, so it has nothing left to send. Its server is stopped, so it
/// opens no sign-in either.
#[tokio::test]
async fn a_removed_server_stops_using_its_cached_token() {
    let server = Server::new("rm-cached").await;
    server.sign_in();
    let rig = Rig::new(&[&server]).await;
    let running = rig.backend(server.name).sign_in_client().await;
    let running = Arc::into_inner(running.expect("a running client")).expect("held once");
    let (running, mut links) = opening(running);
    assert_eq!(running.get_token().await.expect("held"), ACCESS);
    rig.delete(server.name).await.assert_removed();
    let answer = tokio::select! {
        biased;
        answer = running.get_token() => answer,
        _ = links.recv() => panic!("the removed server opened a sign-in"),
    };
    assert!(
        matches!(answer, Err(crate::Error::AuthorizationCancelled { .. })),
        "the removed server answered {answer:?}"
    );
    assert!(links.try_recv().is_err(), "it opened a sign-in");
}

#[tokio::test]
async fn removal_waits_for_a_running_refresh_and_revokes_the_new_token() {
    let server = Server::new("rm-refreshing").await;
    server.sign_in();
    let mut expired = server.stored().expect("saved");
    expired.expires_at = Some(1);
    store()
        .save(&server.key(), &server.resource(), &expired)
        .expect("the expired token saves");
    let rig = Rig::new(&[&server]).await;
    let running = rig.backend(server.name).sign_in_client().await;
    let running = running.expect("a running client");
    let open = server.provider.hold_tokens().await;
    let refresh = tokio::spawn(async move { running.get_token().await });
    server.provider.saw_exchange().await;
    let removal = tokio::spawn(rig.delete(server.name));
    tokio::time::timeout(crate::test_wait::HANG_BOUND, async {
        while rig.configured(server.name) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the config write lands");
    drop(open);
    let _ = refresh.await.expect("the refresh ends");
    removal.await.expect("it answers").assert_removed();
    assert!(server.stored().is_none(), "the token file stayed");
    assert_eq!(server.provider.tokens(), ["refresh-fresh", "access-fresh"]);
}

/// The credential stays held past the lock limit: the file stays, and the
/// answer says so.
#[tokio::test]
async fn removal_says_when_the_lock_stayed_busy() {
    let server = Server::google("rm-busy", "busy-client").await;
    server.sign_in();
    let rig = Rig::new(&[&server]).await;
    let _held = server.hold_lock().await;
    tokio::time::pause();
    let reply = rig.delete(server.name).await;
    reply.assert_removed();
    assert!(server.token_path().exists());
    assert!(reply.note().contains(STILL_HERE), "{}", reply.body);
    assert!(server.provider.revoked().is_empty());
}

/// Guard: a removal that is refused changes nothing.
#[tokio::test]
async fn a_refused_removal_keeps_the_token() {
    let server = Server::new("rm-kept").await;
    server.sign_in();
    let rig = Rig::new(&[&server]).await;
    let reply = rig.delete("rm-no-such-server").await;
    assert_eq!(reply.status, axum::http::StatusCode::NOT_FOUND);
    assert!(server.stored().is_some());
    assert!(server.provider.revoked().is_empty());
}

/// Guard: a server dropped by editing the file keeps its sign-in, since a
/// typo or a short disable must not cost one.
#[tokio::test]
async fn a_reload_that_drops_a_server_keeps_its_token() {
    let server = Server::new("rm-reload").await;
    server.sign_in();
    let rig = Rig::new(&[&server]).await;
    rig.write_config("secrets:\n  store: files\nbackends: {}\n");
    rig.ctx.reload().await.expect("the reload applies");
    assert!(!rig.running(server.name));
    assert!(server.stored().is_some());
    assert!(server.provider.revoked().is_empty());
}
