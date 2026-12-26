// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A sign-in that is open while its server is removed: it saves nothing, and
//! the tokens it bought are ended at the provider.

use tokio_util::sync::CancellationToken;

use super::fixture::{GOOGLE, Rig, Server, approve, opening};

type Login = tokio::task::JoinHandle<crate::Result<String>>;

/// A sign-in in another gateway process, its link already open in a browser.
async fn open_sign_in(server: &Server) -> (Login, String) {
    let (client, mut links) = opening(server.client());
    let login = tokio::spawn(async move {
        client
            .authorize_until(&CancellationToken::new(), None)
            .await
    });
    let link = links.recv().await.expect("a link opens");
    (login, link)
}

/// The rest of both rows: remove the server, then finish the open sign-in.
async fn removed_under_an_open_sign_in(server: &Server) {
    let rig = Rig::new(&[server]).await;
    let (login, link) = open_sign_in(server).await;
    rig.delete(server.name).await.assert_removed();
    let before = server.provider.tokens().len();
    approve(&link, &server.provider.base).await;
    let ended = login.await.expect("the sign-in ends");
    assert!(server.stored().is_none(), "the late sign-in was saved");
    assert!(ended.is_err(), "the late sign-in reported success");
    assert_eq!(
        server.provider.tokens()[before..],
        ["refresh-fresh", "access-fresh"]
    );
}

#[tokio::test]
async fn a_sign_in_that_ends_after_removal_saves_nothing_and_is_revoked() {
    let server = Server::new("late-second").await;
    server.sign_in();
    removed_under_an_open_sign_in(&server).await;
}

/// No token file and no refresh state exist when the server is removed.
#[tokio::test]
async fn a_first_sign_in_open_during_removal_saves_nothing() {
    let server = Server::new("late-first").await;
    assert!(server.stored().is_none());
    removed_under_an_open_sign_in(&server).await;
}

/// A terminal login cannot know what else uses Google, so it asks nothing and
/// says so to the person who just signed in.
#[tokio::test]
async fn a_google_sign_in_that_ends_after_removal_tells_the_person_at_the_terminal() {
    let server = Server::google("late-google", "client-one").await;
    let rig = Rig::new(&[&server]).await;
    let (tell, mut told) = tokio::sync::mpsc::unbounded_channel();
    let (client, mut links) = opening(server.client());
    let client = client.with_tell(move |sentence: &str| {
        let _ = tell.send(sentence.to_owned());
    });
    let login = tokio::spawn(async move {
        client
            .authorize_until(&CancellationToken::new(), None)
            .await
    });
    let link = links.recv().await.expect("a link opens");
    rig.delete(server.name).await.assert_removed();
    approve(&link, GOOGLE).await;
    let ended = login.await.expect("the sign-in ends");
    assert!(ended.is_err(), "the late sign-in reported success");
    assert!(server.stored().is_none(), "the late sign-in was saved");
    assert!(server.provider.revoked().is_empty(), "Google was asked");
    let sentence = told.recv().await.expect("the person is told");
    assert!(sentence.contains("Google was not asked"), "{sentence}");
    assert!(
        sentence.contains("myaccount.google.com/connections"),
        "{sentence}"
    );
    assert!(told.recv().await.is_none(), "told more than once");
}

/// The dashboard's own sign-in, its tokens bought and waiting for the
/// person's confirmation when the removal cancels it.
#[tokio::test]
async fn a_sign_in_cancelled_by_removal_is_revoked() {
    let server = Server::new("late-cancelled").await;
    let rig = Rig::new(&[&server]).await;
    let backend = rig.backend(server.name);
    let started = rig.start_sign_in(server.name).await;
    let link = started["authorization_url"].as_str().unwrap_or_default();
    assert_ne!(link, "", "the sign-in starts: {started}");
    approve(link, &server.provider.base).await;
    let held = || backend.with_flow(|slot| slot.as_ref().is_some_and(|f| f.grant.is_some()));
    tokio::time::timeout(crate::test_wait::HANG_BOUND, async {
        while !held() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the exchange finishes");
    rig.delete(server.name).await.assert_removed();
    let revoked = server.provider.saw_revokes(2);
    let within = tokio::time::timeout(crate::test_wait::HANG_BOUND, revoked).await;
    within.expect("the cancelled sign-in's tokens are revoked");
    assert_eq!(server.provider.tokens(), ["refresh-fresh", "access-fresh"]);
    assert!(server.stored().is_none());
}

/// Remove `server` while the dashboard's sign-in of it has its link out.
async fn removed_with_the_dashboard_sign_in_open(server: &Server) -> String {
    let rig = Rig::new(&[server]).await;
    let started = rig.start_sign_in(server.name).await;
    let link = started["authorization_url"].as_str().unwrap_or_default();
    assert_ne!(link, "", "the sign-in starts: {started}");
    let reply = rig.delete(server.name).await;
    assert_eq!(reply.status, axum::http::StatusCode::OK, "{}", reply.body);
    reply.note()
}

#[tokio::test]
async fn removal_says_a_sign_in_was_open_beside_the_end_of_the_saved_one() {
    let server = Server::new("open-second").await;
    server.sign_in();
    let note = removed_with_the_dashboard_sign_in_open(&server).await;
    assert!(
        note.contains("access at the provider has ended"),
        "the saved sign-in: {note}"
    );
    assert!(note.contains("was still open"), "the open one: {note}");
}

#[tokio::test]
async fn removal_says_a_sign_in_was_open_when_none_was_saved() {
    let server = Server::new("open-first").await;
    let note = removed_with_the_dashboard_sign_in_open(&server).await;
    assert!(note.contains("was still open"), "{note}");
    assert!(!note.contains("has ended"), "nothing was ended: {note}");
}

/// Guard: the name is free again, and its new sign-in is saved.
#[tokio::test]
async fn a_server_added_again_under_the_same_name_can_sign_in() {
    let server = Server::new("late-again").await;
    server.sign_in();
    let rig = Rig::new(&[&server]).await;
    rig.delete(server.name).await.assert_removed();
    rig.write_config(&format!(
        "secrets:\n  store: files\nbackends:\n{}",
        server.yaml()
    ));
    rig.ctx.reload().await.expect("the reload applies");
    let (login, link) = open_sign_in(&server).await;
    approve(&link, &server.provider.base).await;
    login.await.expect("it ends").expect("it signs in");
    let saved = server.stored().expect("the new sign-in is saved");
    assert_eq!(saved.access_token, "access-fresh");
}
