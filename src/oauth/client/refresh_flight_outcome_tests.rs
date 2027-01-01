// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! MIK-8018: how each way a refresh exchange can end decides the fate of the
//! refresh token it sent (`MIK-7324.COV.3` rows `refresh_token`, `send`).
//! Nothing sent keeps the token; an unsettled outcome on a rotating server
//! spends it; a token that could not be marked in flight is never sent.

use std::sync::Arc;

use super::*;
use crate::oauth::storage::RefreshState;

#[path = "refresh_flight_no_key_tests.rs"]
mod no_key;

/// The flight of `client`'s stored credential.
fn flight_of(client: &OAuthClient) -> Arc<super::super::refresh_flight::Flight> {
    let key = client.credential_key().unwrap();
    super::super::refresh_flight::Flight::of(&client.storage.token_path(&key, RESOURCE))
}

/// Point `client`'s token endpoint at `endpoint`.
fn token_endpoint(client: &mut OAuthClient, endpoint: String) {
    client.auth_metadata.as_mut().unwrap().token_endpoint = endpoint;
}

/// Record that the credential's server rotates refresh tokens.
fn rotating(client: &OAuthClient) {
    let key = client.credential_key().unwrap();
    let state = RefreshState {
        rotates: true,
        ..RefreshState::default()
    };
    client
        .storage
        .save_refresh_state(&key, RESOURCE, &state)
        .unwrap();
}

/// A token endpoint that answers every request with a 200 whose body is not
/// JSON.
async fn malformed_endpoint() -> String {
    use axum::{Router, routing::post};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let app = Router::new().route(
        "/token",
        post(|| async {
            axum::response::Response::builder()
                .header("content-type", "application/json")
                .body(axum::body::Body::from("not a token response"))
                .unwrap()
        }),
    );
    tokio::spawn(async move { axum::serve(listener, app).await });
    format!("{base}/token")
}

/// Set `dir`'s mode; `false` when a read-only directory still takes writes
/// (a privileged runner), so a storage fault cannot be staged.
#[cfg(unix)]
fn set_mode(dir: &std::path::Path, mode: u32) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode)).unwrap();
    mode & 0o200 != 0 || std::fs::write(dir.join("probe"), b"").is_err()
}

/// An owned client that cannot connect sent nothing: the refresh token stays
/// stored and unspent, the in-flight marker is settled, and the next refresh
/// sends it.
#[tokio::test]
async fn a_refresh_that_never_connects_keeps_its_token() {
    let server = TokenServer::start(&[]).await;
    let dir = tempfile::tempdir().unwrap();
    let mut owned = client(dir.path(), &server);
    rotating(&owned);
    hold(&owned, &token("a1", Some("r1"), true));
    // Bound for the whole test and never listening: a connection is refused,
    // and no parallel test can take the port meanwhile (MIK-7981).
    let reserved = tokio::net::TcpSocket::new_v4().unwrap();
    reserved.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let refused = reserved.local_addr().unwrap();
    token_endpoint(&mut owned, format!("http://{refused}/token"));

    assert!(headless(&owned).await.is_err(), "nothing answered");
    assert_eq!(
        stored(&owned).and_then(|t| t.refresh_token).as_deref(),
        Some("r1")
    );
    assert_eq!(marker(&owned), None, "the exchange settled");
    assert!(
        !flight_of(&owned).is_spent("r1"),
        "an unsent token is not spent"
    );

    token_endpoint(&mut owned, format!("{}/token", server.base));
    headless(&owned).await.expect("the kept token refreshes");
    assert_eq!(
        server.uses("r1"),
        1,
        "sent: {:?}",
        server.sent.lock().unwrap()
    );
}

/// A 200 that does not parse may still have consumed the token on a server
/// that rotates: it is spent, cleared from storage and never sent again.
#[tokio::test]
async fn an_unparsable_answer_spends_a_rotating_servers_token() {
    let server = TokenServer::start(&[]).await;
    let dir = tempfile::tempdir().unwrap();
    let mut owned = client(dir.path(), &server);
    rotating(&owned);
    hold(&owned, &token("a1", Some("r1"), true));
    token_endpoint(&mut owned, malformed_endpoint().await);

    // The refresh fails; the client then falls back to a login, which the
    // headless caller refuses. The token's fate is the assertion.
    assert!(headless(&owned).await.is_err(), "the answer does not parse");
    assert!(flight_of(&owned).is_spent("r1"));
    assert_eq!(stored(&owned).and_then(|t| t.refresh_token), None);
    assert_eq!(
        marker(&owned),
        None,
        "the retired token's marker is settled"
    );

    token_endpoint(&mut owned, format!("{}/token", server.base));
    *owned.current_token.write() = Some(token("a1", Some("r1"), true));
    assert!(headless(&owned).await.is_err(), "a login is needed");
    assert_eq!(
        server.requests(),
        0,
        "sent: {:?}",
        server.sent.lock().unwrap()
    );
}

/// The server rotated, but the new token could not be saved: the sent token
/// is spent in this process, and its in-flight marker stays on disk, so no
/// client sends it again.
#[cfg(unix)]
#[tokio::test]
async fn a_rotated_token_that_cannot_be_saved_is_not_resent() {
    let server = TokenServer::start(&[]).await;
    let dir = tempfile::tempdir().unwrap();
    let first = Arc::new(client(dir.path(), &server));
    let second = client(dir.path(), &server);
    hold(&first, &token("a1", Some("r1"), true));
    let flight = flight_of(&first);
    let gate = Arc::new(super::super::refresh_flight::SaveGate::default());
    *flight.save_gate.lock() = Some(Arc::clone(&gate));

    let task = tokio::spawn({
        let first = Arc::clone(&first);
        async move { headless(&first).await }
    });
    tokio::time::timeout(std::time::Duration::from_secs(10), gate.reached.notified())
        .await
        .expect("the refresh reached its save");
    *flight.save_gate.lock() = None;
    if !set_mode(dir.path(), 0o500) {
        set_mode(dir.path(), 0o700);
        gate.release.notify_one();
        crate::test_wait::skip_or_fail(
            "a user that cannot write a read-only storage directory (this one is privileged)",
        );
        return;
    }
    gate.release.notify_one();
    let first_result = task.await.unwrap();
    set_mode(dir.path(), 0o700);

    assert!(first_result.is_err(), "the rotated token was not saved");
    assert!(flight.is_spent("r1"));
    assert!(marker(&first).is_some(), "the unsettled marker stays");
    *second.current_token.write() = Some(token("a1", Some("r1"), true));
    assert!(headless(&second).await.is_err(), "a login is needed");
    assert_eq!(
        server.uses("r1"),
        1,
        "sent: {:?}",
        server.sent.lock().unwrap()
    );
}

/// A refresh that cannot mark its token in flight sends nothing: a stop
/// mid-exchange would otherwise leave no record that the token may be spent.
#[cfg(unix)]
#[tokio::test]
async fn a_refresh_that_cannot_mark_its_token_sends_nothing() {
    let server = TokenServer::start(&[]).await;
    let dir = tempfile::tempdir().unwrap();
    let owned = client(dir.path(), &server);
    hold(&owned, &token("a1", Some("r1"), true));
    headless(&owned)
        .await
        .expect("a first refresh takes the lock file");
    expire(&owned);

    if !set_mode(dir.path(), 0o500) {
        set_mode(dir.path(), 0o700);
        crate::test_wait::skip_or_fail(
            "a user that cannot write a read-only storage directory (this one is privileged)",
        );
        return;
    }
    let result = headless(&owned).await;
    set_mode(dir.path(), 0o700);

    assert!(result.is_err(), "the refresh state could not be written");
    assert_eq!(
        server.requests(),
        1,
        "sent: {:?}",
        server.sent.lock().unwrap()
    );
    assert_eq!(
        stored(&owned).and_then(|t| t.refresh_token).as_deref(),
        Some("r2")
    );
    assert_eq!(marker(&owned), None);
}

/// A refresh-state sidecar that does not parse reads as rotating and
/// damaged, never as the non-rotating default: the marker it may have held is
/// lost, so the stored token is retired rather than sent (MIK-8091).
#[test]
fn a_corrupt_refresh_state_reads_as_rotating() {
    let dir = tempfile::tempdir().unwrap();
    let storage = TokenStorage::new(dir.path().to_path_buf()).unwrap();
    std::fs::write(storage.refresh_state_path(BACKEND, RESOURCE), "not json").unwrap();
    let state = storage.load_refresh_state(BACKEND, RESOURCE);
    assert!(state.may_rotate());
    assert!(state.damaged);
    assert_eq!(state.in_flight, None);
}

/// A refresh-state sidecar that exists but cannot be read reads as rotating
/// too; only an absent one is the default.
#[test]
fn an_unreadable_refresh_state_reads_as_rotating() {
    let dir = tempfile::tempdir().unwrap();
    let storage = TokenStorage::new(dir.path().to_path_buf()).unwrap();
    assert_eq!(
        storage.load_refresh_state(BACKEND, RESOURCE),
        RefreshState::default()
    );
    std::fs::create_dir(storage.refresh_state_path(BACKEND, RESOURCE)).unwrap();
    let state = storage.load_refresh_state(BACKEND, RESOURCE);
    assert!(state.may_rotate());
    assert!(state.damaged);
    assert_eq!(state.in_flight, None);
}

/// ROT3.4: a sidecar an earlier build wrote has no `keeps`. Its
/// `rotates: false` meant only "not seen to rotate", so it reads as not seen
/// either way, which may rotate; a recorded rotation still does; only a
/// settled refresh that kept its token clears it (MIK-8145).
#[test]
fn an_earlier_builds_refresh_state_reads_as_not_yet_seen() {
    let dir = tempfile::tempdir().unwrap();
    let storage = TokenStorage::new(dir.path().to_path_buf()).unwrap();
    let read = |json: &str| {
        std::fs::write(storage.refresh_state_path(BACKEND, RESOURCE), json).unwrap();
        storage.load_refresh_state(BACKEND, RESOURCE).may_rotate()
    };
    assert!(read(r#"{"rotates":false,"in_flight":null}"#));
    assert!(read(r#"{"rotates":true,"in_flight":null}"#));
    assert!(read(r#"{"rotates":true,"keeps":true}"#));
    assert!(!read(r#"{"rotates":false,"keeps":true}"#));
}

/// A token marked in flight by an exchange that never settled is retired at
/// the next start, and nothing is sent even when storage refuses to clear
/// it: the token is spent in this process and both records are left as they
/// were. This does not tell a conditional marker clear from an unconditional
/// one (both writes share the refused directory);
/// `a_marker_survives_a_clear_that_fails` does.
#[cfg(unix)]
#[tokio::test]
async fn a_marked_token_that_cannot_be_cleared_is_not_sent() {
    let server = TokenServer::start(&[]).await;
    let dir = tempfile::tempdir().unwrap();
    let owned = client(dir.path(), &server);
    hold(&owned, &token("a1", Some("r1"), true));
    headless(&owned)
        .await
        .expect("a first refresh takes the lock file");
    expire(&owned);
    let fingerprint = super::super::refresh_flight::fingerprint_hex("r2");
    let key = owned.credential_key().unwrap();
    let state = RefreshState {
        rotates: true,
        in_flight: Some(fingerprint.clone()),
        ..RefreshState::default()
    };
    owned
        .storage
        .save_refresh_state(&key, RESOURCE, &state)
        .unwrap();

    if !set_mode(dir.path(), 0o500) {
        set_mode(dir.path(), 0o700);
        crate::test_wait::skip_or_fail(
            "a user that cannot write a read-only storage directory (this one is privileged)",
        );
        return;
    }
    let result = headless(&owned).await;
    set_mode(dir.path(), 0o700);

    assert!(result.is_err(), "a login is needed");
    assert_eq!(
        server.requests(),
        1,
        "sent: {:?}",
        server.sent.lock().unwrap()
    );
    assert!(flight_of(&owned).is_spent("r2"));
    assert_eq!(
        stored(&owned).and_then(|t| t.refresh_token).as_deref(),
        Some("r2")
    );
    assert_eq!(
        marker(&owned),
        Some(fingerprint),
        "the sidecar is as it was"
    );
}

/// A refresh that cannot take the cross-process lock sends nothing: without
/// the lock another gateway process could send the same token at once.
#[tokio::test]
async fn a_refresh_that_cannot_take_the_cross_process_lock_sends_nothing() {
    let server = TokenServer::start(&[]).await;
    let dir = tempfile::tempdir().unwrap();
    let owned = client(dir.path(), &server);
    hold(&owned, &token("a1", Some("r1"), true));
    let key = owned.credential_key().unwrap();
    let lock = owned
        .storage
        .token_path(&key, RESOURCE)
        .with_extension("refresh.lock");
    std::fs::create_dir(&lock).unwrap();

    // The refresh fails and falls back to a login the headless caller
    // refuses; what matters is that nothing was sent.
    assert!(headless(&owned).await.is_err(), "the lock cannot be taken");
    assert_eq!(
        server.requests(),
        0,
        "sent: {:?}",
        server.sent.lock().unwrap()
    );
    assert_eq!(
        stored(&owned).and_then(|t| t.refresh_token).as_deref(),
        Some("r1")
    );

    std::fs::remove_dir(&lock).unwrap();
    headless(&owned).await.expect("the kept token refreshes");
    assert_eq!(
        server.uses("r1"),
        1,
        "sent: {:?}",
        server.sent.lock().unwrap()
    );
}

/// `MIK-8091.FAILCLOSED.1`: on a server that rotates, a refresh-state sidecar
/// that cannot be read may have held an in-flight marker for the stored
/// token. The token is retired, not sent: spent, cleared from storage, and a
/// login is required.
#[tokio::test]
async fn a_damaged_refresh_state_retires_the_token_instead_of_sending_it() {
    let server = TokenServer::start(&[]).await;
    let dir = tempfile::tempdir().unwrap();
    let owned = client(dir.path(), &server);
    hold(&owned, &token("a1", Some("r1"), true));
    headless(&owned)
        .await
        .expect("a first refresh shows the server rotates");
    expire(&owned);
    let key = owned.credential_key().unwrap();
    std::fs::write(owned.storage.refresh_state_path(&key, RESOURCE), "not json").unwrap();

    assert!(headless(&owned).await.is_err(), "a login is needed");
    assert_eq!(
        server.uses("r2"),
        0,
        "sent: {:?}",
        server.sent.lock().unwrap()
    );
    assert!(flight_of(&owned).is_spent("r2"));
    assert_eq!(stored(&owned).and_then(|t| t.refresh_token), None);
    // Retirement rewrites a clean sidecar, and a fresh login's token refreshes.
    let state = owned.storage.load_refresh_state(&key, RESOURCE);
    assert!(state.may_rotate() && !state.damaged && state.in_flight.is_none());
    hold(&owned, &token("a9", Some("r9"), true));
    headless(&owned).await.expect("a fresh token refreshes");
    assert_eq!(
        server.uses("r9"),
        1,
        "sent: {:?}",
        server.sent.lock().unwrap()
    );
}

/// `MIK-8091.FAILCLOSED.2`: an absent sidecar is no damage: the token is sent.
#[tokio::test]
async fn an_absent_refresh_state_still_sends_the_token() {
    let server = TokenServer::start(&[]).await;
    let dir = tempfile::tempdir().unwrap();
    let owned = client(dir.path(), &server);
    hold(&owned, &token("a1", Some("r1"), true));
    let key = owned.credential_key().unwrap();
    assert!(!owned.storage.refresh_state_path(&key, RESOURCE).exists());

    headless(&owned).await.expect("refreshed");
    assert_eq!(
        server.uses("r1"),
        1,
        "sent: {:?}",
        server.sent.lock().unwrap()
    );
}

/// A sidecar that cannot even be opened (here a directory in its place) is
/// damage too: the token is retired and cleared, though the sidecar cannot
/// be rewritten, and nothing is sent.
#[tokio::test]
async fn an_unreadable_refresh_state_retires_the_token_it_cannot_rewrite() {
    let server = TokenServer::start(&[]).await;
    let dir = tempfile::tempdir().unwrap();
    let owned = client(dir.path(), &server);
    hold(&owned, &token("a1", Some("r1"), true));
    let key = owned.credential_key().unwrap();
    std::fs::create_dir(owned.storage.refresh_state_path(&key, RESOURCE)).unwrap();

    assert!(headless(&owned).await.is_err(), "a login is needed");
    assert_eq!(
        server.requests(),
        0,
        "sent: {:?}",
        server.sent.lock().unwrap()
    );
    assert!(flight_of(&owned).is_spent("r1"));
    assert_eq!(stored(&owned).and_then(|t| t.refresh_token), None);
}

/// A token whose clear fails keeps its in-flight marker: a stored record that
/// cannot be read may still hold the token, so the marker must survive for a
/// later start to retire it. The sidecar stays writable here, so a marker
/// cleared regardless of the clear would show.
#[test]
fn a_marker_survives_a_clear_that_fails() {
    use super::super::refresh_flight::{Flight, fingerprint_hex, retire_unsettled};
    let dir = tempfile::tempdir().unwrap();
    let storage = TokenStorage::new(dir.path().to_path_buf()).unwrap();
    let key = "flight-key";
    std::fs::write(storage.token_path(key, RESOURCE), "not a token record").unwrap();
    let state = RefreshState {
        rotates: true,
        in_flight: Some(fingerprint_hex("r1")),
        ..RefreshState::default()
    };
    storage.save_refresh_state(key, RESOURCE, &state).unwrap();
    let flight = Flight::of(&storage.token_path(key, RESOURCE));

    retire_unsettled(&flight, &storage, (key, RESOURCE), BACKEND, "r1", state);

    assert!(flight.is_spent("r1"), "spent in this process");
    assert_eq!(
        storage.load_refresh_state(key, RESOURCE).in_flight,
        Some(fingerprint_hex("r1")),
        "the marker stays until the token is known to be gone"
    );
}

/// A login repairs a damaged sidecar: the token it saves is new, so no lost
/// marker can have named it, and its first refresh sends it. Without the
/// repair every fresh token would be retired at its first refresh, and the
/// backend would ask for a login once per token lifetime.
#[tokio::test]
async fn a_login_repairs_a_damaged_refresh_state() {
    let server = TokenServer::start(&[]).await;
    let dir = tempfile::tempdir().unwrap();
    let mut owned = client(dir.path(), &server);
    if let Some(meta) = owned.auth_metadata.as_mut() {
        meta.grant_types_supported = vec!["client_credentials".to_string()];
    }
    let key = owned.credential_key().unwrap();
    std::fs::write(owned.storage.refresh_state_path(&key, RESOURCE), "not json").unwrap();

    owned
        .try_client_credentials(owned.issuer_current().unwrap())
        .await
        .expect("logged in");
    let issued = stored(&owned)
        .and_then(|t| t.refresh_token)
        .expect("the login stored a refresh token");
    expire(&owned);
    headless(&owned).await.expect("the fresh token refreshes");

    assert_eq!(
        server.uses(&issued),
        1,
        "sent: {:?}",
        server.sent.lock().unwrap()
    );
    let state = owned.storage.load_refresh_state(&key, RESOURCE);
    assert!(!state.damaged, "the login rewrote the sidecar");
}

/// ROT3.6: a login that repairs a damaged sidecar does not brand its server
/// as rotating, since the damage observed nothing about rotation. A server
/// that then keeps its token keeps it after an unsettled refresh too.
#[tokio::test]
async fn a_login_repair_does_not_brand_the_server_rotating() {
    let server = TokenServer::start(&[
        Answer::Rotate,
        Answer::Keep,
        Answer::KeepThenBrokenBody,
        Answer::Keep,
    ])
    .await;
    let dir = tempfile::tempdir().unwrap();
    let mut owned = client(dir.path(), &server);
    if let Some(meta) = owned.auth_metadata.as_mut() {
        meta.grant_types_supported = vec!["client_credentials".to_string()];
    }
    let key = owned.credential_key().unwrap();
    std::fs::write(owned.storage.refresh_state_path(&key, RESOURCE), "not json").unwrap();

    owned
        .try_client_credentials(owned.issuer_current().unwrap())
        .await
        .expect("logged in");
    let issued = stored(&owned)
        .and_then(|t| t.refresh_token)
        .expect("the login stored a refresh token");
    expire(&owned);
    headless(&owned)
        .await
        .expect("a settled refresh that keeps the token");
    expire(&owned);
    assert!(headless(&owned).await.is_err(), "the answer was lost");
    expire(&owned);
    headless(&owned).await.expect("the kept token refreshes");
    assert_eq!(
        server.uses(&issued),
        3,
        "sent: {:?}",
        server.sent.lock().unwrap()
    );
}

/// A login stands when the damaged sidecar cannot be rewritten (here a
/// directory in its place): the user keeps the token the login issued, and
/// its refresh still fails closed until the path is cleared.
#[tokio::test]
async fn a_login_stands_when_the_sidecar_cannot_be_repaired() {
    let server = TokenServer::start(&[]).await;
    let dir = tempfile::tempdir().unwrap();
    let mut owned = client(dir.path(), &server);
    if let Some(meta) = owned.auth_metadata.as_mut() {
        meta.grant_types_supported = vec!["client_credentials".to_string()];
    }
    let key = owned.credential_key().unwrap();
    std::fs::create_dir(owned.storage.refresh_state_path(&key, RESOURCE)).unwrap();

    let access = owned
        .try_client_credentials(owned.issuer_current().unwrap())
        .await
        .expect("logged in");
    assert_eq!(stored(&owned).map(|t| t.access_token), Some(access));
    assert!(owned.storage.load_refresh_state(&key, RESOURCE).damaged);
}

/// A sidecar path holding a dangling symlink is damage, not absence: the
/// entry exists, and what it held may have been a marker for the stored token.
#[cfg(unix)]
#[test]
fn a_dangling_refresh_state_link_reads_as_damaged() {
    let dir = tempfile::tempdir().unwrap();
    let storage = TokenStorage::new(dir.path().to_path_buf()).unwrap();
    let path = storage.refresh_state_path(BACKEND, RESOURCE);
    std::os::unix::fs::symlink(dir.path().join("gone.json"), &path).unwrap();

    let state = storage.load_refresh_state(BACKEND, RESOURCE);
    assert!(state.may_rotate());
    assert!(state.damaged);
}

/// MIK-8202 P3: a refresh on a clock before 1970 cannot date the token it
/// would get, so nothing is sent: the refresh token stays stored and unspent
/// (`NotSent`, never `Uncertain`, which would spend it on a rotating server),
/// the marker is settled, and the next refresh on a readable clock sends it.
#[tokio::test]
async fn a_refresh_on_an_unreadable_clock_sends_nothing_and_keeps_its_token() {
    let server = TokenServer::start(&[]).await;
    let dir = tempfile::tempdir().unwrap();
    let owned = client(dir.path(), &server);
    rotating(&owned);
    hold(&owned, &token("a1", Some("r1"), true));

    let refused = {
        let _clock = crate::clock::test_clock::before_epoch();
        headless(&owned).await
    };

    assert!(refused.is_err(), "refused on an unreadable clock");
    assert_eq!(
        server.requests(),
        0,
        "sent: {:?}",
        server.sent.lock().unwrap()
    );
    assert_eq!(
        stored(&owned).and_then(|t| t.refresh_token).as_deref(),
        Some("r1")
    );
    assert_eq!(marker(&owned), None, "the exchange settled");
    assert!(
        !flight_of(&owned).is_spent("r1"),
        "an unsent token is not spent"
    );

    headless(&owned).await.expect("the kept token refreshes");
    assert_eq!(server.uses("r1"), 1);
}

/// A background refresh whose outcome cannot be told apart from a consumed
/// token, on a rotating server, retires the stored refresh token; the status
/// cell must then read `Expired` (the access token is past its time and
/// nothing can refresh it) with no dispatch in between. Red today: only a
/// successful renewal republishes, so the cell keeps saying a refreshable
/// token is held.
#[tokio::test]
async fn a_background_refresh_that_retires_the_token_republishes_the_status() {
    use super::sign_in::{SignIn, SignInStatus};
    use crate::oauth::client::renewal::Renewal;
    let server = TokenServer::start(&[]).await;
    let dir = tempfile::tempdir().unwrap();
    let cell = Arc::new(SignInStatus::new(SignIn::NeverSignedIn));
    let mut owned = client(dir.path(), &server).with_sign_in_status(Arc::clone(&cell));
    rotating(&owned);
    hold(&owned, &token("a1", Some("r1"), true));
    owned.publish_sign_in();
    assert!(
        matches!(cell.snapshot(), SignIn::SignedIn { .. }),
        "control: a refreshable token reads signed in"
    );
    token_endpoint(&mut owned, malformed_endpoint().await);

    let renewal = owned.attempt_background_renewal().await;

    assert!(!matches!(renewal, Renewal::Renewed), "the refresh failed");
    assert_eq!(stored(&owned).and_then(|t| t.refresh_token), None);
    assert_eq!(cell.snapshot(), SignIn::Expired);
}

/// The same retirement through `get_token` and through `get_token_detached`:
/// each republishes, so the cell reads `Expired` with no dispatch in between.
/// Red today: neither republishes after a failed refresh.
#[tokio::test]
async fn get_token_and_the_detached_step_republish_after_a_retiring_refresh() {
    use super::sign_in::{SignIn, SignInStatus};
    for detached in [false, true] {
        let server = TokenServer::start(&[]).await;
        let dir = tempfile::tempdir().unwrap();
        let cell = Arc::new(SignInStatus::new(SignIn::NeverSignedIn));
        let mut owned = client(dir.path(), &server).with_sign_in_status(Arc::clone(&cell));
        rotating(&owned);
        hold(&owned, &token("a1", Some("r1"), true));
        owned.publish_sign_in();
        token_endpoint(&mut owned, malformed_endpoint().await);

        let outcome = if detached {
            let gate = Arc::new(crate::oauth::login_gate::LoginGate::default());
            let owned = owned.with_login_gate(Arc::clone(&gate));
            let deadline = tokio::time::Instant::now() + crate::test_wait::HANG_BOUND;
            owned
                .get_token_detached(false, gate.epoch(), &gate.cohort(), deadline)
                .await
        } else {
            headless(&owned).await
        };

        assert!(outcome.is_err(), "detached={detached}: the refresh failed");
        assert_eq!(cell.snapshot(), SignIn::Expired, "detached={detached}");
    }
}

/// A marker left by a process that stopped mid-exchange, on a rotating server,
/// retires the stored refresh token without spawning an exchange, so the
/// exchange's settled hook never runs: the caller's own publish is the only
/// one. Each of renewal, `get_token` and `get_token_detached` must leave the
/// cell reading `Expired`, with nothing sent. Red without the caller publish.
#[tokio::test]
async fn a_retired_unsettled_token_republishes_without_a_request() {
    use super::sign_in::{SignIn, SignInStatus};
    for path in ["renewal", "get_token", "detached"] {
        let server = TokenServer::start(&[]).await;
        let dir = tempfile::tempdir().unwrap();
        let cell = Arc::new(SignInStatus::new(SignIn::NeverSignedIn));
        let owned = client(dir.path(), &server).with_sign_in_status(Arc::clone(&cell));
        hold(&owned, &token("a1", Some("r1"), true));
        let state = RefreshState {
            rotates: true,
            in_flight: Some(super::super::refresh_flight::fingerprint_hex("r1")),
            ..RefreshState::default()
        };
        let key = owned.credential_key().unwrap();
        owned
            .storage
            .save_refresh_state(&key, RESOURCE, &state)
            .unwrap();
        owned.publish_sign_in();
        assert!(
            matches!(cell.snapshot(), SignIn::SignedIn { .. }),
            "{path}: control: a refreshable token reads signed in"
        );

        match path {
            "renewal" => {
                let renewal = owned.attempt_background_renewal().await;
                assert!(
                    !matches!(renewal, crate::oauth::client::renewal::Renewal::Renewed),
                    "{path}: nothing was refreshed"
                );
            }
            "get_token" => {
                headless(&owned).await.expect_err("a login is needed");
            }
            _ => {
                let gate = Arc::new(crate::oauth::login_gate::LoginGate::default());
                let owned = owned.with_login_gate(Arc::clone(&gate));
                let deadline = tokio::time::Instant::now() + crate::test_wait::HANG_BOUND;
                owned
                    .get_token_detached(false, gate.epoch(), &gate.cohort(), deadline)
                    .await
                    .expect_err("a login is needed");
            }
        }

        assert_eq!(server.requests(), 0, "{path}: nothing was sent");
        assert_eq!(cell.snapshot(), SignIn::Expired, "{path}");
    }
}

/// A refresh whose caller stopped waiting (a restart revoked it in
/// `get_token_detached`, once the exchange had arrived) still publishes: the
/// exchange is held, the caller has returned, and only then is the exchange
/// released. The task that completes it settles the state, so the cell shows
/// the new expiry. Red today: the publish ran in the dropped caller.
#[tokio::test]
async fn a_detached_refresh_whose_caller_left_still_publishes() {
    use super::sign_in::{SignIn, SignInStatus};
    use crate::test_wait::HANG_BOUND;
    let server = TokenServer::start(&[super::token_server_fixture::Answer::HoldThenRotate]).await;
    let dir = tempfile::tempdir().unwrap();
    let cell = Arc::new(SignInStatus::new(SignIn::NeverSignedIn));
    let gate = Arc::new(crate::oauth::login_gate::LoginGate::default());
    let owned = client(dir.path(), &server)
        .with_sign_in_status(Arc::clone(&cell))
        .with_login_gate(Arc::clone(&gate));
    hold(&owned, &token("a1", Some("r1"), true));
    owned.publish_sign_in();
    let before = cell.snapshot();
    let deadline = tokio::time::Instant::now() + HANG_BOUND;
    let cohort = gate.cohort();
    let ask = owned.get_token_detached(false, gate.epoch(), &cohort, deadline);
    let leave = async {
        server.arrivals(1, HANG_BOUND).await;
        gate.cancel_and_join().await;
    };

    let (left, ()) = tokio::join!(ask, leave);

    assert!(left.is_err(), "the caller left mid-exchange");
    assert_eq!(server.sent.lock().unwrap().len(), 1, "the exchange is held");
    assert_eq!(cell.snapshot(), before, "nothing settled yet");
    server.release.notify_one();
    let began = std::time::Instant::now();
    while cell.snapshot() == before && began.elapsed() < HANG_BOUND {
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_ne!(cell.snapshot(), before, "the completing task published");
}
