// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The sign-in start and confirm routes, through the real router with
//! dashboard sessions and a real flow against a loopback issuer. Time-based
//! rows are in `signin_timing_tests.rs`, secrecy rows in
//! `signin_secrecy_tests.rs`.

use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;

use super::fixture::{Gw, Reply, Who, stream_until};
use crate::oauth::client::sign_in::SignIn;

fn assert_refusal(reply: &Reply, status: StatusCode, code: &str) {
    assert_eq!(reply.status, status, "{}", reply.body);
    assert_eq!(reply.json()["error"], code, "{}", reply.body);
}

/// A started flow for `who`: the link and the attempt id.
async fn started(gw: &Gw, who: &Who) -> (String, String) {
    let reply = gw.start(who).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    Gw::link(&reply)
}

/// A flow `who` started and the person approved: waiting for the confirm.
async fn approved(gw: &Gw, who: &Who) -> String {
    let (url, attempt) = started(gw, who).await;
    let _ = gw.approve(&url).await;
    // The exchange runs after the callback page answers: wait for the token.
    gw.wait_until_held().await;
    attempt
}

// R1
#[cfg(tp2)]
#[tokio::test]
async fn a_non_admin_gets_the_same_refusal_for_any_name() {
    let gw = Gw::new().await;
    let existing = gw.start_named(&Who::Standard, "cov3-backend").await;
    let missing = gw.start_named(&Who::Standard, "no-such-backend").await;

    assert_eq!(existing.status, StatusCode::FORBIDDEN, "{}", existing.body);
    assert_eq!(
        (existing.status, &existing.body),
        (missing.status, &missing.body)
    );
}

// R2a: a valid bearer with no dashboard handle is an admin without a session.
#[cfg(tp2)]
#[tokio::test]
async fn a_bearer_admin_without_a_dashboard_session_is_refused() {
    let gw = Gw::new().await;

    let start = gw.start(&Who::BearerOnly).await;
    assert_refusal(&start, StatusCode::FORBIDDEN, "dashboard_session_required");
    let confirm = gw.confirm(&Who::BearerOnly, "any-attempt", "confirm").await;
    assert_refusal(
        &confirm,
        StatusCode::FORBIDDEN,
        "dashboard_session_required",
    );

    assert!(gw.row().await["sign_in_flow"].is_null(), "no flow started");
}

// R2a's way out: the refusal says where a dashboard session comes from, and
// carries no link, because a link signs its reader in.
#[cfg(tp2)]
#[tokio::test]
async fn the_session_refusal_names_the_way_to_a_dashboard_session() {
    let gw = Gw::new().await;

    let start = gw.start(&Who::BearerOnly).await;
    assert_refusal(&start, StatusCode::FORBIDDEN, "dashboard_session_required");

    let body = start.json();
    let said = body["message"].as_str().expect("a message");
    for way in ["`mcp-gateway serve`", "`mcp-gateway dashboard-link`"] {
        assert!(said.contains(way), "names {way}: {said}");
    }
    assert!(!said.contains("bootstrap="), "carries no link: {said}");
}

// R2b: an expired or revoked handle never reaches the handler: the auth layer
// answers 401, and no flow starts.
#[cfg(tp2)]
#[tokio::test]
async fn an_expired_or_revoked_dashboard_session_is_unauthenticated() {
    let gw = Gw::new().await;
    let expired = gw.session();
    if let Who::Dashboard(handle) = &expired {
        gw.state
            .dashboard_bootstrap
            .backdate(handle, Duration::from_secs(9 * 3600));
    }
    let revoked = gw.session();
    gw.revoke(&revoked);
    for who in [expired, revoked] {
        assert_eq!(gw.start(&who).await.status, StatusCode::UNAUTHORIZED);
        let confirm = gw.confirm(&who, "any-attempt", "confirm").await;
        assert_eq!(confirm.status, StatusCode::UNAUTHORIZED);
    }
    assert!(gw.row().await["sign_in_flow"].is_null(), "no flow started");
}

// R3
#[cfg(tp2)]
#[tokio::test]
async fn a_form_post_is_refused() {
    let gw = Gw::new().await;
    let who = gw.session();
    let path = "/ui/api/backends/cov3-backend/signin";
    let reply = gw
        .send(
            &who,
            "POST",
            path,
            "application/x-www-form-urlencoded",
            "x=1",
        )
        .await;

    assert!(
        reply.status.is_client_error(),
        "{} {}",
        reply.status,
        reply.body
    );
}

// R4: the stream's opening frames are conditional: `hello` and the first
// snapshot go out only once a snapshot is published (`stream/conn.rs:167-170`).
// The row waits for the real watcher to publish one, so the stream is proven
// live before the flow starts, then asserts the link never reaches it.
#[cfg(tp2)]
#[tokio::test]
async fn start_returns_the_link_once_with_no_store() {
    let gw = Gw::new().await;
    let who = gw.session();
    let mut stream = gw.open_stream(&who).await;
    let mut frames = stream_until(&mut stream, "event: hello", crate::test_wait::HANG_BOUND).await;
    assert!(
        frames.contains("event: hello"),
        "the stream sent no hello: no first snapshot was published: {frames}"
    );
    let reply = gw.start(&who).await;

    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    let body = reply.json();
    for key in ["authorization_url", "expires_at", "attempt_id"] {
        assert!(body[key].is_string(), "{key}: {body}");
    }
    let cache = reply
        .headers
        .get("cache-control")
        .and_then(|v| v.to_str().ok());
    assert_eq!(cache, Some("no-store"));
    let url = body["authorization_url"].as_str().unwrap_or("-");
    let read = gw.row().await.to_string();
    assert!(!read.contains(url), "{read}");
    // The absence window ends on an event, not a timer: the watcher publishes
    // the status every tick (`stream/watcher.rs`), and the started flow's
    // `awaiting_callback` phase is the frame most likely to carry the link.
    frames.push_str(
        &stream_until(
            &mut stream,
            "awaiting_callback",
            crate::test_wait::HANG_BOUND,
        )
        .await,
    );
    assert!(
        frames.contains("awaiting_callback"),
        "the stream never showed the started flow: no awaiting_callback status frame: {frames}"
    );
    assert!(
        !frames.contains(url),
        "the link reached the stream: {frames}"
    );
}

// R5: another session and the same session both get the in-progress answer.
#[cfg(tp2)]
#[tokio::test]
async fn a_second_start_gets_in_progress_without_a_link() {
    let gw = Gw::new().await;
    let first = gw.session();
    let _ = started(&gw, &first).await;
    for who in [gw.session(), first.clone()] {
        let reply = gw.start(&who).await;
        assert_refusal(&reply, StatusCode::CONFLICT, "sign_in_in_progress");
        let body = reply.json();
        assert!(
            body["expires_at"].is_string() && body["retry_after_secs"].is_u64(),
            "{body}"
        );
        assert!(!reply.body.contains("authorization_url"), "{}", reply.body);
    }
    assert_eq!(
        gw.row().await["sign_in_flow"]["phase"],
        "awaiting_callback",
        "the first flow survives"
    );
}

// R6: no early Cancelled: the flow holds the gate through callback and exchange.
#[cfg(tp2)]
#[tokio::test]
async fn the_flow_keeps_the_login_gate_after_the_route_returns() {
    let gw = Gw::new().await;
    let _ = approved(&gw, &gw.session()).await;

    let again = gw.start(&gw.session()).await;
    assert_refusal(&again, StatusCode::CONFLICT, "sign_in_in_progress");
    assert_eq!(gw.row().await["sign_in_flow"]["phase"], "awaiting_confirm");
}

// R7: the client's cached token is not reachable from here; the store and the
// status stand in for it.
#[cfg(tp2)]
#[tokio::test]
async fn nothing_is_saved_before_confirm() {
    let gw = Gw::new().await;
    let _ = approved(&gw, &gw.session()).await;

    assert!(gw.saved().is_none(), "no token on disk before confirm");
    assert_eq!(gw.forms.lock().unwrap().len(), 1, "the code was exchanged");
    assert!(
        gw.backend.installed_client_token_for_test().is_none(),
        "no token in the client's memory before confirm"
    );
    assert_eq!(gw.row().await["sign_in_flow"]["phase"], "awaiting_confirm");
    assert!(
        !matches!(gw.backend.sign_in(), SignIn::SignedIn { .. }),
        "the status is unchanged"
    );
}

// R8
#[cfg(tp2)]
#[tokio::test]
async fn owner_confirm_saves_and_clears_its_wait() {
    let gw = Gw::new().await;
    gw.backend.shared_entry_for_test().auth_wait.set();
    let owner = gw.session();
    let attempt = approved(&gw, &owner).await;

    let reply = gw.confirm(&owner, &attempt, "confirm").await;

    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(
        gw.saved().map(|t| t.access_token),
        Some("access-a".to_owned())
    );
    assert!(matches!(gw.backend.sign_in(), SignIn::SignedIn { .. }));
    assert!(!gw.backend.shared_entry_for_test().auth_wait.get());
}

// R9: a wait recorded after the callback outlives the confirm.
#[cfg(tp2)]
#[tokio::test]
async fn a_newer_wait_survives_confirm() {
    let gw = Gw::new().await;
    gw.backend.shared_entry_for_test().auth_wait.set();
    let owner = gw.session();
    let attempt = approved(&gw, &owner).await;
    gw.backend.note_auth_wait();

    let reply = gw.confirm(&owner, &attempt, "confirm").await;

    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert!(gw.backend.shared_entry_for_test().auth_wait.get());
}

// R10: the other session presents the owner's real attempt id, so only the
// owner compare can refuse it.
#[cfg(tp2)]
#[tokio::test]
async fn another_session_cannot_confirm_or_cancel() {
    let gw = Gw::new().await;
    let owner = gw.session();
    let attempt = approved(&gw, &owner).await;
    let other = gw.session();
    for decision in ["confirm", "cancel"] {
        let reply = gw.confirm(&other, &attempt, decision).await;
        assert_refusal(&reply, StatusCode::NOT_FOUND, "no_sign_in");
    }

    let reply = gw.confirm(&owner, &attempt, "confirm").await;

    assert_eq!(
        reply.status,
        StatusCode::OK,
        "the owner can still confirm: {}",
        reply.body
    );
}

// R11: a cancelled attempt's id cannot approve a later login.
#[cfg(tp2)]
#[tokio::test]
async fn a_stale_attempt_id_cannot_confirm() {
    let gw = Gw::new().await;
    let owner = gw.session();
    let (_, stale) = started(&gw, &owner).await;
    let cancel = gw.confirm(&owner, &stale, "cancel").await;
    assert_eq!(cancel.status, StatusCode::OK, "{}", cancel.body);
    let _later = approved(&gw, &owner).await;

    let reply = gw.confirm(&owner, &stale, "confirm").await;

    assert_refusal(&reply, StatusCode::NOT_FOUND, "no_sign_in");
    assert!(gw.saved().is_none());
}

// R12
#[cfg(tp2)]
#[tokio::test]
async fn confirm_before_the_callback_is_not_ready() {
    let gw = Gw::new().await;
    let owner = gw.session();
    let (_, attempt) = started(&gw, &owner).await;

    let reply = gw.confirm(&owner, &attempt, "confirm").await;

    assert_refusal(&reply, StatusCode::CONFLICT, "sign_in_not_ready");
    assert!(reply.json()["retry_after_secs"].is_u64(), "{}", reply.body);
}

// R13
#[cfg(tp2)]
#[tokio::test]
async fn owner_cancel_discards_the_pending_token() {
    let gw = Gw::new().await;
    let owner = gw.session();
    let attempt = approved(&gw, &owner).await;

    let cancel = gw.confirm(&owner, &attempt, "cancel").await;

    assert_eq!(cancel.status, StatusCode::OK, "{}", cancel.body);
    assert!(gw.saved().is_none(), "nothing saved");
    let again = gw.start(&owner).await;
    assert_eq!(
        again.status,
        StatusCode::OK,
        "the gate is released: {}",
        again.body
    );
}

// R14: a store that refuses the write. Unix only: it removes write access.
#[cfg(tp2)]
#[cfg(unix)]
#[tokio::test]
async fn a_failed_save_discards_the_pending_token() {
    use std::os::unix::fs::PermissionsExt;
    let gw = Gw::new().await;
    let owner = gw.session();
    let attempt = approved(&gw, &owner).await;
    std::fs::set_permissions(gw.store.path(), std::fs::Permissions::from_mode(0o500)).unwrap();

    let reply = gw.confirm(&owner, &attempt, "confirm").await;
    std::fs::set_permissions(gw.store.path(), std::fs::Permissions::from_mode(0o700)).unwrap();

    assert!(
        reply.status.is_server_error() && reply.status != StatusCode::NOT_IMPLEMENTED,
        "{} {}",
        reply.status,
        reply.body
    );
    assert!(gw.saved().is_none());
    let retry = gw.confirm(&owner, &attempt, "confirm").await;
    assert_refusal(&retry, StatusCode::NOT_FOUND, "no_sign_in");
}

// R15: the pending token lives in memory only. The first gateway's flow is
// ended through its own cancel, then a second gateway starts over the same
// issuer and token store. It has no flow, the store holds no token file, and
// the old attempt gets 404. Red if the grant were written at the callback,
// since the file would be there. Expected green on the current code.
#[cfg(tp2)]
#[tokio::test]
async fn restart_drops_the_pending_token() {
    let first = Gw::new().await;
    let attempt = approved(&first, &first.session()).await;
    first
        .backend
        .with_flow(|slot| slot.as_ref().map(|flow| flow.cancel.cancel()))
        .expect("the flow is pending");
    let dir = first.store.path().to_path_buf();

    let second = first.restarted().await;

    assert_eq!(second.store.path(), dir, "the same token store");
    let files = std::fs::read_dir(&dir)
        .expect("the store reads")
        .filter_map(Result::ok)
        .filter(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .ends_with("_tokens.json")
        })
        .count();
    assert_eq!(files, 0, "no token file was written at the callback");
    let reply = second.confirm(&second.session(), &attempt, "confirm").await;
    assert_refusal(&reply, StatusCode::NOT_FOUND, "no_sign_in");
    assert!(second.saved().is_none());
    assert!(second.row().await["sign_in_flow"].is_null());
}

// R16: green on the base and it stays green: no sink, so the exchange saves.
#[cfg(tp2)]
#[tokio::test]
async fn cli_and_startup_flows_still_save_on_exchange() {
    use crate::oauth::client::authorize_tests::{approve, client, token_endpoint};
    let dir = tempfile::tempdir().unwrap();
    let (issuer, _forms) = token_endpoint(Some("access-cli")).await;
    let mut cli = client(dir.path(), Some(&issuer));

    let (outcome, _) = approve(&mut cli, &issuer).await;

    assert_eq!(outcome.expect("the flow completes"), "access-cli");
    assert!(cli.has_valid_token(), "saved and cached on exchange");
}

// Guard order: a caller with no dashboard session learns nothing about which
// backends exist, so a missing one gets the session refusal, not a 404.
#[cfg(tp2)]
#[tokio::test]
async fn a_bearer_admin_probing_a_missing_backend_gets_the_session_refusal() {
    let gw = Gw::new().await;

    let reply = gw.start_named(&Who::BearerOnly, "no-such-backend").await;

    assert_refusal(&reply, StatusCode::FORBIDDEN, "dashboard_session_required");
}

// A4, mutant M19: the wait's compare and its clear share one lock. A failure
// that lands while the clear is parked inside it must wait, and so land after
// the clear and survive it. Check-then-clear with no shared lock erases it.
#[cfg(tp2)]
#[tokio::test]
async fn a_failure_landing_between_check_and_clear_survives() {
    let gw = Gw::new().await;
    let entry = gw.backend.shared_entry_for_test();
    entry.auth_wait.set();
    let seen = entry.auth_wait.generation();
    let (reached, release) = entry.auth_wait.pause.arm();
    let backend = Arc::clone(&gw.backend);
    let clear = tokio::task::spawn_blocking(move || backend.clear_auth_wait_if(seen));
    crate::test_pause::within("the clear reaches its critical section", reached.notified()).await;
    let backend = Arc::clone(&gw.backend);
    let failure = tokio::task::spawn_blocking(move || backend.note_auth_wait());

    release.notify_one();
    clear.await.expect("the clear finished");
    failure.await.expect("the failure was recorded");

    assert!(entry.auth_wait.get(), "the newer wait survives the clear");
}
