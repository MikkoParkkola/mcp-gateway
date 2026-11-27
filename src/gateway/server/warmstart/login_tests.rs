// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A warm start never begins an OAuth login: nobody waits for it, so a browser it opened would go unseen on a
//! headless host and unasked on a desktop. It refreshes a refreshable grant; otherwise it says how to sign in and
//! stops. Only a person's own path (the dashboard, a tool call) opens the browser. This supersedes, for warm start,
//! the earlier rule that a warm start's deadline must leave the login it began open: it begins none.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use super::{WarmStartMode, WarmStartPolicy, warm_start_until_cached};
use crate::backend::tests::login_server::{TokenEndpoint, Upstream, issuing_server_with};
use crate::backend::tests::login_window::{
    Account, Browser, approve, approved_start_full, login_backend, spawn_call, within,
};
use crate::backend::tests::token_lapse::lapse;
use crate::backend::{Backend, BackendRegistry};
use crate::oauth::client::sign_in::SignIn;

/// The sign-in line a warm start logs for a backend that waits on a person.
const SIGN_IN_LINE: &str =
    "Warm start needs an OAuth sign-in for this backend; no login was started";

/// Room for a refresh to answer; the attempts stop on the first authorization wait anyway.
fn policy() -> WarmStartPolicy {
    WarmStartPolicy {
        fast_deadline: Duration::from_secs(30),
        initial_gap: Duration::from_millis(10),
        max_gap: Duration::from_millis(50),
        slow_gap: Duration::from_millis(50),
        attempt_timeout: Duration::from_secs(10),
    }
}

/// Warm `backend` as the warmer does, on this thread, returning every log record it wrote and whether it ended.
fn warm(rt: &tokio::runtime::Runtime, backend: &Arc<Backend>) -> (Vec<serde_json::Value>, bool) {
    let registry = Arc::new(BackendRegistry::new());
    assert!(
        registry.register(Arc::clone(backend)),
        "premise: registered"
    );
    let mut ended = false;
    let logs = crate::test_log_capture::records(|| {
        ended = rt
            .block_on(tokio::time::timeout(
                Duration::from_secs(15),
                warm_start_until_cached(
                    &registry,
                    &backend.name,
                    &policy(),
                    WarmStartMode::Http,
                    &Arc::downgrade(backend),
                ),
            ))
            .is_ok();
    });
    (logs, ended)
}

fn count(logs: &[serde_json::Value], text: &str) -> usize {
    logs.iter().filter(|r| r.to_string().contains(text)).count()
}

/// The warm start opened no browser beyond `opens_before`, reads `state`, logged the sign-in line once (or not at
/// all when `asks` is false), never the generic failure or a login announcement, and ended.
fn assert_waited(
    browser: &Browser,
    opens_before: usize,
    backend: &Backend,
    state: SignIn,
    asks: bool,
    (logs, ended): (Vec<serde_json::Value>, bool),
) {
    assert_eq!(
        browser.opens(),
        opens_before,
        "the warm start opened a browser"
    );
    assert_eq!(
        backend.sign_in(),
        state,
        "the sign-in state after the warm start"
    );
    assert_eq!(
        count(&logs, SIGN_IN_LINE),
        usize::from(asks),
        "the sign-in line: {logs:?}"
    );
    assert_eq!(
        count(&logs, "failed permanently"),
        0,
        "the generic failure line: {logs:?}"
    );
    assert_eq!(
        count(&logs, "initiating authorization flow"),
        0,
        "a login announced: {logs:?}"
    );
    assert!(ended, "the warm start did not end");
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
}

/// A backend that has never signed in, on a fresh issuing server whose token endpoint answers as `token`.
fn never_signed_in(
    rt: &tokio::runtime::Runtime,
    token: TokenEndpoint,
) -> (String, Arc<Backend>, Arc<Browser>, tempfile::TempDir) {
    let origin = rt.block_on(issuing_server_with(3600, Upstream::Plain, token));
    let dir = tempfile::tempdir().unwrap();
    let browser = Browser::new();
    let backend = login_backend(&origin, dir.path(), &browser, Duration::from_secs(5), None);
    (origin, backend, browser, dir)
}

/// B1: no token at all: no browser, never signed in, one sign-in line.
#[test]
fn boot1_a_warm_start_opens_no_browser_and_says_how_to_sign_in() {
    let rt = runtime();
    let (_origin, backend, browser, _dir) = never_signed_in(&rt, TokenEndpoint::Plain);
    assert_waited(
        &browser,
        0,
        &backend,
        SignIn::NeverSignedIn,
        true,
        warm(&rt, &backend),
    );
}

/// A signed-in backend whose stored token is aged to expired, then stopped, so the next start meets it.
fn stopped_with_aged_token(
    rt: &tokio::runtime::Runtime,
    token: TokenEndpoint,
) -> (Arc<Backend>, Arc<Browser>, tempfile::TempDir) {
    rt.block_on(async {
        let (backend, browser, dir) = approved_start_full(
            Upstream::Plain,
            Duration::from_secs(5),
            Account::PerUser,
            token,
        )
        .await;
        lapse(&backend).await;
        within("the stop", backend.stop()).await.expect("stopped");
        (backend, browser, dir)
    })
}

/// B5: a valid token: the warm start fetches the tools, no browser, no sign-in line.
#[test]
fn boot1_a_signed_in_backend_still_warms() {
    let rt = runtime();
    let (backend, browser, _dir) = rt.block_on(approved_start_full(
        Upstream::Plain,
        Duration::from_secs(5),
        Account::PerUser,
        TokenEndpoint::Plain,
    ));
    rt.block_on(async { within("the stop", backend.stop()).await.expect("stopped") });
    let (logs, ended) = warm(&rt, &backend);
    assert!(matches!(backend.sign_in(), SignIn::SignedIn { .. }));
    assert_eq!(browser.opens(), 1, "only the approved login's open");
    assert_eq!(count(&logs, SIGN_IN_LINE), 0, "{logs:?}");
    assert!(
        ended && backend.is_running(),
        "the signed-in backend did not warm"
    );
}

/// B2 (rewrites the earlier warm-start-deadline row): an expired grant with no refresh token: no second browser,
/// Expired, one sign-in line.
#[test]
fn boot1_an_expired_grant_waits_for_a_sign_in_at_warm_start() {
    let rt = runtime();
    let (backend, browser, _dir) = stopped_with_aged_token(&rt, TokenEndpoint::Plain);
    assert_waited(
        &browser,
        1,
        &backend,
        SignIn::Expired,
        true,
        warm(&rt, &backend),
    );
}

static B6_REFRESHES: AtomicUsize = AtomicUsize::new(0);

/// B6: an expired, refreshable grant: the start refreshes it with nobody present: one refresh grant, the new token
/// in use, signed in, no browser, no sign-in line.
#[test]
fn boot1_a_refreshable_grant_refreshes_at_warm_start() {
    let rt = runtime();
    let (backend, browser, _dir) =
        stopped_with_aged_token(&rt, TokenEndpoint::Refreshes(&B6_REFRESHES));
    let before = B6_REFRESHES.load(Ordering::SeqCst);
    let (logs, ended) = warm(&rt, &backend);
    assert_eq!(
        B6_REFRESHES.load(Ordering::SeqCst),
        before + 1,
        "one refresh grant"
    );
    assert_eq!(
        held_access(&rt, &backend),
        "login-window-refreshed",
        "the refreshed token in use"
    );
    assert!(matches!(backend.sign_in(), SignIn::SignedIn { .. }));
    assert_eq!(browser.opens(), 1);
    assert_eq!(count(&logs, SIGN_IN_LINE), 0, "{logs:?}");
    assert!(ended);
}

/// B7: the refresh is refused: no browser, Expired, one sign-in line.
#[test]
fn boot1_a_failed_refresh_at_warm_start_asks_for_a_sign_in() {
    let rt = runtime();
    let (backend, browser, _dir) = stopped_with_aged_token(&rt, TokenEndpoint::RefreshRefused);
    assert_waited(
        &browser,
        1,
        &backend,
        SignIn::Expired,
        true,
        warm(&rt, &backend),
    );
}

/// The access token the backend's newest OAuth client holds.
fn held_access(rt: &tokio::runtime::Runtime, backend: &Backend) -> String {
    let client = backend
        .last_oauth_client
        .lock()
        .clone()
        .expect("a start built a client");
    rt.block_on(async { client.lock().await.cached_token_for_test() })
        .expect("a held token")
        .access_token
}

/// B3: after the warm start that asked for a sign-in, a client's tool call still logs in: one browser, approved.
#[test]
fn boot2_a_request_after_the_warm_start_still_logs_in() {
    let rt = runtime();
    let (_origin, backend, browser, _dir) = never_signed_in(&rt, TokenEndpoint::Plain);
    let _ = warm(&rt, &backend);
    assert_eq!(browser.opens(), 0, "premise: the warm start opened nothing");
    rt.block_on(async {
        let call = spawn_call(&backend);
        let url = browser.opened(1, "the tool call's login").await;
        approve(&url).await;
        within("the tool call", call)
            .await
            .expect("call task")
            .expect("the call answers");
    });
    assert!(matches!(backend.sign_in(), SignIn::SignedIn { .. }));
}

static B8_REFRESHES: AtomicUsize = AtomicUsize::new(0);

/// B8: a request-time start with a refreshable grant refreshes it: no browser.
#[test]
fn boot2_a_request_time_start_refreshes_without_a_browser() {
    let rt = runtime();
    let (backend, browser, _dir) =
        stopped_with_aged_token(&rt, TokenEndpoint::Refreshes(&B8_REFRESHES));
    let before = B8_REFRESHES.load(Ordering::SeqCst);
    rt.block_on(async {
        within("the tool call", spawn_call(&backend))
            .await
            .expect("call task")
            .expect("the call answers after a refresh");
    });
    assert_eq!(
        B8_REFRESHES.load(Ordering::SeqCst),
        before + 1,
        "one refresh grant"
    );
    assert_eq!(held_access(&rt, &backend), "login-window-refreshed");
    assert_eq!(browser.opens(), 1, "a refresh opened a browser");
}

/// B9: a request-time start whose refresh is refused logs in as before: one more browser, approved.
#[test]
fn boot2_a_failed_refresh_at_request_time_still_logs_in() {
    let rt = runtime();
    let (backend, browser, _dir) = stopped_with_aged_token(&rt, TokenEndpoint::RefreshRefused);
    rt.block_on(async {
        let call = spawn_call(&backend);
        let url = browser
            .opened(2, "the login after the refused refresh")
            .await;
        approve(&url).await;
        within("the tool call", call)
            .await
            .expect("call task")
            .expect("the call answers");
    });
    assert_eq!(browser.opens(), 2);
}

/// B10: a stop while the start's refresh hangs ends the start: no login, no browser.
#[test]
fn boot2_a_stop_during_a_start_refresh_ends_it() {
    let rt = runtime();
    let (backend, browser, _dir) = stopped_with_aged_token(&rt, TokenEndpoint::RefreshStalls);
    rt.block_on(async {
        let call = spawn_call(&backend);
        tokio::time::sleep(Duration::from_millis(500)).await;
        within("the stop", backend.stop()).await.expect("stopped");
        let answer = within("the tool call", call).await.expect("call task");
        assert!(
            answer.is_err(),
            "the start went on after a stop: {answer:?}"
        );
    });
    assert_eq!(browser.opens(), 1, "the stopped start opened a login");
}

// B11 (a start refresh past the start's deadline) lives in oauth/client/refresh_flight_start_tests.rs: it reads the
// start's own outcome, which a tool call here would hide behind the request's shorter timeout.

static B14_REFRESHES: AtomicUsize = AtomicUsize::new(0);

/// B14: the start's refresh succeeds, but a stop lands before the start accepts it: the start ends cancelled, no
/// login, the backend not started.
#[test]
fn boot2_a_stop_after_a_start_refresh_answers_ends_it() {
    let rt = runtime();
    let (origin, backend, browser, _dir) =
        never_signed_in(&rt, TokenEndpoint::Refreshes(&B14_REFRESHES));
    rt.block_on(async {
        let first = spawn_call(&backend);
        approve(&browser.opened(1, "the first login").await).await;
        within("the first call", first)
            .await
            .expect("call task")
            .expect("signed in");
        lapse(&backend).await;
        within("the stop", backend.stop()).await.expect("stopped");
        let (reached, release) = crate::transport::start_hook::hold(&origin);
        let held = spawn_call(&backend);
        within("the start's refresh answering", reached.notified()).await;
        within("the stop during the pause", backend.stop())
            .await
            .expect("stopped");
        release.notify_one();
        let answer = within("the held call", held).await.expect("call task");
        assert!(
            answer.is_err(),
            "the start accepted a refresh after a stop: {answer:?}"
        );
    });
    assert_eq!(browser.opens(), 1, "the stopped start opened a login");
    assert!(
        !backend.is_running(),
        "the stopped start marked the backend started"
    );
}
