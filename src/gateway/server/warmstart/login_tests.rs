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
use crate::backend::tests::login_window::{Browser, approve, login_backend, spawn_call, within};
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
            // The timeout is built inside the runtime: its timer needs the runtime's driver.
            .block_on(async {
                tokio::time::timeout(
                    Duration::from_secs(15),
                    warm_start_until_cached(
                        &registry,
                        &backend.name,
                        &policy(),
                        WarmStartMode::Http,
                        &Arc::downgrade(backend),
                    ),
                )
                .await
            })
            .is_ok();
    });
    (logs, ended)
}

fn count(logs: &[serde_json::Value], text: &str) -> usize {
    logs.iter().filter(|r| r.to_string().contains(text)).count()
}

/// How many sign-in lines the warm start logged; each must be a WARN naming `backend` and carrying all three facts:
/// a sign-in is needed, no login was started, and the two ways to sign in.
fn sign_in_lines(logs: &[serde_json::Value], backend: &Backend) -> usize {
    let lines: Vec<_> = logs
        .iter()
        .filter(|r| r.to_string().contains(SIGN_IN_LINE))
        .collect();
    for line in &lines {
        assert_eq!(line["level"], "WARN", "the sign-in line's level: {line}");
        assert_eq!(
            line["fields"]["backend"],
            backend.name.as_str(),
            "the sign-in line's backend: {line}"
        );
        let message = line["fields"]["message"].as_str().unwrap_or_default();
        let page = format!("/ui/servers/{}/actions", backend.name);
        for fact in [
            SIGN_IN_LINE,
            page.as_str(),
            "have an MCP client call one of its tools, which opens the login",
        ] {
            assert!(
                message.contains(fact),
                "the sign-in line lacks {fact:?}: {message}"
            );
        }
    }
    lines.len()
}

/// The Overview links to the same pages for the same names (`overview-panels.spec.mjs`).
#[test]
fn the_sign_in_line_names_the_page_of_any_server() {
    let rows = include_str!("../../ui/server_page_paths.json");
    let rows: Vec<serde_json::Value> = serde_json::from_str(rows).unwrap();
    for row in rows {
        let times = row["times"].as_u64().unwrap_or(1);
        let name = row["name"]
            .as_str()
            .unwrap()
            .repeat(usize::try_from(times).unwrap());
        let logs = crate::test_log_capture::records(|| super::retry::log_sign_in_needed(&name));
        assert_eq!(
            count(&logs, row["path"].as_str().unwrap()),
            1,
            "{name}: {logs:?}"
        );
    }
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
        sign_in_lines(&logs, backend),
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

/// B1: no token at all: no browser, never signed in, one sign-in line, and no
/// tools to show.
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
    assert!(!backend.holds_tools_for(None), "tools before the sign-in");
}

/// Whether a signed-in backend's stored token lapses before the restart.
#[derive(Clone, Copy)]
enum Stored {
    Valid,
    Lapsed,
}

/// A backend signed in once by a tool call's login, its stored token kept or lapsed as `stored`, still running, with
/// the issuer's origin.
fn signed_in(
    rt: &tokio::runtime::Runtime,
    token: TokenEndpoint,
    stored: Stored,
) -> (String, Arc<Backend>, Arc<Browser>, tempfile::TempDir) {
    let (origin, backend, browser, dir) = never_signed_in(rt, token);
    rt.block_on(async {
        let first = spawn_call(&backend);
        approve(&browser.opened(1, "the first login").await).await;
        within("the first call", first)
            .await
            .expect("call task")
            .expect("signed in");
        if matches!(stored, Stored::Lapsed) {
            lapse(&backend).await;
        }
    });
    (origin, backend, browser, dir)
}

/// [`signed_in`], then stopped. Returns a FRESH backend over the same token store and browser, as a gateway restart
/// meets it (a stopped backend never starts again), with the issuer's origin.
fn restarted(
    rt: &tokio::runtime::Runtime,
    token: TokenEndpoint,
    stored: Stored,
) -> (String, Arc<Backend>, Arc<Browser>, tempfile::TempDir) {
    let (origin, backend, browser, dir) = signed_in(rt, token, stored);
    rt.block_on(async {
        within("the stop", backend.stop()).await.expect("stopped");
    });
    let fresh = login_backend(&origin, dir.path(), &browser, Duration::from_secs(5), None);
    (origin, fresh, browser, dir)
}

/// [`restarted`] with the stored token lapsed, so the fresh backend's first start meets an expired grant.
fn restarted_with_aged_token(
    rt: &tokio::runtime::Runtime,
    token: TokenEndpoint,
) -> (Arc<Backend>, Arc<Browser>, tempfile::TempDir) {
    let (_origin, backend, browser, dir) = restarted(rt, token, Stored::Lapsed);
    (backend, browser, dir)
}

/// B5: a valid token: the warm start fetches the tools, no browser, no sign-in line.
#[test]
fn boot1_a_signed_in_backend_still_warms() {
    let rt = runtime();
    let (_origin, backend, browser, _dir) = restarted(&rt, TokenEndpoint::Plain, Stored::Valid);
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
    let (backend, browser, _dir) = restarted_with_aged_token(&rt, TokenEndpoint::Plain);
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

/// The access token the test provider issues on a refresh grant.
const REFRESHED: &str = "login-window-refreshed";

/// Send one tool call on `backend` and return the `Authorization` header its MCP server received for it.
fn next_call_carries(rt: &tokio::runtime::Runtime, backend: &Arc<Backend>, origin: &str) -> String {
    let before = crate::backend::tests::login_server::bearers_seen(origin).len();
    rt.block_on(async {
        within("the next tool call", spawn_call(backend))
            .await
            .expect("call task")
            .expect("the call answers");
    });
    let seen = crate::backend::tests::login_server::bearers_seen(origin);
    assert_eq!(
        seen.len(),
        before + 1,
        "the call reached the MCP server once"
    );
    seen.last().cloned().unwrap_or_default()
}

/// B6: an expired, refreshable grant: the start refreshes it with nobody present: one refresh grant, the next
/// request carries the refreshed token to the MCP server, signed in, no browser, no sign-in line.
#[test]
fn boot1_a_refreshable_grant_refreshes_at_warm_start() {
    let rt = runtime();
    let (origin, backend, browser, _dir) =
        restarted(&rt, TokenEndpoint::Refreshes(&B6_REFRESHES), Stored::Lapsed);
    let before = B6_REFRESHES.load(Ordering::SeqCst);
    let (logs, ended) = warm(&rt, &backend);
    assert_eq!(
        B6_REFRESHES.load(Ordering::SeqCst),
        before + 1,
        "one refresh grant"
    );
    assert_eq!(
        next_call_carries(&rt, &backend, &origin),
        format!("Bearer {REFRESHED}"),
        "the next request's token"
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
    let (backend, browser, _dir) = restarted_with_aged_token(&rt, TokenEndpoint::RefreshRefused);
    assert_waited(
        &browser,
        1,
        &backend,
        SignIn::Expired,
        true,
        warm(&rt, &backend),
    );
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

/// B8: a request-time start with a refreshable grant refreshes it: no browser, and the request goes out with the
/// refreshed token.
#[test]
fn boot2_a_request_time_start_refreshes_without_a_browser() {
    let rt = runtime();
    let (origin, backend, browser, _dir) =
        restarted(&rt, TokenEndpoint::Refreshes(&B8_REFRESHES), Stored::Lapsed);
    let before = B8_REFRESHES.load(Ordering::SeqCst);
    // The call that starts the backend is the one that must carry the refreshed token.
    assert_eq!(
        next_call_carries(&rt, &backend, &origin),
        format!("Bearer {REFRESHED}"),
        "the request's token"
    );
    assert_eq!(
        B8_REFRESHES.load(Ordering::SeqCst),
        before + 1,
        "one refresh grant"
    );
    assert_eq!(browser.opens(), 1, "a refresh opened a browser");
}

/// B9: a request-time start whose refresh is refused logs in as before: one more browser, approved.
#[test]
fn boot2_a_failed_refresh_at_request_time_still_logs_in() {
    let rt = runtime();
    let (backend, browser, _dir) = restarted_with_aged_token(&rt, TokenEndpoint::RefreshRefused);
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

static B10_REFRESHES: AtomicUsize = AtomicUsize::new(0);

/// B10: a stop while the start's refresh hangs ends the start: no login, no browser.
#[test]
fn boot2_a_stop_during_a_start_refresh_ends_it() {
    let rt = runtime();
    let (backend, browser, _dir) =
        restarted_with_aged_token(&rt, TokenEndpoint::RefreshStallsCounted(&B10_REFRESHES));
    let before = B10_REFRESHES.load(Ordering::SeqCst);
    rt.block_on(async {
        let call = spawn_call(&backend);
        // The stop lands once the refresh is at the provider, which never answers it.
        within("the start's refresh reaching the provider", async {
            while B10_REFRESHES.load(Ordering::SeqCst) == before {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        within("the stop", backend.stop()).await.expect("stopped");
        let answer = within("the tool call", call).await.expect("call task");
        assert!(
            answer.is_err(),
            "the start went on after a stop: {answer:?}"
        );
    });
    assert_eq!(browser.opens(), 1, "the stopped start opened a login");
}

static B15_REFRESHES: AtomicUsize = AtomicUsize::new(0);

/// B15: a stop ends a start's refresh that is still waiting on the provider. A restart's start meets a lapsed,
/// refreshable grant and refreshes it from a provider that never answers; the stop ends that start, so the restart
/// reports the stop instead of waiting on the provider. (B10 cannot show this: there the call's own bound ends it.)
#[test]
fn boot2_a_stop_ends_an_in_flight_start_refresh() {
    let rt = runtime();
    let (_origin, backend, browser, _dir) = signed_in(
        &rt,
        TokenEndpoint::RefreshStallsCounted(&B15_REFRESHES),
        Stored::Lapsed,
    );
    let before = B15_REFRESHES.load(Ordering::SeqCst);
    rt.block_on(async {
        let restart = {
            let backend = Arc::clone(&backend);
            tokio::spawn(async move { backend.force_restart().await })
        };
        within("the restart's refresh reaching the provider", async {
            while B15_REFRESHES.load(Ordering::SeqCst) == before {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        within("the stop", backend.stop()).await.expect("stopped");
        let outcome = within("the restart ending after the stop", restart)
            .await
            .expect("restart task");
        assert!(
            matches!(outcome, Ok(crate::backend::RestartOutcome::SkippedStopping)),
            "the stop did not end the start's refresh: {outcome:?}"
        );
    });
    assert_eq!(browser.opens(), 1, "the stopped restart opened a login");
}

// B11 (a start refresh past the start's deadline) lives in oauth/client/refresh_flight_start_tests.rs: it reads the
// start's own outcome, which a tool call here would hide behind the request's shorter timeout.

static B14_REFRESHES: AtomicUsize = AtomicUsize::new(0);

/// B14: the start's refresh succeeds, but a stop lands before the start accepts it: the start ends cancelled, no
/// login.
#[test]
fn boot2_a_stop_after_a_start_refresh_answers_ends_it() {
    let rt = runtime();
    let (origin, backend, browser, _dir) = restarted(
        &rt,
        TokenEndpoint::Refreshes(&B14_REFRESHES),
        Stored::Lapsed,
    );
    rt.block_on(async {
        let (reached, release) = crate::transport::start_hook::hold(
            &origin,
            crate::transport::start_hook::Point::AfterRefresh,
        );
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
}

static B16_REFRESHES: AtomicUsize = AtomicUsize::new(0);

/// B16: as B14, but a restart lands instead of a stop. A restart moves the gate's cancel epoch without shutting the
/// backend down, so nothing else refuses the superseded start: only the start's own check after its refresh does,
/// and the held call ends in an error rather than with a superseded start's token.
#[test]
fn boot2_a_restart_after_a_start_refresh_answers_ends_it() {
    let rt = runtime();
    let (origin, backend, browser, _dir) = restarted(
        &rt,
        TokenEndpoint::Refreshes(&B16_REFRESHES),
        Stored::Lapsed,
    );
    rt.block_on(async {
        let (reached, release) = crate::transport::start_hook::hold(
            &origin,
            crate::transport::start_hook::Point::AfterRefresh,
        );
        let held = spawn_call(&backend);
        within("the start's refresh answering", reached.notified()).await;
        // The restart moves the epoch at once, then queues on the start lock the held start owns.
        let epoch = backend.login_gate.epoch();
        let restart = {
            let backend = Arc::clone(&backend);
            tokio::spawn(async move { backend.force_restart().await })
        };
        within("the restart's cancel landing", async {
            while backend.login_gate.epoch() == epoch {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        release.notify_one();
        let answer = within("the held call", held).await.expect("call task");
        assert!(
            answer.is_err(),
            "the start accepted a refresh after a restart: {answer:?}"
        );
        within("the restart", restart)
            .await
            .expect("restart task")
            .expect("the restart rebuilds");
    });
    assert_eq!(browser.opens(), 1, "the superseded start opened a login");
}
