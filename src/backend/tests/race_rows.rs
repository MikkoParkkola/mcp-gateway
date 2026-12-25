// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! MIK-8258: the two probe-rebuild interleavings MIK-8012 named, driven
//! rather than inferred. RACE.1: a non-interactive rebuild parked past its
//! login check while a call's refresh holds the old transport's OAuth client.
//! RACE.5: a probe whose start was refused by an interactive start in flight,
//! decided only after that start published.

use super::login_window::{Browser, approve, login_backend, spawn_call, variant, within};
use super::*;

/// A token server whose `grant_type=refresh_token` requests wait until the
/// test releases them, counted as they arrive.
#[derive(Default)]
struct RefreshStall {
    arrivals: AtomicUsize,
    released: AtomicBool,
    release: tokio::sync::Notify,
}

impl RefreshStall {
    fn arrivals(&self) -> usize {
        self.arrivals.load(Ordering::SeqCst)
    }

    fn release(&self) {
        self.released.store(true, Ordering::SeqCst);
        self.release.notify_waiters();
    }

    async fn reached(&self, n: usize, what: &str) {
        within(what, async {
            while self.arrivals() < n {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
    }
}

/// Releases the stall when dropped, so a row that fails before its own
/// release cannot leave a refresh parked at the token server.
struct ReleaseOnDrop(Arc<RefreshStall>);

impl Drop for ReleaseOnDrop {
    fn drop(&mut self) {
        self.0.release();
    }
}

/// The background renewer's first check comes one period after its transport
/// connects. While less has passed since the start was spawned, a refresh at
/// the token server cannot be the renewer's. A literal, so the timing gate
/// can read the window; the assertion below ties it to the renewer's period,
/// so a change there breaks the build rather than this premise.
const RENEWER_FIRST_CHECK: Duration = Duration::from_secs(60);
const _: () = assert!(
    RENEWER_FIRST_CHECK.as_nanos() == crate::oauth::OAuthClient::RENEWAL_CHECK_PERIOD.as_nanos(),
    "RENEWER_FIRST_CHECK must equal OAuthClient::RENEWAL_CHECK_PERIOD"
);

/// An authorization server that issues an access token good for `expires_in`
/// seconds plus a refresh token, holding every refresh as `stall` says, and an
/// MCP endpoint at `/mcp` that answers the handshake, `tools/list` and
/// `tools/call`. Returns its origin.
async fn refreshing_server(stall: Arc<RefreshStall>, expires_in: u64) -> String {
    use axum::http::StatusCode;
    use axum::{Json, Router, routing::get, routing::post};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let metadata = json!({
        "issuer": origin,
        "authorization_endpoint": format!("{origin}/authorize"),
        "token_endpoint": format!("{origin}/token"),
        "code_challenge_methods_supported": ["S256"],
    });
    let token = move |axum::Form(form): axum::Form<HashMap<String, String>>| {
        let stall = Arc::clone(&stall);
        async move {
            if form.get("grant_type").map(String::as_str) == Some("refresh_token") {
                stall.arrivals.fetch_add(1, Ordering::SeqCst);
                let released = stall.release.notified();
                if !stall.released.load(Ordering::SeqCst) {
                    released.await;
                }
            }
            Json(json!({
                "access_token": "race-token",
                "token_type": "Bearer",
                "expires_in": expires_in,
                "refresh_token": "race-refresh",
            }))
        }
    };
    let mcp = |Json(request): Json<Value>| async move {
        let Some(id) = request.get("id").cloned() else {
            return (StatusCode::ACCEPTED, Json(Value::Null));
        };
        let body = match request["method"].as_str() {
            Some("initialize") => json!({"jsonrpc": "2.0", "id": id, "result": {
                "protocolVersion": "2025-06-18",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "race-rows", "version": "1"},
            }}),
            Some("tools/list") => json!({"jsonrpc": "2.0", "id": id, "result": {"tools": []}}),
            Some("tools/call") => json!({"jsonrpc": "2.0", "id": id, "result": {
                "content": [{"type": "text", "text": "served"}],
            }}),
            Some("ping") => json!({"jsonrpc": "2.0", "id": id, "result": {}}),
            _ => json!({"jsonrpc": "2.0", "id": id,
                "error": {"code": -32601, "message": "method not found"}}),
        };
        (StatusCode::OK, Json(body))
    };
    let app = Router::new()
        .route(
            "/.well-known/oauth-authorization-server",
            get(move || {
                let body = metadata.clone();
                async move { Json(body) }
            }),
        )
        .route("/token", post(token))
        .route("/mcp", post(mcp));
    tokio::spawn(async move { axum::serve(listener, app).await });
    origin
}

/// The transport the shared slot holds now.
fn pooled(backend: &Backend) -> Option<Arc<dyn Transport>> {
    backend.shared_entry().transport.read().clone()
}

/// Whether the slot holds exactly `expected`; an empty slot is `false`, so a
/// take-first restart fails here and not at an earlier unwrap.
fn still_pooled(backend: &Backend, expected: &Arc<dyn Transport>) -> bool {
    pooled(backend).is_some_and(|now| Arc::ptr_eq(expected, &now))
}

/// Start `backend` interactively in the background.
fn spawn_start(backend: &Arc<Backend>) -> tokio::task::JoinHandle<Result<()>> {
    let backend = Arc::clone(backend);
    tokio::spawn(async move { backend.ensure_started().await })
}

/// A backend on a fresh [`refreshing_server`], started through an approved
/// login, and the instant just before that start was spawned: its renewer
/// cannot check before [`RENEWER_FIRST_CHECK`] has passed since then.
async fn started(
    stall: &Arc<RefreshStall>,
) -> (
    Arc<Backend>,
    Arc<Browser>,
    tempfile::TempDir,
    std::time::Instant,
    String,
) {
    let origin = refreshing_server(Arc::clone(stall), 3600).await;
    let dir = tempfile::tempdir().unwrap();
    let browser = Browser::new();
    let backend = login_backend(&origin, dir.path(), &browser, Duration::from_secs(5), None);
    let spawned = std::time::Instant::now();
    let start = spawn_start(&backend);
    let url = browser.opened(1, "the start opening the browser").await;
    within("the login callback answering", approve(&url)).await;
    within("the start completing with a token", start)
        .await
        .expect("start task")
        .expect("the approved login starts the backend");
    (backend, browser, dir, spawned, origin)
}

/// Who drives the parked rebuild: the health probe (no person waits for it) or a person.
#[derive(Clone, Copy)]
enum Rebuild {
    Probe,
    Person,
}

/// Everything a RACE row holds once its rebuild is parked at the take gate and the call's refresh is stalled.
struct Parked {
    stall: Arc<RefreshStall>,
    _release: ReleaseOnDrop,
    backend: Arc<Backend>,
    browser: Arc<Browser>,
    _dir: tempfile::TempDir,
    spawned: std::time::Instant,
    old: Arc<dyn Transport>,
    gate: Arc<MarkWindowGate>,
    restarting: tokio::task::JoinHandle<Result<RestartOutcome>>,
    call: tokio::task::JoinHandle<Result<JsonRpcResponse>>,
    /// The backend's origin, which keys the start hook.
    origin: String,
}

/// A signed-in backend whose stored token has lapsed; a rebuild driven `by` the probe or a person, parked past its
/// login check; and a call whose refresh is stalled at the token server, holding the credential's flight.
async fn parked_rebuild(by: Rebuild) -> Parked {
    let stall = Arc::new(RefreshStall::default());
    let (backend, browser, dir, spawned, origin) = started(&stall).await;
    let release = ReleaseOnDrop(Arc::clone(&stall));
    let old = pooled(&backend).expect("premise: the backend started");
    within(
        "the stored token lapsing",
        super::token_lapse::lapse(&backend),
    )
    .await;

    let gate = Arc::new(MarkWindowGate::default());
    *backend.restart_take_gate.lock() = Some(Arc::clone(&gate));
    let restarting = {
        let backend = Arc::clone(&backend);
        // Inside the task: a spawn does not inherit the non-interactive scope.
        tokio::spawn(async move {
            match by {
                Rebuild::Probe => {
                    crate::oauth::login_gate::non_interactive(backend.force_restart()).await
                }
                Rebuild::Person => backend.force_restart().await,
            }
        })
    };
    within(
        "the restart reaching its take gate",
        gate.reached.notified(),
    )
    .await;
    assert!(
        !backend.login_gate.in_flight(),
        "premise: the restart passed its login check with none in flight"
    );
    assert_eq!(stall.arrivals(), 0, "premise: no refresh before the call");

    let call = spawn_call(&backend);
    stall
        .reached(1, "the call's refresh stalling at the server")
        .await;
    // The renewer refreshes through the same `refresh_token()` as the call,
    // so the stub cannot tell them apart; its first check can, by time.
    assert!(
        spawned.elapsed() < RENEWER_FIRST_CHECK,
        "premise: the stalled refresh arrived before the renewer could check, so it is the call's"
    );
    Parked {
        stall,
        _release: release,
        backend,
        browser,
        _dir: dir,
        spawned,
        old,
        gate,
        restarting,
        call,
        origin,
    }
}

/// RACE.1: the stored token has lapsed. A non-interactive rebuild passes its
/// login check and parks; a call then refreshes on the pooled transport and
/// stalls at the token server, holding that transport's OAuth client. Once
/// released, the rebuild cannot authorize its replacement, and the pooled
/// transport is the same one, still connected. The call then completes on it.
#[tokio::test]
async fn a_probe_rebuild_leaves_a_transport_whose_token_is_being_refreshed() {
    let Parked {
        stall,
        _release,
        backend,
        browser,
        _dir,
        spawned,
        old,
        gate,
        restarting,
        call,
        origin: _,
    } = parked_rebuild(Rebuild::Probe).await;
    gate.release.notify_one();

    // A hang here names its suspect: the replacement start waiting on the
    // per-credential refresh lock the stalled refresh holds.
    let error = within(
        "the parked restart returning (did the replacement start wait on the \
         per-credential refresh lock the stalled refresh holds?)",
        restarting,
    )
    .await
    .expect("restart task")
    .expect_err("a lapsed token cannot be renewed without a login");
    assert!(
        variant(&error).starts_with("AuthorizationRequired"),
        "the replacement could not authorize: {error:?}"
    );
    assert_eq!(
        stall.arrivals(),
        1,
        "the stalled refresh is the call's alone; the rebuild refreshed nothing"
    );
    assert!(
        spawned.elapsed() < RENEWER_FIRST_CHECK,
        "premise: the renewer still could not have refreshed when that count was read"
    );
    assert!(
        still_pooled(&backend, &old),
        "the rebuild must leave the transport whose token is being refreshed"
    );
    assert!(old.is_connected(), "and it must still be usable");
    assert_eq!(browser.opens(), 1, "the rebuild opened no login");

    stall.release();
    let answer = within("the call parked on the refresh", call)
        .await
        .expect("call task")
        .expect("the refreshed call is served");
    assert_eq!(
        answer.result,
        Some(json!({"content": [{"type": "text", "text": "served"}]})),
        "the call completed on the pooled transport: {answer:?}"
    );
}

/// RACE.2: the same interleaving with a person driving the rebuild. Its start queues behind the call's stalled
/// refresh instead of answering at once, and once that refresh lands, adopts the token it stored: the rebuild
/// succeeds, no second refresh reaches the server, and no login opens.
// Current-thread on purpose: the start hook's AtFlight signal certifies queueing only when the row cannot run until
// the rebuild's task has polled the flight's lock and yielded (the start runs on this runtime: a plain tokio::spawn).
#[tokio::test(flavor = "current_thread")]
async fn a_person_driven_rebuild_adopts_the_refresh_it_queued_behind() {
    let parked = parked_rebuild(Rebuild::Person).await;
    let (queued, _) = crate::transport::start_hook::hold(
        &parked.origin,
        crate::transport::start_hook::Point::AtFlight,
    );
    parked.gate.release.notify_one();
    // Raised in the same poll as the flight's lock, so once this wakes, the rebuild's refresh is queued there. A
    // start that does not queue never raises it, and this wait fails.
    within(
        "the rebuild's refresh queuing on the credential flight",
        queued.notified(),
    )
    .await;
    parked.stall.release();
    let outcome = within(
        "the queued rebuild finishing on the adopted token",
        parked.restarting,
    )
    .await
    .expect("restart task");
    assert!(
        outcome.is_ok(),
        "the rebuild adopts the stored token: {outcome:?}"
    );
    assert_eq!(
        parked.stall.arrivals(),
        1,
        "the rebuild sent no refresh of its own"
    );
    assert_eq!(
        parked.browser.opens(),
        1,
        "no login opened beyond the first sign-in"
    );
    within("the call parked on the refresh", parked.call)
        .await
        .expect("call task")
        .expect("the refreshed call is served");
}

/// RACE.5: an interactive start holds the start lock while its login is
/// pending, so the probe's start is refused as an authorization wait. The
/// probe parks there; the login is approved and the start publishes its
/// transport. Released, the probe must not rebuild: the published transport
/// stays pooled. The token is long-lived, so a rebuild would succeed and
/// replace it.
#[tokio::test]
async fn a_start_that_publishes_while_the_probe_waits_stays_pooled() {
    let stall = Arc::new(RefreshStall::default());
    let origin = refreshing_server(Arc::clone(&stall), 3600).await;
    let dir = tempfile::tempdir().unwrap();
    let browser = Browser::new();
    let backend = login_backend(&origin, dir.path(), &browser, Duration::from_secs(5), None);
    let start = spawn_start(&backend);
    let url = browser.opened(1, "the start opening the browser").await;

    let gate = Arc::new(MarkWindowGate::default());
    *backend.probe_error_gate.lock() = Some(Arc::clone(&gate));
    let probing = {
        let backend = Arc::clone(&backend);
        tokio::spawn(async move { backend.health_probe(Duration::from_secs(5)).await })
    };
    within("the probe's refused start", gate.reached.notified()).await;

    within("the login callback answering", approve(&url)).await;
    within("the start publishing", start)
        .await
        .expect("start task")
        .expect("the approved login starts the backend");
    let published = pooled(&backend).expect("the start published its transport");
    gate.release.notify_one();

    let error = within("the probe", probing)
        .await
        .expect("probe task")
        .expect_err("the probe's own start was refused");
    assert!(
        error.is_authorization_wait(),
        "the probe met the pending login: {error:?}"
    );
    assert!(
        still_pooled(&backend, &published),
        "the probe must not replace the transport the start published"
    );
    assert!(published.is_connected(), "and it must still be usable");
    assert_eq!(
        backend.rebuilds_attempted.load(Ordering::SeqCst),
        0,
        "an authorization wait is no fault to rebuild"
    );
}
