// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `/health`, `/livez` and `/readyz` as an orchestrator sees them.
//!
//! Its own file because `router/tests.rs` is over the 800-line ceiling and the
//! gate ratchets.

use axum::http::StatusCode;
use tower::ServiceExt;

use super::create_router;
use super::tests::{
    http_backend_at, test_router_app_state, test_router_app_state_with_auth,
    test_router_app_state_with_backend,
};
use crate::config::AuthConfig;

const PROBES: [&str; 2] = ["/livez", "/readyz"];

async fn get(router: &axum::Router, uri: &str, header: Option<(&str, &str)>) -> StatusCode {
    let mut request = axum::http::Request::builder().method("GET").uri(uri);
    if let Some((name, value)) = header {
        request = request.header(name, value);
    }
    let request = request.body(axum::body::Body::empty()).unwrap();
    router.clone().oneshot(request).await.unwrap().status()
}

#[tokio::test]
async fn health_is_reachable_by_a_probe_and_refused_cross_site() {
    // No exemption. A monitoring probe sends no Origin and passes on the
    // general rules; a web page sends one and is refused like anywhere else,
    // so the boundary is the whole port with no special cases to audit.
    let (state, _store) = test_router_app_state().await;
    let router = create_router(state);

    for path in ["/health", PROBES[0], PROBES[1]] {
        assert_eq!(get(&router, path, None).await, StatusCode::OK, "{path}");
        let page = Some(("origin", "http://attacker.example"));
        assert_eq!(
            get(&router, path, page).await,
            StatusCode::FORBIDDEN,
            "{path}"
        );
    }
}

/// One upstream down must not restart or unready the gateway.
///
/// `/health` still reports it, because that is what it is for; a probe that
/// read it restarted every replica for one flapping backend, and a backend
/// down at deploy time kept every new pod from ever starting.
#[tokio::test]
async fn probes_stay_green_while_health_reports_a_backend_down() {
    let backend = http_backend_at("down", "http://127.0.0.1:9/mcp");
    // Through the health tracker; the breaker route is
    // `health_is_degraded_while_the_breaker_is_open`.
    backend.fail_requests_for_test();
    let (state, _store) = test_router_app_state_with_backend(backend).await;
    let router = create_router(state);

    assert_eq!(
        get(&router, "/health", None).await,
        StatusCode::SERVICE_UNAVAILABLE,
        "precondition: /health reports the failing backend"
    );
    for path in PROBES {
        assert_eq!(get(&router, path, None).await, StatusCode::OK, "{path}");
    }
}

/// The probes are exposed exactly when `/health` is.
///
/// Every shipped config and every operator copy of one lists only `/health`
/// under `public_paths`; a probe that needed its own entry would answer 401 to
/// the kubelet on upgrade, which is the outage this endpoint exists to end.
#[tokio::test]
async fn probes_share_the_exposure_of_health() {
    let auth = |public_paths: Vec<String>| AuthConfig {
        enabled: true,
        bearer_token: Some("probe-secret".to_string()),
        public_paths,
        ..AuthConfig::default()
    };

    let (state, _store) = test_router_app_state_with_auth(&auth(vec!["/health".into()])).await;
    let router = create_router(state);
    for path in PROBES {
        assert_eq!(get(&router, path, None).await, StatusCode::OK, "{path}");
    }

    let (state, _store) = test_router_app_state_with_auth(&auth(Vec::new())).await;
    let router = create_router(state);
    for path in ["/health", PROBES[0], PROBES[1]] {
        assert_eq!(
            get(&router, path, None).await,
            StatusCode::UNAUTHORIZED,
            "{path} must not be public when /health is not"
        );
        let bearer = Some(("authorization", "Bearer probe-secret"));
        assert_eq!(get(&router, path, bearer).await, StatusCode::OK, "{path}");
    }
}

/// R15: on the default public paths a probe that presents a credential the
/// gateway does not accept is refused, like any public path, instead of being
/// served as the anonymous caller. A key that was removed is one the gateway
/// no longer knows, so an unknown bearer stands for it; a Basic header is a
/// scheme the gateway never accepts. The headerless half is the test above.
#[tokio::test]
async fn a_probe_presenting_a_credential_that_does_not_validate_is_refused() {
    let auth = AuthConfig {
        enabled: true,
        bearer_token: Some("probe-secret".to_string()),
        public_paths: vec!["/health".into()],
        ..AuthConfig::default()
    };
    let (state, _store) = test_router_app_state_with_auth(&auth).await;
    let router = create_router(state);
    let presented = [
        ("authorization", "Bearer a-key-since-removed"),
        ("authorization", "Basic dXNlcjpwYXNz"),
    ];
    for path in ["/health", PROBES[0], PROBES[1]] {
        assert_ne!(
            get(&router, path, None).await,
            StatusCode::UNAUTHORIZED,
            "precondition: {path} is public"
        );
        for header in presented {
            assert_eq!(
                get(&router, path, Some(header)).await,
                StatusCode::UNAUTHORIZED,
                "{path} with {}",
                header.1
            );
        }
    }
}

async fn get_json(router: &axum::Router, uri: &str) -> (StatusCode, serde_json::Value) {
    let request = axum::http::Request::builder()
        .method("GET")
        .uri(uri)
        .body(axum::body::Body::empty())
        .unwrap();
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

/// B6 (MIK-7570.BREAKER.1): an open breaker degrades `/health`.
///
/// Tripped through the breaker alone, so the health tracker stays healthy and
/// only `circuit_state` can explain the 503. The probes stay green (#761).
#[tokio::test]
async fn health_is_degraded_while_the_breaker_is_open() {
    let backend = http_backend_at("down", "http://127.0.0.1:9/mcp");
    backend.trip_circuit_breaker_for_test();
    let (state, _store) = test_router_app_state_with_backend(backend).await;
    let router = create_router(state);

    let (status, body) = get_json(&router, "/health").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["status"], "degraded", "{body}");
    for path in PROBES {
        assert_eq!(get(&router, path, None).await, StatusCode::OK, "{path}");
    }
}

/// The control for the test above: the same unstarted backend with its
/// breaker closed is healthy, so the 503 there is the breaker's.
#[tokio::test]
async fn health_is_healthy_with_breaker_closed() {
    let backend = http_backend_at("up", "http://127.0.0.1:9/mcp");
    let (state, _store) = test_router_app_state_with_backend(backend).await;
    let router = create_router(state);

    let (status, body) = get_json(&router, "/health").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "healthy", "{body}");
}

/// B6: the redacted `/ui/api/status` counts an open breaker as degraded, and
/// the same backend closed as healthy, so neither count is a constant.
#[cfg(feature = "webui")]
#[tokio::test]
async fn ui_redacted_status_counts_open_breaker_degraded() {
    let backend = http_backend_at("down", "http://127.0.0.1:9/mcp");
    let (state, _store) = test_router_app_state_with_backend(backend.clone()).await;
    let router = create_router(state);

    let (status, body) = get_json(&router, "/ui/api/status").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["healthy_count"], 1, "closed control: {body}");
    assert_eq!(body["degraded_count"], 0, "closed control: {body}");

    backend.trip_circuit_breaker_for_test();
    let (status, body) = get_json(&router, "/ui/api/status").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["degraded_count"], 1, "{body}");
    assert_eq!(body["healthy_count"], 0, "{body}");
}

/// B6: the wire value of `circuit_state` is the breaker's own lowercase label,
/// before and after the field became typed.
#[test]
fn backend_status_serialises_circuit_state_lowercase() {
    let backend = http_backend_at("wire", "http://127.0.0.1:9/mcp");
    let closed = serde_json::to_value(backend.status()).unwrap();
    assert_eq!(closed["circuit_state"], "closed");
    backend.trip_circuit_breaker_for_test();
    let open = serde_json::to_value(backend.status()).unwrap();
    assert_eq!(open["circuit_state"], "open");
}

/// Renders the `mcp_backend_circuit_state` gauge left by one request.
#[cfg(feature = "metrics")]
fn gauge_after_one_request(backend: &crate::backend::Backend) -> Option<String> {
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    telemetry_metrics::with_local_recorder(&recorder, || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let _ = rt.block_on(backend.request("tools/list", None));
    });
    let rendered = handle.render();
    rendered
        .lines()
        .find(|l| l.starts_with("mcp_backend_circuit_state{"))
        .map(|l| l.rsplit(' ').next().unwrap_or_default().to_owned())
}

/// B6: metrics agree with `/health`. A request refused by the open breaker
/// sets the gauge to 0; a request the closed breaker lets through sets it to 1.
#[cfg(feature = "metrics")]
#[test]
fn metrics_gauge_reads_zero_while_breaker_open() {
    let backend = http_backend_at("gauge", "http://127.0.0.1:9/mcp");
    assert_eq!(gauge_after_one_request(&backend).as_deref(), Some("1"));
    backend.trip_circuit_breaker_for_test();
    assert_eq!(gauge_after_one_request(&backend).as_deref(), Some("0"));
}

/// A backend whose own limiter holds one token (1 rps, burst 1). `admit` runs
/// once per request, outside `with_retry`, so retry cannot spend a token; it is
/// off so its backoff cannot open a refill window between back-to-back calls.
/// An admitted request connects to port 0 and fails at once, after the limiter
/// has already decided. A stall of over a second between calls would refill
/// the bucket, which is why this backend does not use the port-9 address the
/// others do (see the comment on `http_url`); T5 carries the same exposure.
#[cfg(feature = "metrics")]
fn limited_backend() -> crate::backend::Backend {
    let mut failsafe = crate::config::FailsafeConfig::default();
    failsafe.rate_limit.requests_per_second = 1;
    failsafe.rate_limit.burst_size = 1;
    failsafe.retry.max_attempts = 1; // One attempt: `retry.enabled` is retired (MIK-8783).
    let config = crate::config::BackendConfig {
        transport: crate::config::TransportConfig::Http {
            // Port 0 fails at connect on every platform at once. A closed port
            // does not on Windows: there the connect took about two seconds in
            // CI (run 36307786398), and with one token per second the bucket
            // refills during that wait and the next call is admitted.
            http_url: "http://127.0.0.1:0/mcp".to_string(),
            streamable_http: Some(false),
            protocol_version: None,
        },
        enabled: true,
        ..crate::config::BackendConfig::default()
    };
    crate::backend::Backend::new(
        "limited",
        config,
        &failsafe,
        std::time::Duration::from_secs(60),
    )
}

/// F23: a request the backend's own rate limiter refuses is not an open
/// circuit, so the gauge stays 1 while the breaker is closed.
#[cfg(feature = "metrics")]
#[test]
fn metrics_gauge_stays_one_on_a_rate_limit_refusal() {
    let backend = limited_backend();
    // The burst token admits the first request; the second finds the bucket empty.
    assert_eq!(gauge_after_one_request(&backend).as_deref(), Some("1"));
    assert_eq!(gauge_after_one_request(&backend).as_deref(), Some("1"));
}

/// The value of `mcp_backend_rate_limited_total{backend="limited"}` after
/// `calls` run back to back on one runtime inside one recorder, so no refill
/// window opens between them. `None` when the series was never written.
#[cfg(feature = "metrics")]
fn rate_limited_total_after<F, Fut>(calls: F) -> Option<String>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    telemetry_metrics::with_local_recorder(&recorder, || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime")
            .block_on(calls());
    });
    handle
        .render()
        .lines()
        .find(|l| {
            l.starts_with("mcp_backend_rate_limited_total{") && l.contains("backend=\"limited\"")
        })
        .map(|l| l.rsplit(' ').next().unwrap_or_default().to_owned())
}

/// F23b T6: every refusal by the backend's own limiter is counted, on the
/// request path, and nothing else is. One token, three requests: the first is
/// admitted, and the rest meet the empty bucket.
///
/// The counter is compared with the refusals the test observed, not with a
/// fixed 2 (MIK-8292). The limiter refills on the real clock, so a host slow
/// enough to stretch three requests past a second refuses fewer of them. A
/// refill changes both sides alike, so it cannot flip the row; a counter that
/// skips a refusal still does.
#[cfg(feature = "metrics")]
#[test]
fn rate_limited_counter_counts_each_limiter_refusal() {
    let backend = limited_backend();
    let refused = std::cell::Cell::new(0_usize);
    let first_admitted = std::cell::Cell::new(false);
    let total = rate_limited_total_after(|| async {
        for i in 0..3 {
            let outcome = backend.request("tools/list", None).await;
            if matches!(outcome, Err(crate::Error::RateLimited(_))) {
                refused.set(refused.get() + 1);
            } else if i == 0 {
                first_admitted.set(true);
            }
        }
    });
    assert!(
        first_admitted.get(),
        "the burst token admits the first request"
    );
    let refused = refused.get();
    assert!(
        refused >= 1,
        "no request was refused, so nothing was counted"
    );
    assert_eq!(
        total.as_deref(),
        Some(refused.to_string().as_str()),
        "the counter disagrees with the {refused} refusals observed"
    );
}

/// F23b T6b: the notification path is gated by the same `admit`, so its
/// limiter refusal is counted too.
#[cfg(feature = "metrics")]
#[test]
fn rate_limited_counter_counts_a_refused_notification() {
    let backend = limited_backend();
    let refused = std::cell::Cell::new(0_usize);
    let total = rate_limited_total_after(|| async {
        let _ = backend.request("tools/list", None).await;
        // A host slow enough to let the bucket refill admits a notification;
        // that spends the token again, so the next one meets the empty bucket
        // (MIK-8292).
        for _ in 0..5 {
            let outcome = backend.notify("notifications/initialized", None).await;
            if matches!(outcome, Err(crate::Error::RateLimited(_))) {
                refused.set(refused.get() + 1);
                break;
            }
        }
    });
    assert_eq!(refused.get(), 1, "no notification met the empty bucket");
    assert_eq!(total.as_deref(), Some("1"));
}

/// F23b T7: a breaker refusal is not a rate-limit refusal. With the breaker
/// open, requests are refused before the limiter is asked, and the counter
/// stays unwritten.
#[cfg(feature = "metrics")]
#[test]
fn rate_limited_counter_ignores_an_open_breaker() {
    let backend = limited_backend();
    backend.trip_circuit_breaker_for_test();
    let total = rate_limited_total_after(|| async {
        for _ in 0..2 {
            let refused = backend.request("tools/list", None).await;
            assert!(matches!(refused, Err(crate::Error::CircuitOpen { .. })));
        }
    });
    assert_eq!(total, None);
}

/// A capability backend installed the way startup installs it: empty, before
/// the background scan has loaded any directory (MIK-7268).
fn install_unscanned_capabilities(
    state: &std::sync::Arc<super::AppState>,
) -> std::sync::Arc<crate::capability::CapabilityBackend> {
    let backend = std::sync::Arc::new(crate::capability::CapabilityBackend::new(
        "gateway",
        std::sync::Arc::new(crate::capability::CapabilityExecutor::new()),
    ));
    backend.begin_initial_scan();
    state
        .meta_mcp
        .set_capabilities(std::sync::Arc::clone(&backend));
    backend
}

async fn get_text(router: &axum::Router, uri: &str) -> (StatusCode, String) {
    let request = axum::http::Request::builder()
        .method("GET")
        .uri(uri)
        .body(axum::body::Body::empty())
        .unwrap();
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

/// MIK-7268.READY.1: `/readyz` is not ready while the capability catalogue is
/// still loading, and turns ready once the startup scan has finished.
#[tokio::test]
async fn readyz_waits_for_the_initial_capability_scan() {
    let (state, _store) = test_router_app_state().await;
    let capabilities = install_unscanned_capabilities(&state);
    let router = create_router(state);

    let (status, body) = get_text(&router, "/readyz").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body, "capabilities loading");
    assert_eq!(
        get(&router, "/livez", None).await,
        StatusCode::OK,
        "liveness"
    );

    capabilities.mark_initial_scan_complete();
    assert_eq!(get(&router, "/readyz", None).await, StatusCode::OK);
}

/// A scan that keeps failing is not ready and says so: "loading" while the
/// first attempts run, then a fixed "failed to load, retrying" once five
/// attempts have failed, with no error text in it (a probe is often reachable
/// without credentials); only a published scan turns it ready.
#[tokio::test]
async fn readyz_says_failed_to_load_without_an_error_once_five_scan_attempts_have_failed() {
    let (state, _store) = test_router_app_state().await;
    let capabilities = install_unscanned_capabilities(&state);
    let router = create_router(state);

    for _ in 1..=4 {
        capabilities.note_scan_attempt_failed();
    }
    let (status, body) = get_text(&router, "/readyz").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(
        body, "capabilities loading",
        "four failures are still loading"
    );

    capabilities.note_scan_attempt_failed();
    let (status, body) = get_text(&router, "/readyz").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body, "capabilities failed to load, retrying");

    capabilities.mark_initial_scan_complete();
    assert_eq!(get(&router, "/readyz", None).await, StatusCode::OK);
}

/// MIK-7268.READY.2: a backend that is installed but not yet loaded is not
/// folded into healthy. The public body keeps its two fields; the admin view
/// says why.
#[tokio::test]
async fn health_is_degraded_while_capabilities_load() {
    let auth = AuthConfig {
        enabled: true,
        bearer_token: Some("probe-secret".to_string()),
        public_paths: vec!["/health".into()],
        ..AuthConfig::default()
    };
    let (state, _store) = test_router_app_state_with_auth(&auth).await;
    let capabilities = install_unscanned_capabilities(&state);
    let router = create_router(state);

    let (status, body) = get_json(&router, "/health").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["status"], "degraded", "{body}");
    let fields: Vec<&String> = body.as_object().unwrap().keys().collect();
    assert_eq!(fields, ["status", "version"], "public body shape");

    let admin = admin_health(&router).await;
    assert_eq!(admin["capability_backend"]["loaded"], false, "{admin}");

    capabilities.mark_initial_scan_complete();
    let (status, body) = get_json(&router, "/health").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "healthy", "{body}");
    let admin = admin_health(&router).await;
    assert_eq!(admin["capability_backend"]["loaded"], true, "{admin}");
}

/// `MIK-8052`: a sealed task row (its idempotency key unreadable) makes health
/// degraded, with the count in the admin view, and health recovers once the
/// row is gone and re-read. The public body keeps its two fields.
#[tokio::test]
async fn health_is_degraded_while_a_task_row_is_sealed() {
    let auth = AuthConfig {
        enabled: true,
        bearer_token: Some("probe-secret".to_string()),
        public_paths: vec!["/health".into()],
        ..AuthConfig::default()
    };
    let (state, _store) = test_router_app_state_with_auth(&auth).await;
    let tasks = std::sync::Arc::clone(&state.tasks);
    tasks.seal_for_test("task-00000000-0000-4000-8000-000000000000.json");
    let router = create_router(state);

    let (status, body) = get_json(&router, "/health").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["status"], "degraded", "{body}");
    let fields: Vec<&String> = body.as_object().unwrap().keys().collect();
    assert_eq!(fields, ["status", "version"], "public body shape");
    let admin = admin_health(&router).await;
    assert_eq!(admin["task_store"]["sealed_rows"], 1, "{admin}");
    // The operator never hunts: the admin view names the file and the one
    // action that clears it (operator rule, ideal UX).
    let files = admin["task_store"]["sealed_files"].to_string();
    assert!(
        files.contains("task-00000000-0000-4000-8000-000000000000.json"),
        "the sealed file is not named: {admin}"
    );
    let action = admin["task_store"]["action"].as_str().unwrap_or_default();
    assert!(
        action.contains("repair or remove") && action.contains("next expiry sweep"),
        "the clearing action is not stated: {admin}"
    );
    // `MIK-8121.READ.3`: a repaired task reads after the next sweep, so no
    // restart is asked of the operator.
    assert!(
        !action.contains("restart"),
        "the action still asks for a restart: {admin}"
    );

    // No such file: the re-read clears it.
    tasks.reread_sealed().await;
    let (status, body) = get_json(&router, "/health").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let admin = admin_health(&router).await;
    assert_eq!(admin["task_store"]["sealed_rows"], 0, "{admin}");
    assert_eq!(
        admin["task_store"]["sealed_files"],
        serde_json::json!([]),
        "{admin}"
    );
}

async fn admin_health(router: &axum::Router) -> serde_json::Value {
    let request = axum::http::Request::builder()
        .method("GET")
        .uri("/health")
        .header("authorization", "Bearer probe-secret")
        .body(axum::body::Body::empty())
        .unwrap();
    let response = router.clone().oneshot(request).await.unwrap();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

/// MIK-7268.READY.2, the other side: no capability backend configured is not
/// "still loading". Both probes are ready with nothing to wait for.
#[tokio::test]
async fn no_capability_backend_is_ready() {
    let (state, _store) = test_router_app_state().await;
    assert!(state.meta_mcp.get_capabilities().is_none(), "precondition");
    let router = create_router(state);

    assert_eq!(get(&router, "/readyz", None).await, StatusCode::OK);
    assert_eq!(get(&router, "/health", None).await, StatusCode::OK);
}
