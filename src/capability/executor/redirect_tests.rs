// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Egress-proxy routing, and a blocked redirect as the SSRF refusal.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

#[tokio::test]
async fn a_capability_request_goes_through_its_egress_proxy() {
    let hits = Arc::new(AtomicUsize::new(0));
    let seen: Arc<std::sync::Mutex<Vec<String>>> = Arc::new(std::sync::Mutex::new(Vec::new()));
    let hits_route = Arc::clone(&hits);
    let seen_route = Arc::clone(&seen);
    let app = axum::Router::new().fallback(
        move |uri: axum::http::Uri, headers: axum::http::HeaderMap| {
            let hits = Arc::clone(&hits_route);
            let seen = Arc::clone(&seen_route);
            async move {
                hits.fetch_add(1, Ordering::SeqCst);
                let mut guard = seen
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.push(uri.to_string());
                if let Some(host) = headers
                    .get(axum::http::header::HOST)
                    .and_then(|v| v.to_str().ok())
                {
                    guard.push(host.to_string());
                }
                (axum::http::StatusCode::OK, "ok")
            }
        },
    );
    let listener = tokio::time::timeout(
        crate::test_wait::HANG_BOUND,
        tokio::net::TcpListener::bind("127.0.0.1:0"),
    )
    .await
    .expect("bounded")
    .expect("bind");
    let port = listener.local_addr().expect("addr").port();
    tokio::spawn(async move { axum::serve(listener, app).await });
    let proxy_url = format!("http://127.0.0.1:{port}/");
    let proxy = url::Url::parse(&proxy_url).expect("url");
    let client = super::client::build(Some(&proxy));
    let _sent = tokio::time::timeout(
        crate::test_wait::HANG_BOUND,
        client.get("http://api.capability-fixture.test/x").send(),
    )
    .await
    .expect("bounded");
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "the proxy sees the request once"
    );
    let guard = seen
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    assert!(
        guard
            .iter()
            .any(|s| s.contains("api.capability-fixture.test")),
        "the proxy must see the target host, got: {guard:?}"
    );
}

/// A blocked hop is the SSRF refusal, as on the spec-fetch, backend and
/// OAuth clients, and three in a row leave the capability healthy: a policy
/// refusal is not a sick upstream. Each refusal still reaches the refusal log
/// and the audit record of its call.
#[tokio::test]
async fn a_blocked_redirect_is_the_ssrf_refusal_and_leaves_health_alone() {
    let app = axum::Router::new().route(
        "/",
        axum::routing::get(|| async {
            (
                axum::http::StatusCode::FOUND,
                [(
                    axum::http::header::LOCATION,
                    "http://10.255.255.1/".to_string(),
                )],
            )
        }),
    );
    let port = serve(app).await;
    let client = super::client::build(None);
    let health = crate::failsafe::HealthTracker::new("test");
    let url = format!("http://127.0.0.1:{port}/");
    for _ in 0..3 {
        let outcome = tokio::time::timeout(
            crate::test_wait::HANG_BOUND,
            super::send_with_retry(client.get(&url), &client.redirects, "test", true, &health),
        )
        .await
        .expect("bounded");
        let err = outcome.expect_err("a blocked redirect fails");
        assert!(
            crate::security::ssrf::is_ssrf_refusal(&err),
            "a blocked redirect is the SSRF refusal: {err}"
        );
        assert_eq!(err.to_rpc_code(), -32600, "{err}");
    }
    assert!(
        health.is_healthy(),
        "three refused redirects marked the capability unhealthy"
    );
}

/// Serves `app` on a fresh loopback port and returns the port.
async fn serve(app: axum::Router) -> u16 {
    // port-check: the listener moves into the spawned server and stays bound
    let listener = tokio::time::timeout(
        crate::test_wait::HANG_BOUND,
        tokio::net::TcpListener::bind("127.0.0.1:0"),
    )
    .await
    .expect("bounded")
    .expect("bind");
    let port = listener.local_addr().expect("addr").port();
    tokio::spawn(async move { axum::serve(listener, app).await });
    port
}

/// One capability send to a loopback listener that redirects to `location`,
/// in its own delivery cell: the error and the `response_effect` it records.
async fn redirected(location: &'static str) -> (crate::Error, Option<serde_json::Value>) {
    redirected_in(location, || {}).await
}

/// [`redirected`], with `before` run inside the delivery cell first (to make
/// it a composite step's cell, say).
async fn redirected_in(
    location: &'static str,
    before: impl FnOnce(),
) -> (crate::Error, Option<serde_json::Value>) {
    use crate::gateway::delivery_facts;
    let app = axum::Router::new().route(
        "/",
        axum::routing::get(move || async move {
            (
                axum::http::StatusCode::FOUND,
                [(axum::http::header::LOCATION, location.to_string())],
            )
        }),
    );
    let port = serve(app).await;
    let client = super::client::build(None);
    let health = crate::failsafe::HealthTracker::new("test");
    let url = format!("http://127.0.0.1:{port}/");
    let (outcome, facts) = delivery_facts::scope(async {
        before();
        let outcome = tokio::time::timeout(
            crate::test_wait::HANG_BOUND,
            super::send_with_retry(client.get(&url), &client.redirects, "test", true, &health),
        )
        .await
        .expect("bounded");
        (outcome, delivery_facts::snapshot())
    })
    .await;
    let mut fields = serde_json::Map::new();
    delivery_facts::record_fields(facts.as_ref(), false, &mut fields);
    let error = outcome.expect_err("the redirect is refused");
    (error, fields.get("response_effect").cloned())
}

/// A hop the redirect decision rejects (a private address) is the gateway's
/// refusal: the call's record says `refused`.
#[tokio::test]
async fn a_rejected_redirect_hop_records_refused() {
    let (error, effect) = Box::pin(redirected("http://10.255.255.1/")).await;
    assert_eq!(effect, Some("refused".into()), "{error}");
}

/// A hop that names loopback is refused before the redirect decision
/// (`refuse_loopback_name`, then `refuse_hop`), and recorded once.
#[tokio::test]
async fn a_redirect_naming_loopback_records_refused() {
    let (error, effect) = Box::pin(redirected("http://localhost:9/")).await;
    assert!(
        crate::security::ssrf::is_ssrf_refusal(&error),
        "premise: refused as a destination: {error}"
    );
    assert_eq!(effect, Some("refused".into()), "{error}");
}

/// A request that began on loopback, redirected to cleartext off this
/// machine, is refused, and its record says so.
#[tokio::test]
async fn a_redirect_to_cleartext_off_machine_records_refused() {
    let (error, effect) = Box::pin(redirected("http://93.184.215.14/")).await;
    assert_eq!(effect, Some("refused".into()), "{error}");
}

/// What the caller receives: a hop the destination policy refuses answers the
/// SSRF refusal, and a hop to another origin a refusal that names it.
#[tokio::test]
async fn a_refused_redirect_answers_as_its_kind_does() {
    let (refused, _) = Box::pin(redirected("http://10.255.255.1/")).await;
    assert!(
        crate::security::ssrf::is_ssrf_refusal(&refused),
        "{refused:?}"
    );
    let (other, effect) = Box::pin(redirected("http://93.184.215.14/")).await;
    assert_refused_as_another_origin(&other, "http://93.184.215.14");
    assert_eq!(effect, Some("refused".into()), "{other}");
}

/// `error` is the refusal of a hop to `origin`, which is not the first one.
fn assert_refused_as_another_origin(error: &crate::Error, origin: &str) {
    assert!(matches!(error, crate::Error::Protocol(_)), "{error:?}");
    let refusal = format!("refusing a redirect to another origin, {origin}:");
    assert!(error.to_string().contains(&refusal), "{error}");
}

/// A hop into a paced host has a refusal of its own, a transport error, and
/// records `refused` too.
#[tokio::test]
async fn a_redirect_into_a_paced_host_records_refused() {
    use crate::capability::maps_harness::{Names, executor};
    let yaml = "fulcrum: \"1.0\"\nname: paced_hop\ndescription: d\nschema:\n  input:\n    \
                type: object\nproviders:\n  primary:\n    service: rest\n    rate_limit:\n      \
                interval_ms: 30000\n    config:\n      endpoint: http://paced-hop.test/\n      \
                method: GET\n";
    // Its registration paces the host for as long as the backend lives.
    let paced =
        crate::capability::CapabilityBackend::new("paced", Arc::new(executor(Names::default())));
    let capability = crate::capability::parse_capability(yaml).expect("capability");
    paced.register_capability(capability).expect("registered");
    let (error, effect) = Box::pin(redirected("http://paced-hop.test/")).await;
    assert_eq!(
        error.to_string(),
        "Transport error: test failed: error following redirect"
    );
    assert_eq!(effect, Some("refused".into()));
}

/// A composite's step runs in an unvouched cell: a refused redirect there
/// leaves the plan's record unrefused, for both refused hops.
#[tokio::test]
async fn a_refused_redirect_in_an_unvouched_cell_records_no_refusal() {
    for location in ["http://10.255.255.1/", "http://93.184.215.14/"] {
        let (error, effect) = Box::pin(redirected_in(
            location,
            crate::gateway::delivery_facts::unvouched,
        ))
        .await;
        assert_ne!(effect, Some("refused".into()), "{location}: {error}");
    }
}

/// A streaming body cannot be cloned for a retry, so the send takes its
/// single-attempt path; both refused hops record `refused` there too, each
/// answering as its kind does.
#[tokio::test]
async fn a_single_attempt_rejected_redirect_records_refused() {
    let error = Box::pin(single_attempt_refused("http://10.255.255.1/")).await;
    assert!(crate::security::ssrf::is_ssrf_refusal(&error), "{error:?}");
    let error = Box::pin(single_attempt_refused("http://93.184.215.14/")).await;
    assert_refused_as_another_origin(&error, "http://93.184.215.14");
}

/// One single-attempt send (a streaming body) redirected to `location`: it
/// must record `refused`; the error it answers.
async fn single_attempt_refused(location: &'static str) -> crate::Error {
    use crate::gateway::delivery_facts;
    let app = axum::Router::new().route(
        "/",
        axum::routing::post(move || async move {
            (
                axum::http::StatusCode::FOUND,
                [(axum::http::header::LOCATION, location)],
            )
        }),
    );
    let port = serve(app).await;
    let client = super::client::build(None);
    let health = crate::failsafe::HealthTracker::new("test");
    #[allow(clippy::disallowed_methods, reason = "this row needs such a body")]
    let body = reqwest::Body::wrap_stream(futures::stream::once(async {
        Ok::<_, std::io::Error>(bytes::Bytes::from_static(b"streamed"))
    }));
    let request = client.post(format!("http://127.0.0.1:{port}/")).body(body);
    assert!(
        request.try_clone().is_none(),
        "premise: the body is not cloneable"
    );
    let (outcome, facts) = delivery_facts::scope(async {
        let outcome = tokio::time::timeout(
            crate::test_wait::HANG_BOUND,
            super::send_with_retry(request, &client.redirects, "test", true, &health),
        )
        .await
        .expect("bounded");
        (outcome, delivery_facts::snapshot())
    })
    .await;
    let error = outcome.expect_err("the redirect is refused");
    let mut fields = serde_json::Map::new();
    delivery_facts::record_fields(facts.as_ref(), false, &mut fields);
    assert_eq!(
        fields.get("response_effect"),
        Some(&"refused".into()),
        "{location}: {error}"
    );
    error
}

/// The single-attempt path treats a refused redirect as the retry path does:
/// a policy refusal, so three of them leave the capability healthy.
#[tokio::test]
async fn a_single_attempt_rejected_redirect_leaves_health_alone() {
    let app = axum::Router::new().route(
        "/",
        axum::routing::post(|| async {
            (
                axum::http::StatusCode::FOUND,
                [(axum::http::header::LOCATION, "http://10.255.255.1/")],
            )
        }),
    );
    let port = serve(app).await;
    let client = super::client::build(None);
    let health = crate::failsafe::HealthTracker::new("test");
    for _ in 0..3 {
        #[allow(clippy::disallowed_methods, reason = "this row needs such a body")]
        let body = reqwest::Body::wrap_stream(futures::stream::once(async {
            Ok::<_, std::io::Error>(bytes::Bytes::from_static(b"streamed"))
        }));
        let request = client.post(format!("http://127.0.0.1:{port}/")).body(body);
        let outcome = tokio::time::timeout(
            crate::test_wait::HANG_BOUND,
            super::send_with_retry(request, &client.redirects, "test", true, &health),
        )
        .await
        .expect("bounded");
        outcome.expect_err("the redirect is refused");
    }
    assert!(
        health.is_healthy(),
        "three refused redirects marked the capability unhealthy"
    );
}

/// The `response_effect` a delivery cell holds after one send of `request`
/// through `client`, and how the send ended.
async fn effect_of_send(
    request: reqwest::RequestBuilder,
    redirects: &std::sync::atomic::AtomicU64,
) -> (crate::Result<()>, Option<serde_json::Value>) {
    use crate::gateway::delivery_facts;
    let health = crate::failsafe::HealthTracker::new("test");
    let (outcome, facts) = delivery_facts::scope(async {
        let outcome = tokio::time::timeout(
            crate::test_wait::HANG_BOUND,
            super::send_with_retry(request, redirects, "test", true, &health),
        )
        .await
        .expect("bounded");
        (outcome.map(drop), delivery_facts::snapshot())
    })
    .await;
    let mut fields = serde_json::Map::new();
    delivery_facts::record_fields(facts.as_ref(), false, &mut fields);
    (outcome, fields.get("response_effect").cloned())
}

/// Negative control: a redirect the policy allows is followed, and nothing
/// is recorded as refused. Both the request and its hop name a public-looking
/// host, so both go through the proxy, which answers as the target would: a
/// redirect from `/` to `/ok`, then `ok`. Neither leg is on this machine, so
/// no cleartext rule applies.
#[tokio::test]
async fn an_allowed_redirect_is_followed_and_records_no_refusal() {
    let proxy_listener = tokio::time::timeout(
        crate::test_wait::HANG_BOUND,
        tokio::net::TcpListener::bind("127.0.0.1:0"),
    )
    .await
    .expect("bounded")
    .expect("bind");
    let proxy_port = proxy_listener.local_addr().expect("addr").port();
    let target = axum::Router::new()
        .route(
            "/",
            axum::routing::get(|| async {
                (
                    axum::http::StatusCode::FOUND,
                    [(
                        axum::http::header::LOCATION,
                        "http://capability-fixture.test/ok",
                    )],
                )
            }),
        )
        .route("/ok", axum::routing::get(|| async { "ok" }));
    tokio::spawn(async move { axum::serve(proxy_listener, target).await });
    let proxy = url::Url::parse(&format!("http://127.0.0.1:{proxy_port}/")).expect("proxy url");
    let client = super::client::build(Some(&proxy));
    let (sent, effect) = Box::pin(effect_of_send(
        client.get("http://capability-fixture.test/"),
        &client.redirects,
    ))
    .await;
    assert!(sent.is_ok(), "premise: the send succeeds");
    assert_ne!(effect, Some("refused".into()));
    // Success alone would also accept an unfollowed 302: the body is /ok's.
    let body = client
        .get("http://capability-fixture.test/")
        .send()
        .await
        .expect("sent")
        .text()
        .await
        .expect("body");
    assert_eq!(body, "ok", "the redirect was not followed to /ok");
}

/// Negative control: an ordinary transport failure (a connection closed
/// unanswered) is the backend's, not a gateway refusal, and records no
/// refusal.
#[tokio::test]
async fn an_ordinary_transport_failure_records_no_refusal() {
    // A held listener that closes every connection unanswered: a transport
    // failure on a port no other process can take in between.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = listener.local_addr().expect("addr").port();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            drop(stream);
        }
    });
    let client = super::client::build(None);
    let (sent, effect) = Box::pin(effect_of_send(
        client.get(format!("http://127.0.0.1:{port}/")),
        &client.redirects,
    ))
    .await;
    assert!(sent.is_err(), "premise: the send fails");
    assert_ne!(effect, Some("refused".into()));
}

/// How a composite treats the refused redirect step it ran.
enum StepEnd {
    /// A later step recovered: the refusal is absorbed.
    Absorbed,
    /// The composite ends on this step's refusal.
    Terminal,
}

/// A composite plan (its own cell, unvouched) that runs one step (a fresh,
/// vouched cell) sending to a loopback listener that redirects to
/// `location`, then ends as `end` says: the plan's `response_effect`.
async fn composite_with_refused_step(
    location: &'static str,
    end: StepEnd,
) -> Option<serde_json::Value> {
    use crate::gateway::delivery_facts;
    let app = axum::Router::new().route(
        "/",
        axum::routing::get(move || async move {
            (
                axum::http::StatusCode::FOUND,
                [(axum::http::header::LOCATION, location.to_string())],
            )
        }),
    );
    let port = serve(app).await;
    let client = super::client::build(None);
    let health = crate::failsafe::HealthTracker::new("test");
    let url = format!("http://127.0.0.1:{port}/");
    let facts = delivery_facts::scope(async {
        delivery_facts::unvouched();
        let outcome = delivery_facts::step(async {
            tokio::time::timeout(
                crate::test_wait::HANG_BOUND,
                super::send_with_retry(client.get(&url), &client.redirects, "test", true, &health),
            )
            .await
            .expect("bounded")
        })
        .await;
        outcome.expect_err("the redirect is refused");
        match end {
            StepEnd::Absorbed => {
                delivery_facts::step_absorbed();
                delivery_facts::composite_ended(delivery_facts::CompositeEnd::Succeeded);
            }
            StepEnd::Terminal => {
                delivery_facts::composite_ended(delivery_facts::CompositeEnd::Failed);
            }
        }
        delivery_facts::snapshot()
    })
    .await;
    let mut fields = serde_json::Map::new();
    delivery_facts::record_fields(facts.as_ref(), false, &mut fields);
    fields.get("response_effect").cloned()
}

/// A refused redirect in a composite's step that a later step absorbs leaves
/// the plan unrefused; one the composite ends on marks the plan refused. Both
/// refused hops.
#[tokio::test]
async fn a_refused_redirect_step_marks_the_plan_only_when_it_ends_it() {
    for location in ["http://10.255.255.1/", "http://93.184.215.14/"] {
        let absorbed = Box::pin(composite_with_refused_step(location, StepEnd::Absorbed)).await;
        assert_ne!(absorbed, Some("refused".into()), "{location}: absorbed");
        let terminal = Box::pin(composite_with_refused_step(location, StepEnd::Terminal)).await;
        assert_eq!(terminal, Some("refused".into()), "{location}: terminal");
    }
}

/// Answers every name with one private address.
/// Answers every name with a private address, counting its lookups.
struct PrivateAnswer(std::sync::Arc<std::sync::atomic::AtomicUsize>);

impl crate::security::ssrf::HostResolver for PrivateAnswer {
    fn lookup(
        &self,
        _host: &str,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = crate::Result<Vec<std::net::IpAddr>>> + Send + '_>,
    > {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async { Ok(vec![std::net::IpAddr::from([10, 0, 0, 1])]) })
    }
}

/// A hop to another NAME is refused before that name is looked up, and the
/// call records `refused`. A name the address pin itself refuses:
/// `ssrf_denial_tests`.
#[tokio::test]
async fn a_redirect_to_another_name_is_refused_before_a_lookup() {
    let app = axum::Router::new().route(
        "/",
        axum::routing::get(|| async {
            (
                axum::http::StatusCode::FOUND,
                [(axum::http::header::LOCATION, "https://private-host.test/x")],
            )
        }),
    );
    let port = serve(app).await;
    let lookups = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let client = super::client::build_over(|| {
        reqwest::Client::builder().no_proxy().dns_resolver(
            crate::security::ssrf::PinningResolver::new(PrivateAnswer(std::sync::Arc::clone(
                &lookups,
            )))
            .with_policy(crate::security::ssrf::DestinationPolicy::Public),
        )
    });
    // A server answered the first hop, so the refused hop is one Failed
    // send: only the client's own redirect count tells it from an unsent one.
    let took = std::time::Duration::from_millis(7);
    crate::gateway::send_timer_seam::inject(took);
    let ((sent, effect), notes) = crate::gateway::with_dispatch_scope(Box::pin(effect_of_send(
        client.get(format!("http://127.0.0.1:{port}/")),
        &client.redirects,
    )))
    .await;
    crate::gateway::send_timer_seam::clear();
    let error = sent.expect_err("the hop is refused");
    assert_refused_as_another_origin(&error, "https://private-host.test");
    assert_eq!(
        lookups.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "the hop's name was looked up"
    );
    assert_eq!(effect, Some("refused".into()));
    assert_eq!(
        notes.backend_sample(),
        Some((took, crate::counters::End::Failed))
    );
}

/// Latency row 23c(b): a public hop answered 302 to a denied address. A
/// server did answer, so the refused redirect notes one send, Failed.
#[tokio::test]
async fn a_refused_redirect_hop_notes_a_failed_send() {
    use crate::counters::End;
    use crate::gateway::{send_timer_seam as seam, with_dispatch_scope};
    let app = axum::Router::new().route(
        "/",
        axum::routing::get(|| async {
            (
                axum::http::StatusCode::FOUND,
                [(axum::http::header::LOCATION, "http://10.255.255.1/")],
            )
        }),
    );
    let port = serve(app).await;
    let client = super::client::build(None);
    let health = crate::failsafe::HealthTracker::new("test");
    let url = format!("http://127.0.0.1:{port}/");
    let send = std::time::Duration::from_millis(7);
    seam::inject(send);
    let (outcome, notes) = with_dispatch_scope(tokio::time::timeout(
        crate::test_wait::HANG_BOUND,
        super::send_with_retry(client.get(&url), &client.redirects, "test", true, &health),
    ))
    .await;
    seam::clear();
    let err = outcome
        .expect("bounded")
        .expect_err("a blocked redirect fails");
    assert!(crate::security::ssrf::is_ssrf_refusal(&err), "{err}");
    assert_eq!(notes.backend_sample(), Some((send, End::Failed)));
}
