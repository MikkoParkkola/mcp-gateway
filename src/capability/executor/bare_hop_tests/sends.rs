// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Rows that need a start, a limit or a signature no tool file gives: the send
//! itself, told to decide on the redirects.

use super::super::client::{Hops, MAX_ANSWER_BYTES, build_over, send_attempts};
use super::super::sigv4::{Keys, Signer};
use super::*;
use crate::failsafe::HealthTracker;

/// Sends `request`, which goes through a client that follows nothing.
async fn send(
    request: reqwest::RequestBuilder,
    health: &HealthTracker,
    attempts: u32,
    signer: Option<&Signer>,
) -> crate::Result<reqwest::Response> {
    bounded(send_attempts(
        request,
        Hops::Here,
        "Request",
        true,
        health,
        attempts,
        MAX_ANSWER_BYTES,
        signer,
    ))
    .await
}

/// A keyed GET over `executor`'s client without redirects.
fn keyed(executor: &CapabilityExecutor, url: String) -> reqwest::RequestBuilder {
    executor.client.paced.get(url).header("x-api-key", KEY)
}

/// Row 3: a signature is for one address, and goes to no other.
#[tokio::test]
async fn a_signed_read_goes_on_without_its_signature() {
    const SIGNED: [&str; 4] = [
        "authorization",
        "x-amz-date",
        "x-amz-security-token",
        "referer",
    ];
    let second = Site::start(|got, _| match got.target() {
        "/a" => moved("/b"),
        _ => Say::Json("{}"),
    })
    .await;
    let first = Site::to(second.url("second.test", "/a")).await;
    let signer = Signer {
        keys: Keys {
            id: "fixture-id".to_owned(),
            secret: "fixture-signing".to_owned(),
            token: Some("fixture-session".to_owned()),
        },
        scope: "us-east-1/kms".to_owned(),
    };
    let executor = plain();
    let request = executor.client.paced.get(first.url("first.test", "/start"));
    let outcome = send(request, &HealthTracker::new("t"), 1, Some(&signer)).await;
    let got = first.got();
    assert_eq!(got.len(), 1, "premise");
    for name in &SIGNED[..3] {
        assert!(got[0].header(name).is_some(), "premise, {name}");
    }
    let got = second.got();
    assert_eq!(got.len(), 2, "{outcome:?}");
    for one in &got {
        for name in SIGNED {
            assert!(one.header(name).is_none(), "{name}: {one:?}");
        }
    }
}

/// Row 9: from a protected address nothing goes on in cleartext, at whichever
/// hop.
#[tokio::test]
async fn a_protected_read_does_not_go_on_in_cleartext() {
    let open = Site::landing().await;
    let to = open.url("second.test", "/landed");
    let (tls, ca) = Site::start_tls(&["first.test", "second.test"], move |_, _| {
        moved(to.clone())
    })
    .await;
    let local = Site::to(open.url("second.test", "/landed")).await;
    let plain_start = Site::to(format!("https://second.test:{}/a", tls.port)).await;
    let executor = trusting(&[&ca]);
    for (row, url, site) in [
        ("https", format!("https://first.test:{}/", tls.port), &tls),
        ("this machine", local.url("127.0.0.1", "/"), &local),
        (
            "at the second hop",
            plain_start.url("first.test", "/"),
            &plain_start,
        ),
    ] {
        let outcome = send(keyed(&executor, url), &HealthTracker::new("t"), 1, None).await;
        assert_eq!(
            site.got()[0].header("x-api-key"),
            Some(KEY),
            "premise, {row}"
        );
        assert_eq!(open.count(), 0, "{row}");
        let error = outcome.expect_err(row);
        is_protocol(&error, &refusal(&open.origin("second.test")), row);
    }
    assert_eq!(
        tls.count(),
        2,
        "premise: the third start got to its second hop"
    );
}

/// Row 11: the name is looked up through the pin, once per call.
#[tokio::test]
async fn a_name_for_a_blocked_address_is_not_asked() {
    use crate::security::ssrf::{DestinationPolicy, PinningResolver};
    let inner = Inner::default();
    let client = build_over(|| {
        reqwest::Client::builder().no_proxy().dns_resolver(
            PinningResolver::new(inner.clone()).with_policy(DestinationPolicy::Public),
        )
    });
    let first = Site::to("https://inner.test/landed").await;
    let health = HealthTracker::new("t");
    for call in 1..=3 {
        let request = client.paced.get(first.url("127.0.0.1", "/"));
        let (outcome, effect) = recorded(send(request, &health, 3, None)).await;
        assert_eq!(first.count(), call, "premise");
        let lookups = inner.0.load(std::sync::atomic::Ordering::SeqCst);
        assert_eq!(lookups, call, "{outcome:?}");
        is_protocol(&outcome.expect_err("blocked"), "SSRF blocked", "row 11");
        assert!(says_refused(effect.as_ref()), "{effect:?}");
    }
    let health = health.metrics();
    assert_eq!((health.success_count, health.failure_count), (0, 0));
}

/// Row 17: all hops share one limit. With a limit each, both calls succeed,
/// after two delays.
#[tokio::test]
async fn every_hop_runs_on_the_same_limit() {
    const LIMIT: Duration = Duration::from_secs(10);
    const DELAY: Duration = Duration::from_secs(6);
    let late = |say: Say| Say::After(DELAY, Box::new(say));
    let second = Site::start(move |_, _| late(Say::Json("{}"))).await;
    let away = second.url("second.test", "/landed");
    let first = Site::start(move |got, _| {
        late(match got.target() {
            "/away" => moved(away.clone()),
            "/home" => moved("/hop"),
            _ => Say::Json("{}"),
        })
    })
    .await;
    let client = plain().client.paced;
    for (path, says) in [
        ("/away", silent(&second.origin("second.test"))),
        ("/home", "Transport error: Request failed: ".to_owned()),
    ] {
        let request = client.get(first.url("first.test", path)).timeout(LIMIT);
        let outcome = send(request, &HealthTracker::new("t"), 1, None).await;
        let error = outcome.expect_err(path).to_string();
        assert!(error.starts_with(&says), "{path}: {error}");
    }
    assert_eq!(second.count(), 1, "premise: the hop was made");
    let got = first.got();
    let at_home = got.iter().filter(|got| got.target() == "/hop").count();
    assert_eq!(at_home, 1, "premise: and the one at home: {got:?}");
}

/// Row 26: a second try starts with all its hops, although the first one spent
/// a hop before the silence.
#[tokio::test]
async fn a_second_try_has_its_own_hops() {
    let second = Site::start(|got, _| match got.target() {
        "/1" => moved("/2"),
        "/2" => moved("/3"),
        "/3" => moved("/4"),
        "/4" => moved("/5"),
        _ => Say::Json("{}"),
    })
    .await;
    let to = second.url("second.test", "/1");
    let first = Site::start(move |_, number| match number {
        1 => moved("/wait"),
        2 => Say::Silent,
        _ => moved(to.clone()),
    })
    .await;
    let client = plain().client.paced;
    let request = client
        .get(first.url("first.test", "/start"))
        .timeout(Duration::from_secs(10));
    let outcome = send(request, &HealthTracker::new("t"), 2, None).await;
    let got = first.got();
    let asked: Vec<_> = got.iter().map(Got::target).collect();
    assert_eq!(asked, ["/start", "/wait", "/start"], "premise: {outcome:?}");
    let answer = outcome.expect("answered at the second try");
    assert!(answer.status().is_success(), "{answer:?}");
    assert_eq!(second.count(), 5);
}
