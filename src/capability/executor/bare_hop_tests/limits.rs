// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! How far a read goes, and what a server that fails on the way counts for.

use super::*;

/// The path each request of `site` asked for.
fn targets(site: &Site) -> Vec<String> {
    (site.got().iter())
        .map(|got| got.target().to_owned())
        .collect()
}

/// Two servers that send each other on. The first one sends its first `own`
/// requests on to itself. After ten requests each answers.
async fn ring(own: usize) -> (Site, Site) {
    let there = Arc::new(Mutex::new(String::new()));
    let to = Arc::clone(&there);
    let first = Site::start(move |_, number| match number {
        n if n > 10 => Say::Json("{}"),
        n if n <= own => moved("/again"),
        _ => moved(to.lock().clone()),
    })
    .await;
    let back = first.url("first.test", "/back");
    let second = Site::start(move |_, number| {
        if number > 10 {
            Say::Json("{}")
        } else {
            moved(back.clone())
        }
    })
    .await;
    *there.lock() = second.url("second.test", "/on");
    (first, second)
}

/// Rows 15 and 16: five hops in all, wherever they lead.
#[tokio::test]
async fn the_sixth_redirect_is_the_answer() {
    for own in [0, 3] {
        let (first, second) = ring(own).await;
        let outcome = Tool::get(first.url("first.test", "/start"))
            .call(&plain())
            .await;
        let got = first.got();
        assert_eq!(got[0].header("x-api-key"), Some(KEY), "premise, {own}");
        assert_eq!(first.count() + second.count(), 6, "{own}: {outcome:?}");
        let error = outcome.expect_err("a redirect is no result");
        assert!(error.to_string().contains("returned 302"), "{own}: {error}");
    }
}

/// Row 27: every call has its own five.
#[tokio::test]
async fn a_second_call_has_its_own_hops() {
    let second = Site::start(|got, _| match got.target() {
        "/1" => moved("/2"),
        "/2" => moved("/3"),
        "/3" => moved("/4"),
        "/4" => moved("/5"),
        _ => Say::Json("{}"),
    })
    .await;
    let first = Site::to(second.url("second.test", "/1")).await;
    let (tool, executor) = (Tool::get(first.url("first.test", "/start")), plain());
    for call in 1..=2 {
        let outcome = tool.call(&executor).await;
        assert_eq!(first.count(), call, "premise: {outcome:?}");
        outcome.unwrap_or_else(|e| panic!("call {call}: {e}"));
        assert_eq!(second.count(), 5 * call);
    }
}

/// Row 18: the size limit holds for the other server's answer.
#[tokio::test]
async fn an_answer_of_the_other_server_over_the_limit_is_refused() {
    let long: &'static str =
        Box::leak(format!("\"{}\"", "a".repeat(super::super::client::MAX_ANSWER_BYTES)).into());
    let second = Site::start(move |_, _| Say::Json(long)).await;
    let first = Site::to(second.url("second.test", "/landed")).await;
    let outcome = Tool::get(first.url("first.test", "/start"))
        .call(&plain())
        .await;
    first.asked_once_with_the_key("row 18");
    assert_eq!(second.count(), 1, "the other server is asked");
    let error = outcome.expect_err("too large");
    assert!(
        matches!(error, crate::Error::ResponseTooLarge { .. }),
        "{error}"
    );
}

/// Row 25, with its parts of rows 19 and 28: nobody there, no answer, half an
/// answer. None of it speaks against the service the tool names.
#[tokio::test]
async fn a_failing_second_server_is_not_held_against_the_first() {
    let gone = {
        // port-check: closed again on purpose, so nobody listens there.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        listener.local_addr().expect("addr").port()
    };
    let quiet = Site::start(|_, _| Say::Silent).await;
    let half = Site::start(|_, _| Say::BreaksOff).await;
    for (row, port, other) in [
        ("a", gone, None),
        ("b", quiet.port, Some(&quiet)),
        ("c", half.port, Some(&half)),
    ] {
        let origin = format!("http://second.test:{port}");
        let first = Site::to(format!("{origin}/secret-path?sig=fixture-sig")).await;
        let (tool, executor) = (
            Tool::get(first.url("first.test", "/start")).limit(3),
            plain(),
        );
        for call in 1..=3 {
            let (outcome, effect) = recorded(tool.call(&executor)).await;
            let error = outcome.expect_err(row);
            assert_eq!(first.count(), call, "{row}: {error}");
            if let Some(other) = other {
                assert_eq!(other.count(), call, "{row}: {error}");
            }
            if row == "c" {
                is_protocol(&error, "failed to read the response body", row);
            } else {
                assert!(error.to_string().starts_with(&silent(&origin)), "{error}");
            }
            shows_none_of(&error, &["secret-path", "sig", KEY, "/start"], row);
            assert!(!says_refused(effect.as_ref()), "{row}: {effect:?}");
        }
        assert_eq!(counters(&executor), (0, 0), "{row}");
    }
}

/// Row 33, with its parts of rows 19 and 28: the other server's own fault.
#[tokio::test]
async fn a_fault_of_the_second_server_is_told_as_its_own() {
    for status in [500, 503] {
        let row = status.to_string();
        let second = Site::start(move |_, _| Say::Status(status)).await;
        let first = Site::to(second.url("second.test", "/secret-path?sig=fixture-sig")).await;
        let executor = plain();
        let tool = Tool::get(first.url("first.test", "/start"));
        let (outcome, effect) = recorded(tool.call(&executor)).await;
        first.asked_once_with_the_key(&row);
        assert_eq!(second.count(), 1, "{outcome:?}");
        let error = outcome.expect_err(&row);
        is_protocol(
            &error,
            &answered(&second.origin("second.test"), status),
            &row,
        );
        shows_none_of(&error, &["secret-path", "sig", KEY, "/start"], &row);
        assert_eq!(counters(&executor), (0, 0), "{row}");
        assert!(!says_refused(effect.as_ref()), "{row}: {effect:?}");
    }
}

/// Row 29: silence inside the first origin is tried again from the start.
#[tokio::test]
async fn silence_at_home_after_a_hop_is_tried_again() {
    let first = Site::start(|got, _| match got.target() {
        "/start" => moved("/hop"),
        _ => Say::Silent,
    })
    .await;
    let executor = plain();
    let tool = Tool::get(first.url("first.test", "/start")).limit(3);
    let outcome = tool.call(&executor).await;
    outcome.expect_err("nobody answers");
    let asked = ["/start", "/hop"].repeat(3);
    assert_eq!(targets(&first), asked);
    let keyed = |got: &Got| got.header("x-api-key") == Some(KEY);
    assert!(first.got().iter().all(keyed), "{:?}", first.got());
    assert_eq!(counters(&executor), (0, 1));
}

/// Row 35: half an answer inside the first origin counts against it.
#[tokio::test]
async fn half_an_answer_at_home_after_a_hop_counts() {
    let first = Site::start(|got, _| match got.target() {
        "/start" => moved("/hop"),
        _ => Say::BreaksOff,
    })
    .await;
    let executor = plain();
    let outcome = Tool::get(first.url("first.test", "/start"))
        .call(&executor)
        .await;
    assert_eq!(targets(&first), ["/start", "/hop"], "premise");
    let error = outcome.expect_err("half an answer");
    is_protocol(&error, "failed to read the response body", "row 35");
    assert_eq!(counters(&executor), (0, 1));
}

/// A call sent back to its first server, still bare, meets that service's own
/// fault: it counts as it would have at the start.
#[tokio::test]
async fn a_fault_after_the_way_back_is_the_first_servers_own() {
    for (row, fault, counted) in [
        ("half an answer", Say::BreaksOff, (0, 1)),
        ("status 500", Say::Status(500), (1, 0)),
        ("silence", Say::Silent, (0, 1)),
    ] {
        let back = Arc::new(Mutex::new(String::new()));
        let to = Arc::clone(&back);
        let second = Site::start(move |_, _| moved(to.lock().clone())).await;
        let to = second.url("second.test", "/");
        let first = Site::start(move |got, _| match got.target() {
            "/start" => moved(to.clone()),
            _ => fault.clone(),
        })
        .await;
        *back.lock() = first.url("first.test", "/landed");
        let executor = plain();
        let tool = Tool::get(first.url("first.test", "/start")).limit(3);
        let error = tool.call(&executor).await.expect_err(row).to_string();
        let got = first.got();
        assert_eq!(got[1].target(), "/landed", "premise, {row}: {got:?}");
        assert!(got[1].is_bare(), "{row}: {got:?}");
        assert!(!error.contains("where this service redirects"), "{error}");
        assert_eq!(counters(&executor), counted, "{row}: {error}");
    }
}

/// A server asked bare chose the paced host, not the service the tool names.
#[tokio::test]
async fn a_paced_host_named_by_the_second_server_is_not_held_against_the_first() {
    use crate::capability::pacing::{host_key, seed};
    let third = Site::landing().await;
    let to = third.url("paced-third.test", "/landed");
    let host = host_key(&to).expect("a host");
    // No backend has this number, nor has another test.
    let pace = std::collections::HashMap::from([(host, 30_000)]);
    seed(u64::MAX - 2, &pace);
    let second = Site::to(to).await;
    let first = Site::to(second.url("second.test", "/a")).await;
    let executor = plain();
    let tool = Tool::get(first.url("first.test", "/start"));
    let (outcome, effect) = recorded(tool.call(&executor)).await;
    assert_eq!(second.count(), 1, "premise: {outcome:?}");
    assert_eq!(third.count(), 0, "{outcome:?}");
    let error = outcome.expect_err("paced").to_string();
    assert!(error.contains("error following redirect"), "{error}");
    assert!(says_refused(effect.as_ref()), "{effect:?}");
    assert_eq!(counters(&executor), (0, 0));
}

/// Row 36: the status decides; a body without an end holds nobody up.
#[tokio::test]
async fn a_body_without_an_end_is_not_waited_for() {
    const LIMIT: u64 = 20;
    const WITHIN: Duration = Duration::from_secs(10);
    for status in [404, 500] {
        let row = status.to_string();
        let second = Site::start(move |_, _| Say::Endless(status, None)).await;
        let origin = second.origin("second.test");
        let to = second.url("second.test", "/landed");
        let first = Site::start(move |_, _| Say::Endless(302, Some(to.clone()))).await;
        let tool = Tool::get(first.url("first.test", "/start")).limit(LIMIT);
        let started = std::time::Instant::now();
        let outcome = tool.call(&plain()).await;
        let waited = started.elapsed();
        first.asked_once_with_the_key(&row);
        assert_eq!(second.count(), 1, "{outcome:?}");
        let error = outcome.expect_err(&row);
        let says = if status == 404 {
            refusal_with(&origin, status)
        } else {
            answered(&origin, status)
        };
        is_protocol(&error, &says, &row);
        assert!(waited < WITHIN, "{row}: {waited:?}");
    }
}
