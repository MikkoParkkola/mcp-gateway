// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Reads that reach the other server, and what they bring along: nothing.

use super::*;

const COOKIE: &str = "Cookie: s=fixture-cookie";

/// Kills "any value the tool sends blocks the hop": only header values do. The
/// server writes the caller's search back into the new address, its comma plain
/// or encoded, and the read goes on there.
#[tokio::test]
async fn a_search_written_back_into_the_address_is_no_sent_header() {
    for written in ["/shop?shade=red,blue", "/shop?shade=red%2Cblue"] {
        let shop = Site::landing().await;
        let old = Site::to(shop.url("second.test", written)).await;
        let tool = Tool::get(old.url("first.test", "/old-shop")).config(&[
            "static_params: { shade: [red, blue] }",
            "params: { shade: \"{shade}\" }",
            "styles: { shade: commas }",
        ]);
        let answer = tool.call(&plain()).await;
        old.asked_once_with_the_key(written);
        let asked = old.got()[0].target().to_owned();
        assert_eq!(asked, "/old-shop?shade=red,blue", "premise, {written}");
        let visits = shop.got();
        let [visit] = visits.as_slice() else {
            panic!("{written}: {visits:?}, {answer:?}");
        };
        assert!(visit.target() == written && visit.is_bare(), "{visit:?}");
        assert_eq!(answer.expect("the shop's answer"), json!({}));
    }
}

/// Kills "a tool file that names a body type is no plain read": a GET whose
/// file says that there is no body goes on, and says nothing of a body there.
#[tokio::test]
async fn a_read_whose_file_says_no_body_goes_on() {
    let shop = Site::landing().await;
    let old = Site::to(shop.url("second.test", "/shop")).await;
    let tool = Tool::get(old.url("first.test", "/old-shop"));
    let tool = tool.config(&["body_content_type: none"]);
    let answer = tool.call(&plain()).await;
    old.asked_once_with_the_key("no body");
    assert_eq!(shop.count(), 1, "{answer:?}");
    let visit = &shop.got()[0];
    let told = visit
        .header("content-type")
        .or(visit.header("content-length"));
    assert!(visit.is_bare() && told.is_none(), "{visit:?}");
    answer.expect("the shop's answer");
}

/// The name a request was sent to, over HTTP/1.1 or HTTP/2.
fn asked_for(got: &Got, host: &str) -> bool {
    got.target().contains(host) || got.header("host").is_some_and(|h| h.starts_with(host))
}

/// Row 1, with its part of row 19: every status, as GET and as HEAD.
#[tokio::test]
async fn a_read_arrives_at_another_origin_with_nothing_attached() {
    for method in ["GET", "HEAD"] {
        for status in [301, 302, 303, 307, 308] {
            let row = format!("{method} {status}");
            let second = Site::start(|_, _| Say::Json("{\"ok\":true}")).await;
            let to = second.url("second.test", "/landed?sig=x");
            let first = Site::start(move |_, _| Say::Moved(status, to.clone())).await;
            let tool = Tool::get(first.url("first.test", "/start"))
                .method(method)
                .headers(&[KEYED, COOKIE]);
            let (outcome, effect) = recorded(tool.call(&plain())).await;
            first.asked_once_with_the_key(&row);
            let sent = first.got()[0].header("cookie").map(str::to_owned);
            assert_eq!(sent.as_deref(), Some("s=fixture-cookie"), "premise, {row}");
            let got = second.got();
            assert_eq!(got.len(), 1, "{row}: {outcome:?}");
            assert_eq!(got[0].method(), method, "{row}");
            assert_eq!(got[0].target(), "/landed?sig=x", "{row}");
            assert!(got[0].is_bare(), "{row}: {got:?}");
            let answer = outcome.unwrap_or_else(|e| panic!("{row}: {e}"));
            if method == "GET" {
                assert_eq!(answer, json!({ "ok": true }), "{row}");
            }
            assert!(!says_refused(effect.as_ref()), "{row}: {effect:?}");
        }
    }
}

/// Row 2: back at the first server the key stays away.
#[tokio::test]
async fn a_read_sent_back_to_the_first_origin_stays_bare() {
    let back = Arc::new(Mutex::new(String::new()));
    let to = Arc::clone(&back);
    let second = Site::start(move |_, _| moved(to.lock().clone())).await;
    let to = second.url("second.test", "/");
    let first = Site::start(move |got, _| match got.target() {
        "/start" => moved(to.clone()),
        _ => Say::Json("{}"),
    })
    .await;
    *back.lock() = first.url("first.test", "/landed");
    let outcome = Tool::get(first.url("first.test", "/start"))
        .call(&plain())
        .await;
    let got = first.got();
    assert_eq!(got[0].header("x-api-key"), Some(KEY), "premise");
    assert_eq!(got.len(), 2, "{outcome:?}");
    assert_eq!(got[1].target(), "/landed");
    assert!(got[1].is_bare(), "{got:?}");
    outcome.expect("answered");
}

/// Row 6: inside the first origin the whole request goes on.
#[tokio::test]
async fn a_hop_at_home_keeps_what_the_next_one_drops() {
    let second = Site::landing().await;
    let to = second.url("second.test", "/landed");
    let first = Site::start(move |got, _| match got.target() {
        "/start" => moved("/hop"),
        _ => moved(to.clone()),
    })
    .await;
    let outcome = Tool::get(first.url("first.test", "/start"))
        .headers(&[KEYED, COOKIE, "x-own: fixture-own"])
        .call(&plain())
        .await;
    let got = first.got();
    assert_eq!(got.len(), 2, "premise: {got:?}");
    for one in &got {
        assert_eq!(one.header("x-api-key"), Some(KEY), "{one:?}");
        assert_eq!(one.header("cookie"), Some("s=fixture-cookie"), "{one:?}");
        assert_eq!(one.header("x-own"), Some("fixture-own"), "{one:?}");
    }
    let got = second.got();
    assert_eq!(got.len(), 1, "{outcome:?}");
    assert!(got[0].is_bare(), "{got:?}");
}

/// Row 22: the second address names no previous one, whose query may be signed.
#[tokio::test]
async fn a_bare_hop_names_no_previous_address() {
    let second = Site::start(|got, _| match got.target() {
        "/b" => Say::Json("{}"),
        _ => moved("/b"),
    })
    .await;
    let first = Site::to(second.url("second.test", "/a?sig=fixture-sig")).await;
    let outcome = Tool::get(first.url("first.test", "/start"))
        .call(&plain())
        .await;
    first.asked_once_with_the_key("row 22");
    let got = second.got();
    assert_eq!(got.len(), 2, "{outcome:?}");
    assert_eq!(got[1].target(), "/b");
    assert!(got[1].is_bare(), "{got:?}");
}

/// Row 30 a and b: a relative `Location` belongs to the server that sent it.
#[tokio::test]
async fn a_relative_location_is_read_at_its_own_server() {
    for (location, target) in [("c?sig=x", "/a/c?sig=x"), ("?sig=y", "/a/b?sig=y")] {
        let second = Site::start(move |got, _| match got.target() {
            "/a/b" => moved(location),
            _ => Say::Json("{}"),
        })
        .await;
        let first = Site::to(second.url("second.test", "/a/b")).await;
        let outcome = Tool::get(first.url("first.test", "/start"))
            .call(&plain())
            .await;
        first.asked_once_with_the_key(location);
        let targets: Vec<_> = (second.got().iter())
            .map(|got| got.target().to_owned())
            .collect();
        assert_eq!(targets, ["/a/b", target], "{location}: {outcome:?}");
    }
}

/// Row 30 c: without a scheme it takes the scheme of that server too.
#[tokio::test]
async fn a_location_without_a_scheme_keeps_the_last_one() {
    let port = Arc::new(Mutex::new(0));
    let own = Arc::clone(&port);
    let (other, ca) = Site::start_tls(&["second.test", "third.test"], move |got, _| {
        if got.target().ends_with("/landed") {
            Say::Json("{}")
        } else {
            moved(format!("//third.test:{}/landed", *own.lock()))
        }
    })
    .await;
    *port.lock() = other.port;
    let first = Site::to(format!("https://second.test:{}/a", other.port)).await;
    let outcome = Tool::get(first.url("first.test", "/start"))
        .call(&trusting(&[&ca]))
        .await;
    first.asked_once_with_the_key("row 30 c");
    let got = other.got();
    assert_eq!(got.len(), 2, "{outcome:?}");
    assert!(asked_for(&got[1], "third.test"), "{got:?}");
    outcome.expect("answered over https");
}

/// Row 24, the one that goes on: `Accept` is no secret, also in an address.
#[tokio::test]
async fn an_address_that_repeats_accept_is_followed() {
    let second = Site::landing().await;
    let first = Site::to(second.url("second.test", "/landed?format=application/json")).await;
    let outcome = Tool::get(first.url("first.test", "/start"))
        .headers(&[KEYED, "Accept: application/json"])
        .call(&plain())
        .await;
    first.asked_once_with_the_key("accept");
    assert_eq!(second.count(), 1, "{outcome:?}");
}

/// Row 21: one line tells the hop, by its origin alone.
#[test]
fn the_log_names_the_new_origin_and_no_more() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let ((first, second, outcome), log) =
        crate::test_log_capture::capture_at(tracing::Level::INFO, || {
            runtime.block_on(async {
                let second = Site::landing().await;
                let to = second.url("second.test", "/secret-path?sig=fixture-sig");
                let first = Site::to(to).await;
                let outcome = Tool::get(first.url("first.test", "/start"))
                    .call(&plain())
                    .await;
                (first, second, outcome)
            })
        });
    first.asked_once_with_the_key("row 21");
    assert_eq!(second.count(), 1, "{outcome:?}");
    let origin = second.origin("second.test");
    assert_eq!(
        log.lines().filter(|l| l.contains(&origin)).count(),
        1,
        "{log}"
    );
    for word in ["secret-path", "sig", "fixture", "/start"] {
        assert!(!log.contains(word), "{word}: {log}");
    }
}
