// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Row 24, with its parts of rows 19, 20 and 28: a server that writes a header
//! value it was sent into the new address. The hop is refused and the address
//! not shown.

use super::*;

/// A header a tool sends, and where the first server puts it.
struct Copied {
    row: &'static str,
    header: &'static str,
    host: &'static str,
    target: &'static str,
    /// What the error must not show.
    value: &'static str,
}

const fn copied(
    row: &'static str,
    header: &'static str,
    target: &'static str,
    value: &'static str,
) -> Copied {
    Copied {
        row,
        header,
        host: "second.test",
        target,
        value,
    }
}

/// Every kind a cleartext server may be sent.
const KINDS: [Copied; 8] = [
    copied("a whole", KEYED, "/l?k=fixture-key", KEY),
    copied(
        "b encoded",
        "x-api-key: fix+ture/key=",
        "/l?k=fix%2Bture%2Fkey%3D",
        "fix%2Bture",
    ),
    copied(
        "d words",
        "x-note: alfa beta gamma",
        "/l?n=alfa%20beta%20gamma",
        "alfa",
    ),
    copied(
        "e hyphens",
        "x-api-key: ab12-cd34-ef56",
        "/l?k=ab12-cd34-ef56",
        "ab12",
    ),
    copied(
        "f dots",
        "x-api-key: ab12.cd34.ef56",
        "/l?k=ab12.cd34.ef56",
        "ab12",
    ),
    copied(
        "g cookie",
        "Cookie: s=fixture-cookie; theme=dark",
        "/l?c=fixture-cookie",
        "fixture-cookie",
    ),
    Copied {
        row: "h host",
        header: "x-api-key: Fixture-Key",
        host: "fixture-key.second.test",
        target: "/l",
        value: KEY,
    },
    copied(
        "i agent",
        "User-Agent: fixture-agent",
        "/l?ua=fixture-agent",
        "fixture-agent",
    ),
];

/// Three calls of `tool`: each refused and recorded so, none shown, none
/// counted for or against the service.
async fn stays_hidden(
    tool: &Tool,
    executor: &CapabilityExecutor,
    (first, second): (&Site, &Site),
    (row, header, value): (&str, &str, &str),
) {
    let (name, sent) = header.split_once(": ").expect("a header line");
    for call in 1..=3 {
        let (outcome, effect) = recorded(tool.call(executor)).await;
        let got = first.got();
        assert_eq!(got.len(), call, "premise, {row}: {outcome:?}");
        assert_eq!(got[call - 1].header(name), Some(sent), "premise, {row}");
        assert_eq!(second.count(), 0, "{row}");
        let error = outcome.expect_err(row);
        is_protocol(&error, HIDDEN, row);
        shows_none_of(&error, &[value, "second.test", "/start"], row);
        assert!(says_refused(effect.as_ref()), "{row}: {effect:?}");
    }
    assert_eq!(counters(executor), (0, 0), "{row}");
    assert!(executor.is_healthy(), "{row}");
}

#[tokio::test]
async fn a_sent_value_in_the_new_address_refuses_the_hop_unnamed() {
    for kind in KINDS {
        is_hidden(kind).await;
    }
}

/// `kind`, sent by a read and put into the new address.
async fn is_hidden(kind: Copied) {
    let second = Site::landing().await;
    let first = Site::to(second.url(kind.host, kind.target)).await;
    let tool = Tool::get(first.url("first.test", "/start")).headers(&[kind.header]);
    let seen = (kind.row, kind.header, kind.value);
    stays_hidden(&tool, &plain(), (&first, &second), seen).await;
}

#[tokio::test]
async fn a_quoted_cookie_is_known_without_its_quotes() {
    is_hidden(copied(
        "j quoted cookie",
        "Cookie: s=\"fixture-cookie\"; theme=dark",
        "/l?c=fixture-cookie",
        "fixture-cookie",
    ))
    .await;
}

#[tokio::test]
async fn a_quoted_cookie_is_not_cut_at_its_semicolon() {
    is_hidden(copied(
        "k semicolon",
        "Cookie: s=\"fixture; cookie\"; theme=dark",
        "/l?c=fixture%3B%20cookie",
        "fixture%3B",
    ))
    .await;
}

#[tokio::test]
async fn a_plus_in_the_new_address_counts_as_a_space() {
    is_hidden(copied(
        "l plus",
        "x-note: alfa beta gamma",
        "/l?n=alfa+beta+gamma",
        "alfa",
    ))
    .await;
}

/// The client refuses these two itself, and its refusal names a host.
#[tokio::test]
async fn a_refused_write_shows_no_host_with_a_sent_value() {
    let second = Site::landing().await;
    let first = Site::to(second.url("fixture-key.second.test", "/l")).await;
    let tool = Tool::get(first.url("first.test", "/start")).method("POST");
    stays_hidden(&tool, &plain(), (&first, &second), ("write", KEYED, KEY)).await;
}

#[tokio::test]
async fn a_refused_keyed_read_shows_no_host_with_its_key() {
    const TOKEN: &str = "fixture-token";
    let second = Site::landing().await;
    let first = Site::to(second.url("fixture-token.second.test", "/l")).await;
    let tool =
        Tool::get(first.url("first.test", "/start")).config(&["params: { token: fixture-token }"]);
    stays_hidden(&tool, &plain(), (&first, &second), ("read", KEYED, TOKEN)).await;
    assert!(first.got()[0].target().contains(TOKEN), "premise");
}

/// Only a redirect is looked at: a 201 says where the new thing is, and stays
/// the answer wherever that is.
#[tokio::test]
async fn a_created_answer_stays_one_whatever_its_location_repeats() {
    let second = Site::landing().await;
    let to = second.url("fixture-key.second.test", "/made");
    let first = Site::start(move |_, _| Say::Made(to.clone())).await;
    let executor = plain();
    let tool = Tool::get(first.url("first.test", "/start")).method("POST");
    let (outcome, effect) = recorded(tool.call(&executor)).await;
    first.asked_once_with_the_key("201");
    assert_eq!(second.count(), 0, "{outcome:?}");
    assert_eq!(outcome.expect("answered"), json!({ "made": true }));
    assert!(!says_refused(effect.as_ref()), "{effect:?}");
    assert_eq!(counters(&executor), (1, 0));
}

/// A paced call gets the redirect as its answer. Neither its error nor the log
/// shows the host, and the log of a refused write does not either.
#[test]
fn neither_error_nor_log_shows_a_host_with_a_sent_value() {
    use crate::capability::pacing::{host_key, seed};
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let ((outcomes, asked), log) =
        crate::test_log_capture::capture_at(tracing::Level::INFO, || {
            runtime.block_on(async {
                let second = Site::landing().await;
                let first = Site::to(second.url("fixture-key.second.test", "/l")).await;
                let paced = first.url("paced-copy.test", "/start");
                let host = host_key(&paced).expect("a host");
                // No backend has this number, nor has another test.
                let pace = std::collections::HashMap::from([(host, 30_000)]);
                seed(u64::MAX - 1, &pace);
                let write = Tool::get(first.url("first.test", "/start")).method("POST");
                let outcomes = [
                    ("paced", Tool::get(paced).call(&plain()).await),
                    ("write", write.call(&plain()).await),
                ];
                (outcomes, (first.count(), second.count()))
            })
        });
    assert_eq!(asked, (2, 0), "{outcomes:?}");
    for (row, outcome) in outcomes {
        let error = outcome.expect_err(row);
        is_protocol(&error, HIDDEN, row);
        shows_none_of(&error, &[KEY, "second.test"], row);
    }
    assert!(!log.to_lowercase().contains(KEY), "{log}");
}

/// A call over TLS, which a sign-in needs, with one header line and perhaps a
/// line of `config`. The first server sends it on to `host` and `target`.
async fn over_tls(
    (header, config): (&str, &str),
    (host, target): (&str, &str),
) -> (Tool, CapabilityExecutor, Site, Site) {
    let (second, second_ca) = Site::start_tls(&["second.test", host], |_, _| Say::Json("{}")).await;
    let to = format!("https://{host}:{}{target}", second.port);
    let (first, ca) = Site::start_tls(&["first.test"], move |_, _| moved(to.clone())).await;
    let tool = Tool::get(format!("https://first.test:{}/start", first.port))
        .headers(&[header])
        .config(&[config]);
    (tool, trusting(&[&ca, &second_ca]), first, second)
}

/// Each row is its name, a header line, a line of `config`, where the first
/// server sends the call, and the key. All run, so that a failure names each.
async fn all_hidden(rows: &[[&str; 6]]) {
    use futures::FutureExt as _;
    let mut wrong = Vec::new();
    for &[row, header, config, host, target, key] in rows {
        let seen = async {
            let (tool, executor, first, second) = over_tls((header, config), (host, target)).await;
            let what = (row, header, key);
            stays_hidden(&tool, &executor, (&first, &second), what).await;
        };
        let seen = std::panic::AssertUnwindSafe(Box::pin(seen));
        if seen.catch_unwind().await.is_err() {
            wrong.push(row);
        }
    }
    assert!(wrong.is_empty(), "{wrong:?}");
}

/// A key counts at any length.
#[tokio::test]
async fn a_short_key_in_the_new_address_is_known_too() {
    let bearer = "Authorization: Bearer abc1234";
    let cookie = "Cookie: s=abc1234; theme=dark";
    let (query, host) = ("params: { token: abc1234 }", "abc1234.second.test");
    let (to, key) = ("/l?k=abc1234", "abc1234");
    all_hidden(&[
        ["bearer", bearer, "", "second.test", to, key],
        ["cookie", cookie, "", "second.test", to, key],
        ["api key", "x-api-key: abc1234", "", "second.test", to, key],
        ["query", KEYED, query, host, "/l", key],
    ])
    .await;
}

/// A server can copy the value of a parameter without its name and quotes.
#[tokio::test]
async fn a_parameter_of_a_sign_in_is_known_by_its_value() {
    let quoted = "Authorization: Token token=\"fixture-key\"";
    let short = "Authorization: Custom token=abc1234";
    let two = "Authorization: Custom token=\"abc1234\", id=\"zz99\"";
    let spaced = "Authorization: Custom token=\"ab, 1234\", id=\"zz99\"";
    let padded = "Authorization: Custom token=YWJjZA==";
    let (host, to) = ("second.test", "/l?k=abc1234");
    all_hidden(&[
        ["quoted", quoted, "", host, "/l?k=fixture-key", KEY],
        ["short", short, "", host, to, "abc1234"],
        ["two", two, "", host, to, "abc1234"],
        ["spaced", spaced, "", host, "/l?k=ab%2C%201234", "1234"],
        ["padded", padded, "", host, "/l?k=YWJjZA%3D%3D", "YWJjZA"],
    ])
    .await;
}

/// Spaces may stand around the `=`. An escaped quote does not end a value, which
/// counts as it is written.
#[tokio::test]
async fn a_parameter_is_known_in_every_way_to_write_it() {
    let around = "Authorization: Custom token = \"abc, 12345\"";
    let behind = "Authorization: Custom token= abc1234";
    let escaped = "Authorization: Custom token=\"ab\\\"c, 1234\"";
    let host = "second.test";
    all_hidden(&[
        ["around", around, "", host, "/l?k=abc%2C%2012345", "12345"],
        ["behind", behind, "", host, "/l?k=abc1234", "abc1234"],
        [
            "escaped",
            escaped,
            "",
            host,
            "/l?k=ab%5C%22c%2C%201234",
            "1234",
        ],
    ])
    .await;
}

/// A refusal names the other server with its port.
#[tokio::test]
async fn a_header_value_that_is_the_new_port_is_not_shown() {
    let second = Site::landing().await;
    let key = second.port.to_string();
    let first = Site::to(second.url("second.test", "/l")).await;
    let tool = Tool::get(first.url("first.test", "/start"))
        .method("POST")
        .headers(&[&format!("x-api-key: \"{key}\"")]);
    let header = format!("x-api-key: {key}");
    let what = ("header", header.as_str(), key.as_str());
    stays_hidden(&tool, &plain(), (&first, &second), what).await;
}

#[tokio::test]
async fn a_query_value_that_is_the_new_port_is_not_shown() {
    let second = Site::landing().await;
    let key = second.port.to_string();
    let first = Site::to(second.url("second.test", "/l")).await;
    let tool = Tool::get(first.url("first.test", "/start"))
        .config(&[&format!("params: {{ token: \"{key}\" }}")]);
    let what = ("query", KEYED, key.as_str());
    stays_hidden(&tool, &plain(), (&first, &second), what).await;
}

/// A short value that is no key is in many addresses, and the scheme of a
/// sign-in is no key at any length.
#[tokio::test]
async fn what_is_no_key_does_not_stop_a_read() {
    use futures::FutureExt as _;
    let mut wrong = Vec::new();
    for (row, header, host, target) in [
        ("version", "x-version: \"1\"", "second.test", "/l?v=1"),
        (
            "scheme",
            "Authorization: Bearer abc1234",
            "bearer.second.test",
            "/l",
        ),
        (
            "long scheme",
            "Authorization: Negotiate abc1234",
            "negotiate.second.test",
            "/l",
        ),
        // What ends a key in Base64 is no parameter.
        (
            "padding",
            "Authorization: Bearer abc12==",
            "second.test",
            "/l?v=1",
        ),
    ] {
        let goes_on = async {
            let (tool, executor, first, second) = over_tls((header, ""), (host, target)).await;
            let outcome = tool.call(&executor).await;
            let (name, _) = header.split_once(": ").expect("a header line");
            assert!(first.got()[0].header(name).is_some(), "premise, {row}");
            assert_eq!(outcome.expect(row), json!({}), "{row}");
            let got = second.got();
            assert_eq!(got.len(), 1, "{row}");
            assert!(got[0].is_bare() && got[0].header(name).is_none(), "{row}");
        };
        let goes_on = std::panic::AssertUnwindSafe(Box::pin(goes_on));
        if goes_on.catch_unwind().await.is_err() {
            wrong.push(row);
        }
    }
    assert!(wrong.is_empty(), "{wrong:?}");
}

/// Kind c: the word after the scheme of a sign-in, which needs TLS.
#[tokio::test]
async fn the_word_of_a_sign_in_in_the_new_address_refuses_the_hop() {
    let header = "Authorization: Bearer fixture-key";
    let (second, second_ca) = Site::start_tls(&["second.test"], |_, _| Say::Json("{}")).await;
    let to = format!("https://second.test:{}/l?k=fixture-key", second.port);
    let (first, ca) = Site::start_tls(&["first.test"], move |_, _| moved(to.clone())).await;
    let tool = Tool::get(format!("https://first.test:{}/start", first.port)).headers(&[header]);
    let executor = trusting(&[&ca, &second_ca]);
    stays_hidden(&tool, &executor, (&first, &second), ("c word", header, KEY)).await;
}
