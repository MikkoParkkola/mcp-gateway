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
        let second = Site::landing().await;
        let first = Site::to(second.url(kind.host, kind.target)).await;
        let tool = Tool::get(first.url("first.test", "/start")).headers(&[kind.header]);
        let seen = (kind.row, kind.header, kind.value);
        stays_hidden(&tool, &plain(), (&first, &second), seen).await;
    }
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
