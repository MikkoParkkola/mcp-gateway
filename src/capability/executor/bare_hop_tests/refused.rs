// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Calls that stay refused, and a second server that refuses the bare read.

use super::*;

const LANDED: &str = "/secret-path?sig=fixture-sig";

/// Three calls of `tool` from `first`: each is refused with `says`, recorded
/// as refused, and counts neither for nor against the service. `second` is
/// asked `asked` times per call.
async fn is_refused(tool: &Tool, sites: (&Site, &Site), asked: usize, says: &str, row: &str) {
    is_refused_by(&plain(), tool, sites, asked, says, row).await;
}

async fn is_refused_by(
    executor: &CapabilityExecutor,
    tool: &Tool,
    (first, second): (&Site, &Site),
    asked: usize,
    says: &str,
    row: &str,
) {
    for call in 1..=3 {
        let (outcome, effect) = recorded(tool.call(executor)).await;
        assert_eq!(first.count(), call, "premise, {row}: {outcome:?}");
        assert_eq!(second.count(), call * asked, "{row}: {outcome:?}");
        let error = outcome.expect_err(row);
        is_protocol(&error, says, row);
        shows_none_of(&error, &["secret-path", "sig", KEY, "/start"], row);
        assert!(says_refused(effect.as_ref()), "{row}: {effect:?}");
    }
    assert_eq!(counters(executor), (0, 0), "{row}");
    assert!(executor.is_healthy(), "{row}");
}

/// Row 7, with its parts of rows 19, 20 and 28.
#[tokio::test]
async fn a_write_is_never_sent_on() {
    for method in ["POST", "PUT", "PATCH", "DELETE"] {
        for status in [302, 303, 307, 308] {
            let row = format!("{method} {status}");
            let second = Site::landing().await;
            let to = second.url("second.test", LANDED);
            let first = Site::start(move |_, _| Say::Moved(status, to.clone())).await;
            let tool = Tool::get(first.url("first.test", "/start")).method(method);
            let says = refusal(&second.origin("second.test"));
            is_refused(&tool, (&first, &second), 0, &says, &row).await;
            let keyed = |got: &Got| got.header("x-api-key") == Some(KEY);
            assert!(first.got().iter().all(keyed), "premise, {row}");
        }
    }
}

/// Row 8, the kinds a file types out: a key in the address ends at the first
/// server, whether `params` or the address of the file holds it.
#[tokio::test]
async fn a_read_with_its_key_in_the_address_is_not_sent_on() {
    for (name, in_params) in [
        ("api_key", true),
        ("key", true),
        ("appid", true),
        ("api_key", false),
    ] {
        let row = format!("{name}, in params: {in_params}");
        let second = Site::landing().await;
        let first = Site::to(second.url("second.test", LANDED)).await;
        let typed = format!("  {name}: {KEY}");
        let tool = if in_params {
            Tool::get(first.url("first.test", "/start")).config(&["params:", &typed])
        } else {
            Tool::get(first.url("first.test", &format!("/start?{name}={KEY}")))
        };
        let tool = tool.headers(&["x-note: none"]);
        let says = refusal(&second.origin("second.test"));
        is_refused(&tool, (&first, &second), 0, &says, &row).await;
        let pair = format!("{name}={KEY}");
        assert!(first.got()[0].target().contains(&pair), "premise, {row}");
    }
}

/// Row 8, the kinds the gateway knows for a key, which need TLS: `auth.param`
/// and a reference in `params`. The name `who` tells nothing by itself. One
/// that is not required is not even sent to the first server.
#[tokio::test]
async fn a_read_with_a_known_key_in_the_address_is_not_sent_on() {
    use crate::config::{EnvOverlay, LiveEnv, ResolvedEnvFiles};
    let dir = tempfile::tempdir().expect("folder");
    let file = dir.path().join("keys.env");
    let line = format!("BARE_HOP_KEY={KEY}\n");
    crate::gateway::test_helpers::write_owner_only(&file, line).expect("env file");
    let overlay = Arc::new(EnvOverlay::from_paths(&[file]));
    let env = Arc::new(LiveEnv::new(overlay, ResolvedEnvFiles::default()));
    for (row, required) in [
        ("auth.param", true),
        ("a reference in params", true),
        ("auth.param", false),
    ] {
        let (second, second_ca) = Site::start_tls(&["second.test"], |_, _| Say::Json("{}")).await;
        let origin = format!("https://second.test:{}", second.port);
        let to = format!("{origin}{LANDED}");
        let (first, ca) = Site::start_tls(&["first.test"], move |_, _| moved(to.clone())).await;
        let tool = Tool::get(format!("https://first.test:{}/start", first.port));
        let tool = tool.headers(&["x-note: none"]);
        let tool = if row == "auth.param" {
            tool.rest(&format!(
                "auth:\n  required: {required}\n  type: api_key\n  key: env:BARE_HOP_KEY\n  \
                 param: who"
            ))
        } else {
            tool.config(&["params:", "  who: \"{env.BARE_HOP_KEY}\""])
        };
        let executor = trusting(&[&ca, &second_ca]).with_env(Arc::clone(&env));
        let sites = (&first, &second);
        is_refused_by(&executor, &tool, sites, 0, &refusal(&origin), row).await;
        let sent = first.got()[0].target().contains(KEY);
        assert_eq!(sent, required, "{row}, required: {required}");
    }
}

/// Row 12: a host with a pause between calls is not entered by a redirect. It
/// counts against the service, as before.
#[tokio::test]
async fn a_read_is_not_sent_on_to_a_paced_host() {
    use crate::capability::pacing::{host_key, seed};
    let second = Site::landing().await;
    let to = second.url("paced-hop.test", LANDED);
    let host = host_key(&to).expect("a host");
    // No backend has this number: they count up from a low one.
    seed(u64::MAX, &std::collections::HashMap::from([(host, 30_000)]));
    let first = Site::to(to).await;
    let (tool, executor) = (Tool::get(first.url("first.test", "/start")), plain());
    for call in 1..=3 {
        let (outcome, effect) = recorded(tool.call(&executor)).await;
        assert_eq!(first.count(), call, "premise: {outcome:?}");
        assert_eq!(first.got()[call - 1].header("x-api-key"), Some(KEY));
        assert_eq!(second.count(), 0, "{outcome:?}");
        let error = outcome.expect_err("paced").to_string();
        let says = "Transport error: Request failed: error following redirect";
        assert!(error.contains(says), "{error}");
        assert!(says_refused(effect.as_ref()), "{effect:?}");
    }
    assert_eq!(counters(&executor), (0, 3));
    assert!(!executor.is_healthy());
}

/// Row 13: the two protocols that send a body are never sent on.
#[tokio::test]
async fn graphql_and_jsonrpc_are_not_sent_on() {
    for (service, settings) in [("graphql", "body: \"{ q }\""), ("jsonrpc", "method: m")] {
        for status in [302, 307] {
            let row = format!("{service} {status}");
            let second = Site::landing().await;
            let to = second.url("second.test", LANDED);
            let first = Site::start(move |_, _| Say::Moved(status, to.clone())).await;
            let endpoint = first.url("first.test", "/start");
            let yaml = format!(
                "fulcrum: \"1.0\"\nname: moved\ndescription: d\nschema:\n  input:\n    \
                 type: object\nproviders:\n  primary:\n    service: {service}\n    config:\n      \
                 endpoint: {endpoint}\n      headers:\n        {KEYED}\n      {settings}\n"
            );
            let tool = parse_capability(&yaml).expect("a tool");
            let outcome = bounded(plain().execute(&tool, json!({}))).await;
            first.asked_once_with_the_key(&row);
            assert_eq!(second.count(), 0, "{row}");
            let says = refusal(&second.origin("second.test"));
            is_protocol(&outcome.expect_err(&row), &says, &row);
        }
    }
}

/// Row 23: a proxy would choose the next address itself, so nothing is sent on.
#[tokio::test]
async fn a_read_through_a_proxy_is_not_sent_on() {
    let proxy = Site::start(|got, _| {
        if got.target().starts_with("http://first.test/") {
            moved("http://second.test/landed")
        } else {
            Say::Json("{}")
        }
    })
    .await;
    let config = crate::config::CapabilityConfig {
        egress_proxy: Some(proxy.url("127.0.0.1", "")),
        ..Default::default()
    };
    let executor = CapabilityExecutor::for_config(&config);
    let outcome = Tool::get("http://first.test/start").call(&executor).await;
    proxy.asked_once_with_the_key("row 23");
    assert_eq!(proxy.got()[0].target(), "http://first.test/start");
    is_protocol(
        &outcome.expect_err("refused"),
        &refusal("http://second.test"),
        "row 23",
    );
}

/// Row 38: a read with a body, which no tool file can build, is left to the
/// client. The same read without one is not: that is the premise.
#[test]
fn a_read_with_a_body_is_left_to_the_client() {
    let url = "http://first.test/start";
    let tool = Tool::get(url).parsed();
    let config = &tool.primary_provider().expect("a provider").config;
    let bare = reqwest::Client::new().get(url).header("x-api-key", KEY);
    let full = bare.try_clone().expect("no stream").body("note");
    let here = |request: reqwest::RequestBuilder| {
        let request = request.build().expect("a request");
        super::super::decides_here(&tool, config, url, &request)
    };
    assert!(here(bare), "premise: a read without a body");
    assert!(!here(full));
}

/// Row 10: a redirect to a place the gateway never asks. A real server listens
/// on this machine, so a request that did go out is counted. The refusal says
/// which address was typed, or that a name means this machine, and no more.
#[tokio::test]
async fn a_blocked_address_is_not_asked() {
    let inner = Site::landing().await;
    let places = [
        ("127.0.0.1", "private/reserved address 127.0.0.1"),
        ("localhost", "host names the loopback interface"),
        ("10.255.255.1", "private/reserved address 10.255.255.1"),
    ];
    for (place, reason) in places {
        // With a token in the tool's own address the client judges the hop,
        // without one the send does.
        for query in ["", "params: { token: fixture-token }"] {
            let door = Site::to(inner.url(place, "/vault?pin=4711")).await;
            let tool = Tool::get(door.url("first.test", "/porch")).config(&[query]);
            let (result, effect) = recorded(tool.call(&plain())).await;
            let case = format!("{place}, {query:?}");
            door.asked_once_with_the_key(&case);
            let tokened = door.got()[0].target().ends_with("?token=fixture-token");
            assert_ne!(tokened, query.is_empty(), "premise, {case}");
            assert_eq!(inner.count(), 0, "{case}: {result:?}");
            let refused = result.expect_err(&case);
            is_protocol(&refused, reason, &case);
            shows_none_of(&refused, &["vault", "4711", "porch", "fixture"], &case);
            assert!(says_refused(effect.as_ref()), "{case}: {effect:?}");
        }
    }
}

/// Row 11 over a whole tool call: the new name resolves to this machine, where
/// a real server counts what reaches it. The pin is the one in use; only the
/// first server's name is exempt from it, as a proxy's would be.
#[tokio::test]
async fn a_name_that_resolves_to_a_private_address_is_not_asked() {
    use crate::security::ssrf::{DestinationPolicy, PinningResolver};
    let executor = CapabilityExecutor::with_test_route(|| {
        let pin = PinningResolver::new(Names::default())
            .with_policy(DestinationPolicy::Public)
            .with_proxies(vec!["first.test".to_owned()]);
        reqwest::Client::builder().no_proxy().dns_resolver(pin)
    });
    let inner = Site::landing().await;
    let first = Site::to(inner.url("inner.test", LANDED)).await;
    let tool = Tool::get(first.url("first.test", "/start"));
    let says = "'inner.test' resolves to a private/reserved address";
    is_refused_by(&executor, &tool, (&first, &inner), 0, says, "pin").await;
    first.got()[0].header("x-api-key").expect("premise: keyed");
}

/// Row 14, with its parts of rows 19, 20 and 28: no sign-in is renewed and no
/// rate limit noted for what another server answers.
#[tokio::test]
async fn a_second_server_that_wants_a_key_is_a_refusal() {
    for status in [401, 403, 404, 429] {
        let second = Site::start(move |_, _| Say::Status(status)).await;
        let first = Site::to(second.url("second.test", LANDED)).await;
        let tool = Tool::get(first.url("first.test", "/start"));
        let says = refusal_with(&second.origin("second.test"), status);
        let row = status.to_string();
        is_refused(&tool, (&first, &second), 1, &says, &row).await;
    }
}

/// Row 31: a redirect that leads nowhere is the answer, and shows no address.
#[tokio::test]
async fn a_location_without_use_makes_the_redirect_the_answer() {
    for to in [
        None,
        Some("http://["),
        Some("mailto:fixture-name@second.test"),
        Some("ftp://second.test/"),
    ] {
        let row = to.unwrap_or("none");
        let first = Site::start(move |_, _| match to {
            Some(to) => moved(to),
            None => Say::Status(302),
        })
        .await;
        let outcome = Tool::get(first.url("first.test", "/start"))
            .call(&plain())
            .await;
        first.asked_once_with_the_key(row);
        let error = outcome.expect_err(row);
        assert!(error.to_string().contains("returned 302"), "{row}: {error}");
        shows_none_of(&error, &["fixture-name"], row);
    }
}

/// Row 32: a read that the file calls a change is not sent on.
#[tokio::test]
async fn a_read_that_changes_data_is_not_sent_on() {
    for field in ["destructive", "registers_external_callback"] {
        let second = Site::landing().await;
        let first = Site::to(second.url("second.test", LANDED)).await;
        let tool = Tool::get(first.url("first.test", "/start"))
            .rest(&format!("metadata:\n  {field}: true"));
        let says = refusal(&second.origin("second.test"));
        is_refused(&tool, (&first, &second), 0, &says, field).await;
    }
}
