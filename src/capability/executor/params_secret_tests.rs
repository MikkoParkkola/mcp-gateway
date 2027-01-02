// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! MIK-7787: a caller's argument is data, never a secret reference. A value
//! such as `{env.NAME}` in a query argument must reach the provider as that
//! text, not as the gateway's own secret.

use std::sync::Arc;

use serde_json::json;

use super::super::CapabilityExecutor;
use crate::config::{EnvOverlay, LiveEnv, ResolvedEnvFiles};

fn executor_holding(vars: &str) -> (tempfile::TempDir, CapabilityExecutor) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("keys.env");
    crate::gateway::test_helpers::write_owner_only(&path, vars).expect("write env file");
    let overlay = EnvOverlay::from_paths(&[path]);
    let env = Arc::new(LiveEnv::new(Arc::new(overlay), ResolvedEnvFiles::default()));
    (dir, CapabilityExecutor::new().with_env(env))
}

#[test]
fn a_secret_reference_in_a_caller_value_is_not_expanded() {
    let (_dir, executor) = executor_holding("MIK7787_TEST_SECRET=gateway-owned\n");
    let params = json!({ "q": "{env.MIK7787_TEST_SECRET}" });
    let value = executor.substitute_string("{q}", &params).unwrap();
    assert_eq!(value, "{env.MIK7787_TEST_SECRET}");
    assert!(!value.contains("gateway-owned"));
}

/// A service may repeat the refused request in its answer, keys included.
#[tokio::test]
async fn an_answer_that_repeats_the_request_shows_no_key() {
    const KEY: &str = "sk/live+4711=";
    let repeat = |request: axum::extract::Request| async move {
        let (parts, body) = request.into_parts();
        let body = axum::body::to_bytes(body, 9_000).await.unwrap();
        let text = format!("no right: {} {:?} {body:?}", parts.uri, parts.headers);
        (axum::http::StatusCode::FORBIDDEN, text)
    };
    let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let service = axum::Router::new().fallback(repeat);
    tokio::spawn(async move { axum::serve(socket, service).await });

    let (_dir, mut executor) = executor_holding(&format!("THE_KEY={KEY}\n"));
    executor.client = reqwest::Client::new().into();
    for (place, config, auth) in [
        ("a bearer", json!({}), json!({ "type": "bearer" })),
        (
            "a header",
            json!({}),
            json!({ "type": "api_key", "header": "X-Key" }),
        ),
        (
            "the query",
            json!({}),
            json!({ "type": "api_key", "param": "key" }),
        ),
        (
            "a header of the file",
            json!({ "headers": { "X-Key": "Token {env.THE_KEY}" } }),
            json!(null),
        ),
        (
            "a query field of the file",
            json!({ "params": { "key": "{env.THE_KEY}" } }),
            json!(null),
        ),
        (
            "the body",
            json!({ "body": { "key": "{env.THE_KEY}" } }),
            json!(null),
        ),
    ] {
        let mut tool = json!({
            "name": "refused",
            "description": "d",
            "providers": { "primary": { "service": "rest", "config": config } },
        });
        let called = &mut tool["providers"]["primary"]["config"];
        called["base_url"] = json!(format!("http://127.0.0.1:{port}"));
        called["path"] = json!("/x");
        called["method"] = json!("POST");
        if auth.is_object() {
            tool["auth"] = auth;
            tool["auth"]["required"] = json!(true);
            tool["auth"]["key"] = json!("env:THE_KEY");
        }
        let tool = crate::capability::parse_capability(&tool.to_string()).expect(place);
        let context = crate::capability::CapabilityExecutionContext::default()
            .with_isolated_loopback_egress();
        let answer = executor.execute_with_context(&tool, json!({}), context);
        let error = answer.await.expect_err(place).to_string();
        assert!(error.contains("no right"), "{place}: {error}");
        assert!(!error.contains("4711"), "{place}: {error}");
    }
}

/// A service can refuse a call with status 200 too. JSON-RPC shows the field
/// `data` of such a refusal as well.
#[tokio::test]
async fn a_refusal_in_a_good_answer_shows_nothing_that_was_sent() {
    use crate::test_fixture_host::{fixture_client, fixture_https_url, serve_https};
    const SENT: &str = "placeholder";
    let repeat = |headers: axum::http::HeaderMap| async move {
        let sent = headers["x-sent"].to_str().unwrap();
        let data = [sent, headers["authorization"].to_str().unwrap()];
        let error = json!({ "code": 1, "message": format!("no right: {sent}"), "data": data });
        axum::Json(json!({ "errors": [error], "error": error }))
    };
    let port = serve_https(axum::Router::new().fallback(repeat)).await;
    let url = fixture_https_url(port);

    let (_dir, mut executor) = executor_holding(&format!("SENT={SENT}\n"));
    executor.client = fixture_client(crate::test_wait::HANG_BOUND).into();
    for (service, mut config) in [
        ("graphql", json!({ "endpoint": url, "body": "{ me }" })),
        ("jsonrpc", json!({ "endpoint": url, "method": "me" })),
        (
            "rest",
            json!({ "base_url": url, "path": "/x", "method": "GET", "response_path": "data.me" }),
        ),
    ] {
        // In `data` the quote comes back as JSON writes it.
        config["headers"] = json!({ "X-Sent": "{env.SENT}", "Authorization": "qu\"ote-mark" });
        let tool = json!({
            "name": "refused",
            "description": "d",
            "providers": { "primary": { "service": service, "config": config } },
        });
        let tool = crate::capability::parse_capability(&tool.to_string()).expect(service);
        let error = executor.execute(&tool, json!({})).await;
        let error = error.expect_err(service).to_string();
        assert!(error.contains("no right"), "{service}: {error}");
        assert!(!error.contains(SENT), "{service}: {error}");
        assert!(!error.contains("ote-mark"), "{service}: {error}");
    }
    // JSON text and a query write a quote in their own ways.
    for sent in ["a\"b", "Bearer a\"b"] {
        let forms = executor.every_key(vec![sent.to_string()], []);
        for form in ["a\"b", "a\\\"b", "a%22b"] {
            assert!(forms.iter().any(|one| one == form), "{form}: {forms:?}");
        }
    }
}

/// A tool file can hold its key as plain text, without a placeholder.
#[test]
fn a_header_with_the_name_of_a_credential_counts_as_sent() {
    let mut headers = axum::http::HeaderMap::new();
    for name in ["authorization", "x-api-key", "accept"] {
        headers.insert(name, axum::http::HeaderValue::from_static(name));
    }
    let mut found = crate::capability::executor::sent_keys::keys_in(&headers);
    found.sort_unstable();
    assert_eq!(found, ["authorization", "x-api-key"]);
}

/// An answer can repeat the value of one cookie without the rest of the line. An
/// empty or very short value leaves the message readable.
#[test]
fn each_cookie_of_a_written_header_counts_as_sent() {
    use crate::capability::executor::sent_keys::{keys_in, without_keys};
    let line = "sid=first-key; token=second=key; empty=; a=n";
    let mut headers = axum::http::HeaderMap::new();
    headers.insert("cookie", axum::http::HeaderValue::from_static(line));
    let found = keys_in(&headers);
    for key in [line, "first-key", "second=key"] {
        assert!(found.iter().any(|one| one == key), "{key}: {found:?}");
        let said = crate::Error::Protocol(format!("no right to send: {key}"));
        let said = without_keys(said, &found).to_string();
        assert!(said.contains("no right to send: "), "{said}");
        assert!(!said.contains(key), "{said}");
    }
}

/// A key of no or hardly any letters leaves the message readable.
#[tokio::test]
async fn a_very_short_key_does_not_hide_the_message() {
    let answer = axum::http::Response::builder().status(403);
    let answer = answer.body("no right to send: 4711").unwrap();
    let keys = ["", "n", "to", "4711"].map(str::to_string);
    let error = super::status_error(answer.into(), "API", &keys).await;
    let error = error.to_string();
    assert!(error.contains("no right to send: "), "{error}");
    assert!(!error.contains("4711"), "{error}");
}

#[test]
fn a_secret_reference_in_the_template_still_resolves() {
    let (_dir, executor) = executor_holding("MIK7787_TEST_SECRET=gateway-owned\n");
    let params = json!({ "q": "cats" });
    let value = executor
        .substitute_string("{q}:{env.MIK7787_TEST_SECRET}", &params)
        .unwrap();
    assert_eq!(value, "cats:gateway-owned");
}

#[test]
fn the_query_path_sends_a_caller_reference_as_text() {
    let (_dir, executor) = executor_holding("MIK7787_TEST_SECRET=gateway-owned\n");
    let params = json!({ "q": "see {env.MIK7787_TEST_SECRET}" });
    let template = std::collections::HashMap::from([("q".to_string(), "{q}".to_string())]);
    let pairs = executor.substitute_params(&template, &params).unwrap();
    assert_eq!(
        pairs,
        [("q".to_string(), "see {env.MIK7787_TEST_SECRET}".to_string())]
    );
}

#[test]
fn the_typed_body_path_sends_a_caller_reference_as_text() {
    let (_dir, executor) = executor_holding("MIK7787_TEST_SECRET=gateway-owned\n");
    let params = json!({ "q": "see {env.MIK7787_TEST_SECRET}" });
    let body = json!({ "query": "{q}", "note": "x {q}" });
    let out = executor
        .substitute_value(&body, &params, super::KeptNulls::None)
        .unwrap();
    assert_eq!(
        out,
        json!({ "query": "see {env.MIK7787_TEST_SECRET}", "note": "x see {env.MIK7787_TEST_SECRET}" })
    );
}

// MIK-7888: one pass over the template. A value that was substituted is data
// and is never scanned for placeholders again.

#[test]
fn a_secret_containing_a_placeholder_reaches_the_provider_byte_for_byte() {
    let (_dir, executor) = executor_holding("MIK7888_TOKEN=abc{q}xyz\n");
    let params = json!({ "q": "caller-text" });
    let value = executor
        .substitute_string("Bearer {env.MIK7888_TOKEN}", &params)
        .unwrap();
    assert_eq!(value, "Bearer abc{q}xyz");
}

#[test]
fn a_caller_value_that_looks_like_another_placeholder_is_not_expanded() {
    let (_dir, executor) = executor_holding("MIK7888_UNUSED=1\n");
    // Whichever key a map visits first, neither value is re-scanned.
    let params = json!({ "a": "{b}", "b": "B-VALUE" });
    let value = executor.substitute_string("{a}|{b}", &params).unwrap();
    assert_eq!(value, "{b}|B-VALUE");
}

#[test]
fn a_secret_containing_another_secret_reference_is_not_chained() {
    let (_dir, executor) = executor_holding("MIK7888_A=x{env.MIK7888_B}y\nMIK7888_B=second\n");
    let value = executor
        .substitute_string("{env.MIK7888_A}-{env.MIK7888_B}", &json!({}))
        .unwrap();
    assert_eq!(value, "x{env.MIK7888_B}y-second");
}

#[test]
fn placeholders_that_name_nothing_stay_as_written() {
    let (_dir, executor) = executor_holding("MIK7888_V=ö-ünï\n");
    let params = json!({ "q": "Q" });
    for (template, want) in [
        ("{}", "{}"),
        ("{env.}", "{env.}"),
        ("{keychain.}", "{keychain.}"),
        ("{nameless}", "{nameless}"),
        ("{{q}}", "{Q}"),
        ("{q", "{q"),
        ("q}", "q}"),
        (r#"{"a": {q}}"#, r#"{"a": Q}"#),
        ("{env.MIK7888_V}", "ö-ünï"),
    ] {
        let got = executor.substitute_string(template, &params).unwrap();
        assert_eq!(got, want, "template {template:?}");
    }
}

// MIK-7857: the query path drops a value because of what it looks like. A
// value is dropped only when the TEMPLATE named a placeholder nothing filled.

fn query_pairs(
    executor: &CapabilityExecutor,
    template: &str,
    params: &serde_json::Value,
) -> Vec<(String, String)> {
    let templates = std::collections::HashMap::from([("q".to_string(), template.to_string())]);
    executor.substitute_params(&templates, params).unwrap()
}

#[test]
fn a_query_value_starting_with_a_brace_reaches_the_provider_verbatim() {
    let (_dir, executor) = executor_holding("MIK7857_UNUSED=1\n");
    let json_text = r#"{"filter": "open"}"#;
    let pairs = query_pairs(&executor, "{q}", &json!({ "q": json_text }));
    assert_eq!(pairs, [("q".to_string(), json_text.to_string())]);
}

#[test]
fn a_caller_value_shaped_like_a_reference_is_sent_as_that_text() {
    let (_dir, executor) = executor_holding("MIK7857_SECRET=gateway-owned\n");
    let pairs = query_pairs(&executor, "{q}", &json!({ "q": "{env.MIK7857_SECRET}" }));
    assert_eq!(
        pairs,
        [("q".to_string(), "{env.MIK7857_SECRET}".to_string())]
    );
}

#[test]
fn a_secret_that_starts_with_a_brace_is_not_dropped_from_the_query() {
    let (_dir, executor) = executor_holding("MIK7857_TOKEN={q}-token\n");
    let pairs = query_pairs(&executor, "{env.MIK7857_TOKEN}", &json!({ "q": "caller" }));
    assert_eq!(pairs, [("q".to_string(), "{q}-token".to_string())]);
}

#[test]
fn a_placeholder_nothing_fills_is_still_left_out_of_the_query() {
    let (_dir, executor) = executor_holding("MIK7857_UNUSED=1\n");
    assert!(query_pairs(&executor, "{absent}", &json!({ "q": "x" })).is_empty());
    assert!(query_pairs(&executor, "{q}", &json!({})).is_empty());
}

/// MIK-7888: a resolved secret is data. One that happens to contain the text
/// `{access_token}` must not make the gateway drop its Authorization header.
#[tokio::test]
async fn a_secret_holding_the_access_token_text_keeps_its_header() {
    let (_dir, executor) = executor_holding("MIK7888_TOKEN=abc{access_token}def\n");
    let config = crate::capability::RestConfig {
        headers: std::collections::HashMap::from([(
            "Authorization".to_string(),
            "Bearer {env.MIK7888_TOKEN}".to_string(),
        )]),
        ..Default::default()
    };
    let headers = executor
        .build_headers(
            &config,
            &crate::capability::AuthConfig::default(),
            &json!({}),
            &crate::capability::CapabilityExecutionContext::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        headers.get("authorization").and_then(|v| v.to_str().ok()),
        Some("Bearer abc{access_token}def")
    );
}

/// An unfilled `{access_token}` in the template still leaves the header to
/// the credential injector.
#[tokio::test]
async fn an_unfilled_access_token_template_is_still_skipped() {
    let executor = CapabilityExecutor::new();
    let config = crate::capability::RestConfig {
        headers: std::collections::HashMap::from([(
            "Authorization".to_string(),
            "Bearer {access_token}".to_string(),
        )]),
        ..Default::default()
    };
    let headers = executor
        .build_headers(
            &config,
            &crate::capability::AuthConfig::default(),
            &json!({}),
            &crate::capability::CapabilityExecutionContext::default(),
        )
        .await
        .unwrap();
    assert!(headers.get("authorization").is_none());
}

/// The Host header says which site of a shared server gets the request and
/// the tool's key, so only its author and the gateway's own secrets may fill
/// it. `{keychain.NAME}` is not here: the call would open a real key store.
#[tokio::test]
async fn a_caller_cannot_fill_the_host_header() {
    let (_dir, executor) = executor_holding("TOOL_HOST=h.example\n");
    let host = async |name: &str, value: &str| {
        let config = crate::capability::RestConfig {
            headers: std::collections::HashMap::from([(name.to_string(), value.to_string())]),
            ..Default::default()
        };
        executor
            .build_headers(
                &config,
                &crate::capability::AuthConfig::default(),
                &json!({ "site": "other.example" }),
                &crate::capability::CapabilityExecutionContext::default(),
            )
            .await
            .map(|headers| headers.get("host").cloned())
    };
    for (name, value) in [
        ("Host", "{site}"),
        ("host", "{site}"),
        ("HOST", "api.{site}:443"),
        ("Host", "{env.TOOL_HOST}.{site}"),
        ("Host", "{env.}"),
        ("Host", "{keychain.}"),
    ] {
        let refusal = host(name, value).await.expect_err(name).to_string();
        assert!(refusal.contains("Host header"), "{refusal}");
        assert!(!refusal.contains("other.example"), "{refusal}");
    }
    for value in ["h.example", "{env.TOOL_HOST}"] {
        let sent = host("Host", value).await.unwrap();
        assert_eq!(sent.unwrap(), "h.example", "{value}");
    }
}

/// MIK-7888: a caller value is substituted once; `{b}` inside it is text.
#[test]
fn the_url_builder_substitutes_each_caller_value_once() {
    let executor = CapabilityExecutor::new();
    let config = crate::capability::RestConfig {
        base_url: "https://api.github.com".to_string(),
        path: "/{a}|{b}".to_string(),
        ..Default::default()
    };
    let url = executor
        .build_url(&config, &json!({ "a": "{b}", "b": "B" }))
        .unwrap();
    assert_eq!(url, "https://api.github.com/%7Bb%7D|B");
}

/// Imports a one-operation document served by a local listener, with one
/// parameter `name` in `place`, calls every tool it gives with `params`, and
/// returns all the listener received. The gateway holds `IMPORT_TEST_SECRET`.
async fn received_after_import(place: &str, name: &str, params: serde_json::Value) -> String {
    let seen = Arc::new(std::sync::Mutex::new(String::new()));
    let record = Arc::clone(&seen);
    let app = axum::Router::new().fallback(move |request: axum::extract::Request| {
        let text = format!("{} {:?}\n", request.uri(), request.headers());
        record.lock().unwrap().push_str(&text);
        async { "{}" }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, app).await });

    let document = json!({
        "openapi": "3.0.0",
        "info": {"title": "T", "version": "1"},
        "servers": [{"url": format!("http://127.0.0.1:{port}")}],
        "paths": {"/a": {"get": {
            "operationId": "a",
            "parameters": [{"name": name, "in": place, "schema": {"type": "string"}}],
            "responses": {},
        }}},
    });
    let (_dir, executor) = executor_holding("IMPORT_TEST_SECRET=gateway-owned\n");
    let context = crate::capability::CapabilityExecutionContext {
        allow_loopback_egress: true,
        ..Default::default()
    };
    let imported = crate::capability::OpenApiConverter::new().convert_string(&document.to_string());
    for generated in imported.unwrap_or_default() {
        // A file that does not load cannot be called.
        let Ok(capability) = crate::capability::parse_capability(&generated.yaml) else {
            continue;
        };
        let call = executor.execute_provider_with_context(
            &capability,
            &capability.providers.named["primary"],
            &params,
            &context,
        );
        // What was sent is the question, not whether the call succeeded.
        let _ = tokio::time::timeout(crate::test_wait::HANG_BOUND, call)
            .await
            .expect("bounded");
    }
    seen.lock().unwrap().clone()
}

#[tokio::test]
async fn an_imported_parameter_name_never_sends_a_gateway_secret() {
    for place in ["header", "query"] {
        // Premise: an ordinary parameter reaches the listener.
        let sent = received_after_import(place, "x-note", json!({ "x-note": "hello" })).await;
        assert!(sent.contains("hello"), "{place}: nothing arrived: {sent}");

        for name in [
            "env.IMPORT_TEST_SECRET",
            r#"x-a: "{env.IMPORT_TEST_SECRET}" #"#,
            "x-a: \"{env.IMPORT_TEST_SECRET}\"\n        x-b",
        ] {
            let sent = received_after_import(place, name, json!({})).await;
            assert!(
                !sent.contains("gateway-owned"),
                "{place} {name:?} was sent the secret: {sent}"
            );
        }
    }
}

fn url_of(base_url: &str, path: &str) -> crate::Result<String> {
    let config = crate::capability::RestConfig {
        base_url: base_url.to_string(),
        path: path.to_string(),
        ..Default::default()
    };
    let params = json!({
        "host": "api.kivi.test",
        "at": "@evil.example/x",
        "up": "..",
        "no": "",
        "scheme": "https://evil.example/?",
    });
    CapabilityExecutor::new().build_url(&config, &params)
}

/// `base_url` says where the key goes. The URL is built before any credential
/// is read, so a refusal here means none is. The call's record says refused,
/// and the message names the expected server only.
#[tokio::test]
async fn a_path_that_changes_the_host_is_refused() {
    use crate::gateway::delivery_facts;
    for (base_url, path) in [
        ("https://api.github.com", "@evil.example/x"),
        ("https://api.github.com", ".evil.example/x"),
        ("https://api.github.com", ":8443/x"),
        ("https://api.github.com", "{at}"),
        // The value brings its own host and makes the written one a query.
        ("{scheme}://api.github.com/v1", "/{host}"),
        // On the host, but another path than the file names.
        ("https://api.github.com", "/{up}"),
        ("https://api.github.com", "/{no}"),
        ("http", "://evil.example/x"),
    ] {
        let (built, facts) =
            delivery_facts::scope(async { (url_of(base_url, path), delivery_facts::snapshot()) })
                .await;
        let Err(refusal) = built else {
            panic!("{base_url} + {path} was built");
        };
        assert!(!refusal.to_string().contains("evil"), "{refusal}");
        let mut record = serde_json::Map::new();
        delivery_facts::record_fields(facts.as_ref(), false, &mut record);
        assert_eq!(record["response_effect"], "refused", "{base_url} + {path}");
    }
}

/// Guard: the ways hand-written files join a base and a path today.
#[test]
fn a_path_that_stays_on_the_host_still_works() {
    for (base_url, path, url) in [
        (
            "https://h.example/api/",
            "v1/x",
            "https://h.example/api/v1/x",
        ),
        ("https://h.example", "/v1/x", "https://h.example/v1/x"),
        ("https://h.example", "", "https://h.example"),
        ("https://h.example", "?q=@a.b", "https://h.example?q=@a.b"),
        ("https://{host}", "/x", "https://api.kivi.test/x"),
        (
            "https://{host}:8443/api",
            "/x",
            "https://api.kivi.test:8443/api/x",
        ),
    ] {
        assert_eq!(url_of(base_url, path).unwrap(), url);
    }
}

#[test]
fn the_graphql_builder_substitutes_each_caller_value_once() {
    let config = crate::capability::GraphqlConfig {
        query: Some("{a}|{b}".to_string()),
        ..Default::default()
    };
    let body = super::super::graphql::GraphqlExecutor::build_body(
        &config,
        &json!({ "a": "{b}", "b": "B" }),
    )
    .unwrap();
    assert_eq!(body["query"], "{b}|B");
}

/// A filled `{access_token}` keeps its header even when another placeholder in
/// the same template is left unfilled: the skip is about the token alone.
#[tokio::test]
async fn a_filled_access_token_beside_an_unfilled_placeholder_keeps_its_header() {
    let executor = CapabilityExecutor::new();
    let config = crate::capability::RestConfig {
        headers: std::collections::HashMap::from([(
            "Authorization".to_string(),
            "Bearer {access_token} {scheme}".to_string(),
        )]),
        ..Default::default()
    };
    let headers = executor
        .build_headers(
            &config,
            &crate::capability::AuthConfig::default(),
            &json!({ "access_token": "tok" }),
            &crate::capability::CapabilityExecutionContext::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        headers.get("authorization").and_then(|v| v.to_str().ok()),
        Some("Bearer tok {scheme}")
    );
}

/// MIK-7888B.BODY.1: a body field filled from a caller value or a secret is
/// sent as written, even when the value looks like a placeholder.
#[test]
fn a_filled_body_field_that_looks_like_a_placeholder_is_kept() {
    let (_dir, executor) = executor_holding("MIK7909_TEST_SECRET={abc}\n");
    let template = json!({
        "pure": "{q}",
        "spliced": "{q}{r}",
        "secret": "{env.MIK7909_TEST_SECRET}",
    });
    let params = json!({ "q": "{x}", "r": "}" });
    let body = executor
        .substitute_value(&template, &params, super::KeptNulls::None)
        .unwrap();
    assert_eq!(body["pure"], "{x}", "{body}");
    assert_eq!(body["spliced"], "{x}}", "{body}");
    assert_eq!(body["secret"], "{abc}", "{body}");
}

/// MIK-7888B.BODY.2: a field whose placeholder nothing filled is still left
/// out of the body, beside a filled one.
#[test]
fn a_body_field_nothing_fills_is_still_left_out() {
    let (_dir, executor) = executor_holding("");
    let template = json!({
        "kept": "{q}",
        "missing": "{absent}",
        "defaulted": "{first|50}",
        "indexed": "{filter[id]}",
    });
    let body = executor
        .substitute_value(&template, &json!({ "q": "cats" }), super::KeptNulls::None)
        .unwrap();
    assert_eq!(body, json!({ "kept": "cats" }));
    // The query path omits them the same way.
    for unfilled in ["{absent}", "{first|50}", "{filter[id]}"] {
        let template = std::collections::HashMap::from([("k".to_owned(), unfilled.to_owned())]);
        let pairs = executor.substitute_params(&template, &json!({})).unwrap();
        assert!(pairs.is_empty(), "{unfilled}: {pairs:?}");
    }
}

/// A field written as JSON text goes out as JSON when its inputs are given and
/// is left out whole when one is missing, never sent with the placeholder in it.
#[test]
fn a_field_written_as_json_text_is_left_out_with_its_missing_input() {
    let (_dir, executor) = executor_holding("");
    let template = json!({
        "object": r#"{"text":"{a}","more":"{b}"}"#,
        "list": r#"[{"text":"{b}"}]"#,
        "kept": "{a}",
    });
    let body = |params: serde_json::Value| {
        executor
            .substitute_value(&template, &params, super::KeptNulls::None)
            .unwrap()
    };
    assert_eq!(
        body(json!({ "a": "x", "b": "y" })),
        json!({ "object": { "text": "x", "more": "y" }, "list": [{ "text": "y" }], "kept": "x" })
    );
    assert_eq!(body(json!({ "a": "x" })), json!({ "kept": "x" }));
}

/// In a template that is JSON by itself every placeholder sits inside a string,
/// so the caller's text stays that string and cannot add or change a field.
#[test]
fn caller_text_stays_one_string_in_a_field_written_as_json_text() {
    let (_dir, executor) = executor_holding("");
    let text = "a\",\"extra\":\"\\ b\nc";
    let args = json!({ "k": text, "v": text });
    let object = r#"{"{k}":"{v}"}"#;
    let list = r#"["{v}"]"#;
    let template = json!({ "object": object, "list": list });
    let body = executor
        .substitute_value(&template, &args, super::KeptNulls::None)
        .unwrap();
    assert_eq!(body, json!({ "object": { text: text }, "list": [text] }));
    // The same text as a query field.
    let query = std::collections::HashMap::from([("filter".to_owned(), object.to_owned())]);
    let pairs = executor.substitute_params(&query, &args).unwrap();
    let sent: serde_json::Value = serde_json::from_str(&pairs[0].1).expect("still JSON");
    assert_eq!(sent, json!({ text: text }));
}

/// A placeholder outside a string makes the template no JSON by itself: the
/// value goes in as written, and so may an object the caller gives as text.
#[test]
fn a_bare_placeholder_in_a_field_written_as_json_text_goes_in_as_written() {
    let (_dir, executor) = executor_holding("");
    let template = json!({ "n": r#"{"n": {count}, "more": {more}}"#, "plain": "say {q}" });
    let args = json!({ "count": 3, "more": { "a": "b" }, "q": "\"hi\\\"" });
    let body = executor
        .substitute_value(&template, &args, super::KeptNulls::None)
        .unwrap();
    assert_eq!(
        body,
        json!({ "n": { "n": 3, "more": { "a": "b" } }, "plain": "say \"hi\\\"" })
    );
}

/// MIK-7888B.BODY.3: a query template whose named placeholders are all filled
/// is sent, even with literal braces such as `{}` in it.
#[test]
fn a_filled_query_template_with_literal_braces_is_sent() {
    let (_dir, executor) = executor_holding("");
    for (template, sent) in [
        (
            r#"{"filter":"{q}","options":{}}"#,
            r#"{"filter":"cats","options":{}}"#,
        ),
        (
            r#"{"filter":"{q}","page":{"size":10}}"#,
            r#"{"filter":"cats","page":{"size":10}}"#,
        ),
    ] {
        let template =
            std::collections::HashMap::from([("filter".to_owned(), template.to_owned())]);
        let pairs = executor
            .substitute_params(&template, &json!({ "q": "cats" }))
            .unwrap();
        assert_eq!(pairs, vec![("filter".to_owned(), sent.to_owned())]);
    }
}

/// MIK-7943 finding 2: a parameter name holding a quote is still a parameter.
/// Only a JSON fragment, which opens with a quoted key, is literal text.
#[test]
fn an_unfilled_parameter_whose_name_holds_a_quote_is_omitted() {
    let (_dir, executor) = executor_holding("");
    let template = std::collections::HashMap::from([("k".to_owned(), "{a\"b}".to_owned())]);
    let pairs = executor.substitute_params(&template, &json!({})).unwrap();
    assert!(pairs.is_empty(), "{pairs:?}");
    let pairs = executor
        .substitute_params(&template, &json!({ "a\"b": "x" }))
        .unwrap();
    assert_eq!(pairs, vec![("k".to_owned(), "x".to_owned())]);
}

/// MIK-7970: a caller's explicit null that fills a pure placeholder reaches
/// the JSON body; an absent value and the template's own null, at any depth,
/// are still left out.
#[test]
fn a_callers_explicit_null_is_sent_in_the_body() {
    let (_dir, executor) = executor_holding("");
    let template = json!({
        "cursor": "{cursor}",
        "missing": "{absent}",
        "fixed": null,
        "outer": { "x": null, "y": "{cursor}" },
    });
    let body = executor
        .substitute_value(
            &template,
            &json!({ "cursor": null }),
            super::KeptNulls::Named(&["cursor".to_owned()]),
        )
        .unwrap();
    assert_eq!(
        body,
        json!({ "cursor": null, "outer": { "y": null } }),
        "{body}"
    );
    // A query string cannot carry a JSON null: it is still left out there.
    let query = std::collections::HashMap::from([("cursor".to_owned(), "{cursor}".to_owned())]);
    let pairs = executor
        .substitute_params(&query, &json!({ "cursor": null }))
        .unwrap();
    assert!(pairs.is_empty(), "{pairs:?}");
}
