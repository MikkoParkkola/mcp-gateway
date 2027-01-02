// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What counts as a key in the headers a tool file writes as plain text.

use axum::http::{HeaderMap, HeaderValue, StatusCode};
use serde_json::json;

use super::{CapabilityExecutor, keys_in};

/// The line itself always counts too, and comes last.
#[test]
fn a_cookie_counts_without_its_quotes() {
    for (line, wanted) in [
        ("sid=made-up-1", &["made-up-1"][..]),
        ("sid=\"made-up-1\"", &["made-up-1"]),
        ("sid=\"made;up-1\"; lang=fi", &["made;up-1", "fi"]),
        // A quote that never closes hides none of the cookies after it.
        ("sid=\"made-up-1; id=made-up-2", &["made-up-1", "made-up-2"]),
        ("sid=; id=\"\"", &[]),
        ("sid=made-up-1; id=made=up-2", &["made-up-1", "made=up-2"]),
    ] {
        let mut headers = HeaderMap::new();
        headers.insert("cookie", HeaderValue::from_static(line));
        let found = keys_in(&headers);
        let (last, values) = found.split_last().expect(line);
        assert_eq!(last, line);
        assert_eq!(values, wanted, "{line}");
    }
}

/// A service reads the value without the quotes, and may repeat it like that.
#[tokio::test]
async fn a_refusal_that_repeats_a_quoted_cookie_shows_no_key() {
    let headers = json!({ "Cookie": "sid=\"made;up-4711\"; id=\"made-up-4712\"" });
    let error = refused_with("no right: made;up-4711, made-up-4712", headers).await;
    assert!(error.contains("no right"), "{error}");
    assert!(!error.contains("471"), "{error}");
}

/// A short value such as `auth` stays, as it is in ordinary sentences.
#[tokio::test]
async fn a_refusal_that_repeats_a_parameter_shows_no_key() {
    let headers = json!({ "Authorization": "Custom token=\"made-up-4711\", qop=auth" });
    let error = refused_with("auth failed: invalid token made-up-4711", headers).await;
    assert!(error.contains("auth failed: invalid token"), "{error}");
    assert!(!error.contains("4711"), "{error}");
}

/// The error of a tool with `headers` whose service refuses it with `text`. By
/// 403: the text of a 401 is not shown at all.
async fn refused_with(text: &'static str, headers: serde_json::Value) -> String {
    let refuse = move || async move { (StatusCode::FORBIDDEN, text) };
    let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let service = axum::Router::new().fallback(refuse);
    tokio::spawn(async move { axum::serve(socket, service).await });

    let mut executor = CapabilityExecutor::new();
    executor.client = reqwest::Client::new().into();
    let config = json!({
        "base_url": format!("http://127.0.0.1:{port}"),
        "path": "/x",
        "method": "GET",
        "headers": headers,
    });
    let tool = json!({
        "name": "refused",
        "description": "d",
        "providers": { "primary": { "service": "rest", "config": config } },
    });
    let tool = crate::capability::parse_capability(&tool.to_string()).unwrap();
    let context =
        crate::capability::CapabilityExecutionContext::default().with_isolated_loopback_egress();
    let answer = executor.execute_with_context(&tool, json!({}), context);
    answer.await.expect_err("a refusal").to_string()
}
