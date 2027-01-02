// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What counts as a key in the cookies a tool file writes as plain text.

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
    let refuse = || async {
        (
            StatusCode::FORBIDDEN,
            "no right: made;up-4711, made-up-4712",
        )
    };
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
        "headers": { "Cookie": "sid=\"made;up-4711\"; id=\"made-up-4712\"" },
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
    let error = answer.await.expect_err("a refusal").to_string();
    assert!(error.contains("no right"), "{error}");
    assert!(!error.contains("471"), "{error}");
}
