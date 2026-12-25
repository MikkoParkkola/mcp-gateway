// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What a failed token exchange tells the caller.

use axum::{Router, routing::post};
use tokio::net::TcpListener;

use super::*;

/// The refusal reaches the caller and the log. Mutant: it carries the
/// endpoint's address, where an operator may have put a key.
#[tokio::test]
async fn a_refusal_never_names_the_endpoint_address() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let answering = format!("http://{}/token", listener.local_addr().expect("addr"));
    let app = Router::new().route("/token", post(|| async { "not json" }));
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("sts");
    });
    let strategy = TokenExchangeStrategy::with_http_client(
        Arc::new(GatewayKeyPair::generate().expect("keygen")),
        300,
        reqwest::Client::new(),
    );
    let identity = VerifiedIdentity::new(
        "alice".to_owned(),
        String::new(),
        None,
        Vec::new(),
        "https://idp.invalid".to_owned(),
    );

    // Port 0 is refused by the OS at once.
    for (endpoint, says) in [
        (answering.as_str(), "response parse failed"),
        ("http://127.0.0.1:0/token", "connection failed"),
    ] {
        let backend = BackendDescriptor {
            id: "mail".to_owned(),
            audience: "https://mail.invalid".to_owned(),
            token_exchange_endpoint: Some(format!("{endpoint}?key=planted")),
            token_exchange_scope: None,
        };
        let refused = strategy
            .propagate(&identity, &backend)
            .await
            .expect_err("no token came back")
            .to_string();
        assert!(refused.contains(says), "{refused}");
        for part in ["planted", "127.0.0.1", "/token"] {
            assert!(!refused.contains(part), "{part}: {refused}");
        }
    }
    server.abort();
}
