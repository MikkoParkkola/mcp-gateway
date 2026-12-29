// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A sign-in server's answer over 1 MiB is refused while it is read, with an
//! error naming the limit and the status, and proves nothing about the client.
//! Nor does one that breaks off on the way.

use std::sync::Arc;

use super::*;
use crate::test_big_answer::serve;

const RESOURCE: &str = "https://backend.example.com/mcp";
const BACKEND: &str = "limit-backend";
const OVER: usize = 1024 * 1024 + 1;
const REJECTED: &str = r#"{"error":"invalid_client"}"#;
const TOKEN: &str = r#"{"access_token":"at-1","token_type":"Bearer","expires_in":60}"#;

/// A client whose id came from registration, so a rejection would purge it.
fn client(dir: &std::path::Path, issuer: &str) -> OAuthClient {
    let storage = Arc::new(TokenStorage::new(dir.to_path_buf()).unwrap());
    let mut client = OAuthClient::new(
        Client::builder().no_proxy().build().unwrap(),
        BACKEND.to_string(),
        RESOURCE.to_string(),
        vec![],
        storage,
        OAuthClientConfig::default(),
    );
    client.auth_metadata = Some(
        serde_json::from_value(serde_json::json!({
            "issuer": issuer,
            "authorization_endpoint": format!("{issuer}/authorize"),
            "token_endpoint": format!("{issuer}/token"),
            "grant_types_supported": ["client_credentials"],
            "code_challenge_methods_supported": ["S256"],
        }))
        .unwrap(),
    );
    let key = client.credential_key().unwrap();
    client
        .storage
        .save_client_id(&key, RESOURCE, "registered-1")
        .unwrap();
    *client.client_id.write() = Some("registered-1".to_string());
    *client.client_id_source.write() = Some(ClientIdSource::Registered);
    client
}

fn assert_limit(error: &Error, status: u16) {
    assert!(matches!(error, Error::OAuth(_)), "{error:?}");
    let text = error.to_string();
    assert!(text.contains("1 MiB"), "names the limit: {text}");
    assert!(text.contains(&status.to_string()), "names {status}: {text}");
    assert!(!text.contains("127.0.0.1"), "names the host: {text}");
}

/// Mutants: either reader's error names the host, or its log line does not.
#[test]
fn only_the_log_names_the_host_of_an_oversized_answer() {
    use crate::oauth::answer::{error_text, json};
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    for status in [200, 401] {
        let (error, log) = crate::test_log_capture::capture_warnings(|| {
            runtime.block_on(async {
                let base = serve(status, OVER, |_| "{}".to_string()).await;
                let http = Client::builder().no_proxy().build().unwrap();
                let answer = http.get(base).send().await.unwrap();
                if status == 200 {
                    json::<serde_json::Value>("Sign-in", answer).await.err()
                } else {
                    error_text("Sign-in", answer).await.err()
                }
            })
        });
        assert_limit(&error.expect("over the limit"), status);
        assert!(log.contains("host=127.0.0.1"), "the log: {log}");
        assert!(!log.contains("127.0.0.1:"), "more than the host: {log}");
    }
}

fn assert_still_registered(client: &OAuthClient) {
    let key = client.credential_key().unwrap();
    assert_eq!(client.client_id.read().as_deref(), Some("registered-1"));
    assert_eq!(
        client.storage.load_client_id(&key, RESOURCE).as_deref(),
        Some("registered-1")
    );
}

/// Answers one request on loopback with `status` and `lead`, announces one
/// byte more than it sends, and hangs up. The base URL is returned.
async fn serve_cut_off(status: u16, lead: &'static str) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let read = stream.read(&mut [0_u8; 2048]).await.unwrap();
        assert!(read > 0, "premise: a request came");
        let announced = lead.len() + 1;
        let answer = format!("HTTP/1.1 {status} X\r\ncontent-length: {announced}\r\n\r\n{lead}");
        stream.write_all(answer.as_bytes()).await.unwrap();
        stream.shutdown().await.unwrap();
        // Until the client hangs up too: a close with request bytes unread
        // resets the connection, and the answer could be lost with it.
        let _ = stream.read_to_end(&mut Vec::new()).await;
    });
    base
}

#[tokio::test]
async fn an_error_answer_that_breaks_off_reads_as_empty() {
    let http = Client::builder().no_proxy().build().unwrap();
    let base = serve_cut_off(401, REJECTED).await;
    let answer = http.get(base).send().await.expect("the head arrives");
    let text = crate::oauth::answer::error_text("Sign-in", answer).await;
    assert_eq!(text.expect("not a size refusal"), "");
}

/// What came before the break is a whole document, and still not used: no
/// token is taken from it, and no rejection purges the client.
#[tokio::test]
async fn a_client_credentials_answer_that_breaks_off_is_an_ordinary_failure() {
    for (status, lead, says) in [
        (401, REJECTED, "Client credentials failed: HTTP 401"),
        (200, TOKEN, "Failed to parse credentials response: "),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let issuer = serve_cut_off(status, lead).await;
        let client = client(dir.path(), &issuer);
        let error = client
            .try_client_credentials(client.issuer_current().unwrap())
            .await
            .expect_err("the answer broke off");
        assert!(matches!(error, Error::OAuth(_)), "{error:?}");
        let text = error.to_string();
        assert!(text.contains(says), "{text}");
        for hidden in ["at-1", "invalid_client", "127.0.0.1"] {
            assert!(!text.contains(hidden), "{hidden} is shown: {text}");
        }
        assert_still_registered(&client);
    }
}

#[tokio::test]
async fn an_oversized_client_credentials_answer_is_refused_and_keeps_the_client() {
    for (status, lead) in [(401, REJECTED), (200, TOKEN)] {
        let dir = tempfile::tempdir().unwrap();
        let issuer = serve(status, OVER, |_| lead.to_string()).await;
        let client = client(dir.path(), &issuer);
        let error = client
            .try_client_credentials(client.issuer_current().unwrap())
            .await
            .expect_err("over the limit");
        assert_limit(&error, status);
        assert_still_registered(&client);
    }
}

#[tokio::test]
async fn an_oversized_code_exchange_answer_is_refused_and_keeps_the_client() {
    for (status, lead) in [(401, REJECTED), (200, TOKEN)] {
        let dir = tempfile::tempdir().unwrap();
        let issuer = serve(status, OVER, |_| lead.to_string()).await;
        let client = client(dir.path(), &issuer);
        let spent = client.issuer_current().unwrap().spend(&client).unwrap();
        let error = client
            .exchange_code(spent, "code", "http://127.0.0.1:9/callback", "verifier")
            .await
            .expect_err("over the limit");
        assert_limit(&error, status);
        assert_still_registered(&client);
    }
}

/// Uncertain, not rejected: the sent refresh token may have been used, so its
/// error reaches the caller and the client is kept. A server not yet seen to
/// keep its refresh tokens may rotate them, so the sent one is retired.
#[tokio::test]
async fn an_oversized_refresh_answer_is_uncertain_and_keeps_the_client() {
    for (status, lead) in [(401, REJECTED), (200, TOKEN)] {
        let dir = tempfile::tempdir().unwrap();
        let issuer = serve(status, OVER, |_| lead.to_string()).await;
        let client = client(dir.path(), &issuer);
        let mut token = TokenInfo::from_response(
            "old".to_string(),
            Some("Bearer".to_string()),
            Some("refresh-1".to_string()),
            Some(3600),
            None,
        );
        token.expires_at = Some(1);
        let key = client.credential_key().unwrap();
        client.storage.save(&key, RESOURCE, &token).unwrap();
        *client.current_token.write() = Some(token);
        let error = client
            .refresh_token(crate::oauth::login_gate::FlightWait::Queue)
            .await
            .expect_err("over the limit");
        assert_limit(&error, status);
        assert_still_registered(&client);
        let stored = client.storage.load(&key, RESOURCE).expect("a stored token");
        assert_eq!(stored.access_token, "old");
        assert_eq!(stored.refresh_token, None, "it may be used up");
    }
}

#[tokio::test]
async fn an_oversized_registration_answer_is_refused() {
    for (status, lead) in [(400, "{}"), (201, r#"{"client_id":"reg-1"}"#)] {
        let dir = tempfile::tempdir().unwrap();
        let base = serve(status, OVER, |_| lead.to_string()).await;
        let error = client(dir.path(), &base)
            .register_client(&format!("{base}/register"), "http://127.0.0.1:9/callback")
            .await
            .expect_err("over the limit");
        assert_limit(&error, status);
    }
}

/// An error, not "no document here": that would pass over what it names.
#[tokio::test]
async fn an_oversized_resource_document_is_refused_not_absent() {
    let dir = tempfile::tempdir().unwrap();
    let base = serve(200, OVER, |base| format!(r#"{{"resource":"{base}"}}"#)).await;
    let mut client = client(dir.path(), &base);
    client.resource_url = base;
    let error = client
        .discover_resource_metadata()
        .await
        .expect_err("over the limit");
    assert_limit(&error, 200);
}

#[tokio::test]
async fn an_oversized_metadata_document_is_refused() {
    let base = serve(200, OVER, |base| {
        serde_json::json!({
            "issuer": base,
            "authorization_endpoint": format!("{base}/authorize"),
            "token_endpoint": format!("{base}/token"),
        })
        .to_string()
    })
    .await;
    let http = Client::builder().no_proxy().build().unwrap();
    let error = AuthorizationServerMetadata::discover(&http, &base, IssuerSource::Origin)
        .await
        .expect_err("over the limit");
    assert_limit(&error, 200);
}
