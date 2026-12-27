// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Discovery never prints the login or query an issuer address carries.

use super::*;

/// What `issuer_with_login` hides in an address: neither may be printed.
const LOGIN: &str = "pw-41c7e0";
const QUERY_KEY: &str = "qk-9d25fa";

/// `authority` spelled as an issuer that carries a login and a query.
fn issuer_with_login(authority: &str) -> String {
    format!("http://op:{LOGIN}@{authority}/?key={QUERY_KEY}")
}

// Current-thread: the capture only sees this thread.
#[tokio::test(flavor = "current_thread")]
async fn a_discovered_issuer_is_logged_without_its_login_or_query() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let authority = listener.local_addr().unwrap().to_string();
    let issuer = issuer_with_login(&authority);
    serve_metadata_at(listener, &issuer).await;
    let client = Client::builder().no_proxy().build().unwrap();

    let (guard, buffer) = crate::oauth::callback::tests::capture();
    let found =
        AuthorizationServerMetadata::discover(&client, &issuer, IssuerSource::Advertised).await;
    drop(guard);

    assert_eq!(found.expect("the issuer matches").issuer, issuer);
    let log = String::from_utf8(buffer.lock().unwrap().clone()).unwrap();
    let line = log
        .lines()
        .find(|line| line.contains("Discovered authorization server"))
        .unwrap_or_else(|| panic!("premise: the discovery is logged:\n{log}"));
    assert!(line.contains(&authority), "the host stays: {line}");
    assert!(!log.contains(LOGIN), "the login is logged: {log}");
    assert!(!log.contains(QUERY_KEY), "the query is logged: {log}");
}

#[tokio::test]
async fn an_issuer_mismatch_names_both_sides_without_login_or_query() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let authority = listener.local_addr().unwrap().to_string();
    serve_metadata_at(listener, &issuer_with_login("claimed.invalid")).await;
    let client = Client::builder().no_proxy().build().unwrap();

    let text = AuthorizationServerMetadata::discover(
        &client,
        &issuer_with_login(&authority),
        IssuerSource::Advertised,
    )
    .await
    .expect_err("another issuer is refused")
    .to_string();

    assert!(text.contains("issuer mismatch"), "premise: {text}");
    for host in [authority.as_str(), "claimed.invalid"] {
        assert!(text.contains(host), "{host} is not named: {text}");
    }
    assert!(!text.contains(LOGIN), "the login is shown: {text}");
    assert!(!text.contains(QUERY_KEY), "the query is shown: {text}");
}

/// The other server writes this text, so it may be anything.
#[tokio::test]
async fn a_claimed_issuer_that_is_no_address_is_not_repeated() {
    let (listener, _) = bound_base().await;
    let base = serve_metadata_at(listener, "marker-word").await;
    let client = Client::builder().no_proxy().build().unwrap();

    let text = AuthorizationServerMetadata::discover(&client, &base, IssuerSource::Origin)
        .await
        .expect_err("another issuer is refused")
        .to_string();

    assert!(text.contains("issuer mismatch"), "premise: {text}");
    assert!(text.contains(&base), "the asked server stays: {text}");
    assert!(!text.contains("marker-word"), "the claim is shown: {text}");
}
