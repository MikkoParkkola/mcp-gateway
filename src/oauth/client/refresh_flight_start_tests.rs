// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! B12/B13: a backend start refreshes an expired, refreshable grant before it would log in. A refresh
//! the destination policy refuses, or one behind a busy credential lock, is not an expired grant: the start ends
//! with that error and opens no browser.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use crate::oauth::OAuthClient;
use crate::oauth::client::destination::client_with_refused_refresh;
use crate::oauth::client::refresh_flight::{
    CREDENTIAL_LOCK_WAIT, Flight, hold_across_processes, is_credential_lock_busy,
};
use crate::security::ssrf::is_ssrf_refusal;
use crate::transport::HttpTransport;

/// `client`'s transport, counting each browser open it attempts through the `with_open_browser` seam.
fn start_of(client: OAuthClient) -> (Arc<HttpTransport>, Arc<AtomicUsize>) {
    let opened = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&opened);
    let client = client.with_open_browser(Arc::new(move |_: &str| {
        count.fetch_add(1, Ordering::SeqCst);
        true
    }));
    let transport = HttpTransport::new_with_oauth(
        "http://127.0.0.1:1/mcp",
        std::collections::HashMap::new(),
        Duration::from_secs(5),
        true,
        Some(client),
        None,
    )
    .unwrap();
    (transport, opened)
}

/// B12: the start's refresh meets an SSRF refusal: the start ends with that refusal, no browser.
#[tokio::test]
async fn b12_a_refused_refresh_at_a_start_ends_it_without_a_login() {
    let dir = tempfile::tempdir().unwrap();
    let (transport, opened) = start_of(client_with_refused_refresh(dir.path()).await);
    let outcome = tokio::time::timeout(Duration::from_secs(10), transport.connect()).await;
    assert_eq!(opened.load(Ordering::SeqCst), 0, "the start opened a login");
    let error = outcome
        .expect("the start answered promptly")
        .expect_err("a refused refresh must surface");
    assert!(is_ssrf_refusal(&error), "not the refusal: {error}");
}

/// B13: the start's refresh meets a credential lock held by another process: the start ends with the lock-busy
/// error, no browser.
#[tokio::test]
async fn b13_a_busy_lock_at_a_start_ends_it_without_a_login() {
    let dir = tempfile::tempdir().unwrap();
    let client = client_with_refused_refresh(dir.path()).await;
    // Read from the client's own fields: the test accessor for this path is built only with the dashboard feature.
    let key = client
        .credential_key()
        .expect("a resolved issuer keys the store");
    let token_path = client.storage.token_path(&key, &client.resource_url);
    let _holder = hold_across_processes(
        &token_path,
        tokio::time::Instant::now() + CREDENTIAL_LOCK_WAIT,
    )
    .await
    .expect("the other process holds the lease");
    let (transport, opened) = start_of(client);
    let flight = Flight::of(&token_path);
    let start = tokio::spawn(async move { transport.connect().await });
    // Real time for the start's discovery on loopback, until its refresh holds the flight: from there to the lease
    // wait nothing touches a socket, so paused time can skip the 90 s lock wait.
    tokio::time::timeout(Duration::from_secs(20), async {
        while flight.lock.try_lock().is_ok() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the start's refresh reached the credential lock");
    tokio::time::pause();
    let outcome = tokio::time::timeout(CREDENTIAL_LOCK_WAIT * 2, start).await;
    assert_eq!(opened.load(Ordering::SeqCst), 0, "the start opened a login");
    let error = outcome
        .expect("the start answered inside twice the lock bound")
        .expect("start task")
        .expect_err("no token crosses a held lease");
    assert!(
        is_credential_lock_busy(&error),
        "not the lock-busy error: {error}"
    );
}

/// Refresh grants B11's provider has received (it never answers them).
static B11_REFRESHES: AtomicUsize = AtomicUsize::new(0);

/// A signed-in client whose grant has lapsed, against a loopback issuer whose refresh grant never answers.
async fn lapsed_with_a_hung_refresh(dir: &std::path::Path) -> OAuthClient {
    use crate::backend::tests::login_server::{TokenEndpoint, Upstream, issuing_server_with};
    use crate::security::ssrf::DestinationPolicy;
    let issuer = issuing_server_with(
        3600,
        Upstream::Plain,
        TokenEndpoint::RefreshStallsCounted(&B11_REFRESHES),
    )
    .await;
    let mut client = OAuthClient::with_destination(
        DestinationPolicy::Private,
        crate::oauth::client::destination::http_client(DestinationPolicy::Private).unwrap(),
        "hung-refresh".to_string(),
        format!("{issuer}/mcp"),
        vec![],
        Arc::new(crate::oauth::TokenStorage::new(dir.to_path_buf()).unwrap()),
        crate::oauth::OAuthClientConfig::default(),
    );
    client
        .initialize()
        .await
        .expect("the issuer's metadata answers");
    *client.client_id.write() = Some("hung-refresh-client".to_string());
    let mut lapsed =
        crate::oauth::TokenInfo::from_response("old".into(), None, Some("r".into()), None, None);
    lapsed.expires_at = Some(1);
    let key = client.credential_key().unwrap();
    client
        .storage
        .save(&key, &client.resource_url, &lapsed)
        .unwrap();
    *client.current_token.write() = Some(lapsed);
    client
}

/// B11: the start's refresh never answers: the start ends at its own deadline (600 s from setting out) with the
/// start's timeout outcome, and no browser. In production the refresh request's own timeout ends it first, so the
/// deadline arm is a backstop; one jump past the deadline makes both due, and the row proves the deadline wins.
#[tokio::test]
async fn b11_a_hung_refresh_at_a_start_ends_at_its_deadline() {
    let dir = tempfile::tempdir().unwrap();
    let (transport, opened) = start_of(lapsed_with_a_hung_refresh(dir.path()).await);
    let before = B11_REFRESHES.load(Ordering::SeqCst);
    let start = tokio::spawn(async move { transport.connect().await });
    // Real time until the refresh is at the provider, which never answers it; from then on no I/O can race the jump.
    tokio::time::timeout(Duration::from_secs(20), async {
        while B11_REFRESHES.load(Ordering::SeqCst) == before {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the start's refresh reached the provider");
    tokio::time::pause();
    tokio::time::advance(crate::oauth::login_gate::DETACHED_DEADLINE + Duration::from_secs(1))
        .await;
    tokio::time::resume();
    let outcome = tokio::time::timeout(Duration::from_secs(10), start).await;
    assert_eq!(opened.load(Ordering::SeqCst), 0, "the start opened a login");
    let error = outcome
        .expect("the start outlived its deadline")
        .expect("start task")
        .expect_err("a hung refresh hands back no token");
    assert!(
        matches!(error, crate::Error::BackendTimeout(_)),
        "not the start's timeout: {error:?}"
    );
}
