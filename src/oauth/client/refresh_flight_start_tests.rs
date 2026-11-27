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
    CREDENTIAL_LOCK_WAIT, hold_across_processes, is_credential_lock_busy,
};
use crate::security::ssrf::is_ssrf_refusal;
use crate::transport::HttpTransport;

/// `client`'s transport, counting each browser open it attempts.
fn start_of(mut client: OAuthClient) -> (Arc<HttpTransport>, Arc<AtomicUsize>) {
    let opened = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&opened);
    client.open_browser = Box::new(move |_| {
        count.fetch_add(1, Ordering::SeqCst);
        true
    });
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
    let token_path = client.token_path_for_test();
    let _holder = hold_across_processes(
        &token_path,
        tokio::time::Instant::now() + CREDENTIAL_LOCK_WAIT,
    )
    .await
    .expect("the other process holds the lease");
    let (transport, opened) = start_of(client);
    let start = tokio::spawn(async move { transport.connect().await });
    // ponytail: real time for the start's discovery on loopback, then paused time skips the 90 s lock wait; a
    // discovery slower than 1 s fails this row loudly (the error is then not the busy one), never hides a bug.
    tokio::time::sleep(Duration::from_secs(1)).await;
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
