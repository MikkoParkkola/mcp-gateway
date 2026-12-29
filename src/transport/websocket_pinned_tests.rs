// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! T10: the pinned upgrade connects to the checked address yet keeps the
//! configured name for SNI and `Host`, after exactly one lookup. The address
//! check itself is exercised with `Configured` here (loopback is the only
//! server a test has); `Public` refusing that address is the last test.

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_tungstenite::MaybeTlsStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::handshake::client::Request;

use super::{Upgraded, connect, connect_pinned};
use crate::Result;
use crate::security::ssrf::{DestinationPolicy, HostResolver};

const WAIT: Duration = Duration::from_secs(5);
/// Only ends a hung row; a busy machine stays far below it.
const HANG_GUARD: Duration = Duration::from_secs(60);

/// Answers every name with loopback and counts lookups.
#[derive(Default)]
struct Loopback {
    lookups: Arc<AtomicUsize>,
}

impl HostResolver for Loopback {
    fn lookup(
        &self,
        _host: &str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>>> + Send + '_>> {
        self.lookups.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]) })
    }
}

#[tokio::test]
async fn pinned_websocket_keeps_sni() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (sni_tx, sni_rx) = oneshot::channel();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let acceptor = tokio_rustls::LazyConfigAcceptor::new(
            tokio_rustls::rustls::server::Acceptor::default(),
            stream,
        );
        if let Ok(start) = acceptor.await {
            let _ = sni_tx.send(start.client_hello().server_name().map(str::to_owned));
        }
    });
    let resolver = Loopback::default();
    let request = format!("wss://sni.test:{port}/")
        .into_client_request()
        .unwrap();
    // No certificate is ever offered, so the upgrade fails; the ClientHello is
    // what this checks.
    let _ = tokio::time::timeout(
        WAIT,
        connect_pinned(request, DestinationPolicy::Configured, &resolver),
    )
    .await;
    let sni = tokio::time::timeout(WAIT, sni_rx)
        .await
        .expect("the pinned address received a TLS ClientHello")
        .unwrap();
    assert_eq!(
        sni.as_deref(),
        Some("sni.test"),
        "SNI is the configured name"
    );
    assert_eq!(resolver.lookups.load(Ordering::SeqCst), 1, "resolved once");
}

/// Sends the upgrade request's `Host` header once the handshake reads it.
struct HostCapture(oneshot::Sender<Option<String>>);

impl tokio_tungstenite::tungstenite::handshake::server::Callback for HostCapture {
    fn on_request(
        self,
        request: &tokio_tungstenite::tungstenite::handshake::server::Request,
        response: tokio_tungstenite::tungstenite::handshake::server::Response,
    ) -> std::result::Result<
        tokio_tungstenite::tungstenite::handshake::server::Response,
        tokio_tungstenite::tungstenite::handshake::server::ErrorResponse,
    > {
        let host = request
            .headers()
            .get("host")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let _ = self.0.send(host);
        Ok(response)
    }
}

#[tokio::test]
async fn pinned_websocket_keeps_host() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (host_tx, host_rx) = oneshot::channel();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let _ = tokio_tungstenite::accept_hdr_async(stream, HostCapture(host_tx)).await;
    });
    let resolver = Loopback::default();
    let request = format!("ws://sni.test:{port}/")
        .into_client_request()
        .unwrap();
    tokio::time::timeout(
        WAIT,
        connect_pinned(request, DestinationPolicy::Configured, &resolver),
    )
    .await
    .expect("upgrade must not hang")
    .expect("the pinned address completes the upgrade");
    let host = host_rx.await.unwrap();
    assert_eq!(
        host,
        Some(format!("sni.test:{port}")),
        "Host is the configured name"
    );
    assert_eq!(resolver.lookups.load(Ordering::SeqCst), 1, "resolved once");
}

/// The request for a backend that upgrades one connection and keeps it open.
async fn one_backend() -> Request {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let _open = tokio_tungstenite::accept_async(stream).await;
        std::future::pending::<()>().await;
    });
    format!("ws://127.0.0.1:{port}/")
        .into_client_request()
        .unwrap()
}

/// Reads the option back from the socket under an upgraded connection.
fn assert_sends_at_once((socket, _): &Upgraded) {
    let MaybeTlsStream::Plain(tcp) = socket.get_ref() else {
        panic!("a ws:// connection is plain TCP");
    };
    assert!(tcp.nodelay().unwrap(), "small packets are held back");
}

#[tokio::test]
async fn configured_backend_sends_small_packets_at_once() {
    let request = one_backend().await;
    let resolver = Loopback::default();
    let connecting = Box::pin(connect(request, DestinationPolicy::Configured, &resolver));
    let upgraded = tokio::time::timeout(HANG_GUARD, connecting)
        .await
        .expect("upgrade must not hang")
        .expect("the backend completes the upgrade");
    assert_sends_at_once(&upgraded);
}

#[tokio::test]
async fn pinned_backend_sends_small_packets_at_once() {
    let request = one_backend().await;
    let resolver = Loopback::default();
    let connecting = connect_pinned(request, DestinationPolicy::Configured, &resolver);
    let upgraded = tokio::time::timeout(HANG_GUARD, connecting)
        .await
        .expect("upgrade must not hang")
        .expect("the backend completes the upgrade");
    assert_sends_at_once(&upgraded);
}

#[tokio::test]
async fn public_refuses_a_name_that_resolves_private() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepted = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&accepted);
    tokio::spawn(async move {
        while listener.accept().await.is_ok() {
            counter.fetch_add(1, Ordering::SeqCst);
        }
    });
    let resolver = Loopback::default();
    let request = format!("ws://sni.test:{port}/")
        .into_client_request()
        .unwrap();
    let error = tokio::time::timeout(
        WAIT,
        connect_pinned(request, DestinationPolicy::Public, &resolver),
    )
    .await
    .expect("refusal must not hang")
    .expect_err("loopback is private")
    .to_string();
    assert!(error.contains("SSRF blocked"), "{error}");
    assert!(error.contains("sni.test"), "names the host: {error}");
    assert_eq!(accepted.load(Ordering::SeqCst), 0, "nothing connected");
}

/// Answers every name with a public address first and loopback second.
struct PublicThenLoopback;

impl HostResolver for PublicThenLoopback {
    fn lookup(
        &self,
        _host: &str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>>> + Send + '_>> {
        Box::pin(async {
            Ok(vec![
                IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
                IpAddr::V4(Ipv4Addr::LOCALHOST),
            ])
        })
    }
}

#[tokio::test]
async fn public_checks_every_resolved_address() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepted = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&accepted);
    tokio::spawn(async move {
        while listener.accept().await.is_ok() {
            counter.fetch_add(1, Ordering::SeqCst);
        }
    });
    let request = format!("ws://mixed.test:{port}/")
        .into_client_request()
        .unwrap();
    let error = tokio::time::timeout(
        WAIT,
        connect_pinned(request, DestinationPolicy::Public, &PublicThenLoopback),
    )
    .await
    .expect("refusal must not hang")
    .expect_err("one private answer refuses the name")
    .to_string();
    assert!(error.contains("SSRF blocked"), "{error}");
    assert_eq!(accepted.load(Ordering::SeqCst), 0, "nothing connected");
}
