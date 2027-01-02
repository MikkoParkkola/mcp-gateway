// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The gateway's HTTP listener, plain or mTLS, and how it stops (#2147).

use std::future::{Future, Ready, ready};
use std::io;
use std::net::SocketAddr;

use axum::Router;
use axum_server::accept::Accept;
use tokio::net::TcpStream;

use crate::Result;
use crate::config::Config;

/// What every accepted connection passes first, plain or mTLS.
#[derive(Clone, Copy, Debug)]
pub(super) struct Accepted;

impl<S> Accept<TcpStream, S> for Accepted {
    type Stream = TcpStream;
    type Service = S;
    type Future = Ready<io::Result<(TcpStream, S)>>;

    fn accept(&self, stream: TcpStream, service: S) -> Self::Future {
        // A streamed answer goes out in small pieces. Held back, the second
        // waits until the client acknowledges the first, about 40 ms on Linux.
        // A socket that refuses the option still serves, only slower.
        let _ = stream.set_nodelay(true);
        #[cfg(test)]
        accepted::announce(&stream);
        ready(Ok((stream, service)))
    }
}

/// Serve `app` on the already bound `listener` until `shutdown` resolves.
///
/// Both transports stop the same way (#2147): after the signal the listener
/// refuses new connections and gives open requests `grace`: the HTTP stop's
/// budget leaves room after it for the saves and the backend stop.
/// At the deadline `axum_server` returns and signals every open connection to
/// drop; each drops its request, and the request's in-flight permit, shortly
/// after, so the drain that follows in `run` does not wait a second timeout.
pub(super) async fn serve(
    app: Router,
    listener: std::net::TcpListener,
    addr: SocketAddr,
    config: &Config,
    grace: std::time::Duration,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<()> {
    let handle = axum_server::Handle::<SocketAddr>::new();
    let bridge = handle.clone();
    tokio::spawn(async move {
        shutdown.await;
        // One call is enough: axum_server keeps the signal as a stored flag
        // its accept loop reads each iteration, so it cannot fire too early.
        bridge.graceful_shutdown(Some(grace));
    });
    if config.mtls.enabled {
        return super::support::serve_tls(app, listener, addr, &config.mtls, handle).await;
    }
    // Unlike `axum::serve`, this does not enable HTTP/2 extended CONNECT
    // (RFC 8441). Nothing here serves WebSockets; a WebSocket route would need
    // `http_builder().http2().enable_connect_protocol()`.
    // Plain HTTP has no TLS: its listener errors are I/O errors.
    axum_server::from_tcp(listener)?
        .acceptor(Accepted)
        .handle(handle)
        .serve(app.into_make_service_with_connect_info::<SocketAddr>())
        .await?;
    Ok(())
}

#[cfg(test)]
#[allow(dead_code, reason = "parts without a listener row never call it")]
#[path = "listener_accepted_tests.rs"]
pub(super) mod accepted;

#[cfg(tp4)]
#[cfg(test)]
#[path = "listener_tests.rs"]
mod tests;
