// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! OAuth Callback Server
//!
//! A minimal HTTP server to receive the OAuth authorization code
//! after user authorization in the browser.
//!
//! When `callback_host` is `None` or `"localhost"` the server dual-binds
//! 127.0.0.1 **and** `[::1]` on the same port so that browsers which resolve
//! `localhost` to either address family work without extra configuration.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use axum::{
    Router,
    extract::{Query, State},
    response::{Html, IntoResponse, Response},
    routing::get,
};
use serde::Deserialize;
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tracing::{debug, info, warn};

use crate::{Error, Result};

mod listening;
use listening::{Listed, Waiting};
#[cfg(feature = "webui")]
pub(crate) use listening::{PortHolder, holder_of};

/// OAuth callback query parameters
#[derive(Debug, Deserialize)]
pub struct CallbackParams {
    /// Authorization code
    pub code: Option<String>,

    /// State parameter (for CSRF protection)
    pub state: Option<String>,

    /// Error code
    pub error: Option<String>,

    /// Error description
    pub error_description: Option<String>,

    /// The issuer the authorization response came from (RFC 9207).
    ///
    /// Carried rather than checked here: the specification requires the
    /// comparison to happen before the code is redeemed, and the recorded
    /// issuer belongs to the client that started the flow, not to this server.
    pub iss: Option<String>,
}

/// OAuth callback result
#[derive(Debug)]
pub struct CallbackResult {
    /// Authorization code
    pub code: String,

    /// State parameter (validated but kept for debugging)
    #[allow(dead_code)]
    pub state: String,

    /// The issuer the authorization server named, when it named one.
    pub iss: Option<String>,
}

/// State shared with the callback handler
struct CallbackState {
    waiting: Arc<Waiting>,
    expected_state: String,
    tx: Option<oneshot::Sender<Result<CallbackResult>>>,
}

/// A running callback server
pub struct CallbackServer {
    /// The URL where the callback server is listening
    pub callback_url: String,
    /// Receiver for the callback result
    receiver: oneshot::Receiver<Result<CallbackResult>>,
    /// Server task handles (one per bound address)
    server_handles: Vec<tokio::task::JoinHandle<Result<()>>>,
    /// Dropped only once every listener has let go of its socket (MIK-7982).
    closed: Option<tokio_util::sync::DropGuard>,
    /// Whose login this is, for a start that finds the port taken.
    waiting: Arc<Waiting>,
}

/// Why a callback server did not start.
#[derive(Debug)]
pub(crate) struct NotListening {
    /// The address something else holds, if that is why.
    pub(crate) taken: Option<SocketAddr>,
    pub(crate) reason: String,
}

impl NotListening {
    fn on(addr: SocketAddr, error: &std::io::Error) -> Self {
        Self {
            taken: (error.kind() == std::io::ErrorKind::AddrInUse).then_some(addr),
            reason: format!("Failed to bind callback server on {addr}: {error}"),
        }
    }
}

impl CallbackServer {
    /// Name the server this login is for.
    pub(crate) fn held_by(&self, backend: &str) {
        let _ = self.waiting.backend.set(backend.to_owned());
    }

    /// The link is out: this login ends at `at` if nobody completes it.
    pub(crate) fn waits_until(&self, at: std::time::SystemTime) {
        let _ = self.waiting.until.set(at);
    }

    /// Hold `guard` until the listeners are closed, however this server ends.
    pub(crate) fn hold_until_closed(&mut self, guard: tokio_util::sync::DropGuard) {
        self.closed = Some(guard);
    }

    /// Stop listening without waiting for a callback, for an authorization
    /// abandoned before the browser was sent anywhere. Returns once the
    /// listeners have let go of their sockets.
    pub(crate) async fn stop(self) {
        self.shutdown().await;
    }
    /// Tests only: every login waits through [`Self::wait_within`] (MIK-7982).
    #[cfg(test)]
    pub async fn wait_for_callback(mut self) -> Result<(String, CallbackResult)> {
        let result = (&mut self.receiver)
            .await
            .map_err(|_| Error::OAuth("Callback channel closed unexpectedly".to_string()))?;

        // The listeners have done their job; dropping `self` aborts them.
        result.map(|r| (std::mem::take(&mut self.callback_url), r))
    }

    /// Wait for the callback to be received, ended without an answer when `window`
    /// passes or `cancel` fires (MIK-7982). On those ends the listeners are
    /// closed before this returns, so the port is free for the next login.
    pub(crate) async fn wait_within(
        mut self,
        window: std::time::Duration,
        cancel: &tokio_util::sync::CancellationToken,
    ) -> std::result::Result<Result<(String, CallbackResult)>, Unanswered> {
        let unanswered = tokio::select! {
            answer = &mut self.receiver => {
                let result = answer
                    .map_err(|_| Error::OAuth("Callback channel closed unexpectedly".to_string()))
                    .and_then(|r| r);
                let callback_url = std::mem::take(&mut self.callback_url);
                // Closed before the login reports its end, so a restart or a
                // new login can bind a fixed callback port at once.
                self.shutdown().await;
                return Ok(result.map(|r| (callback_url, r)));
            }
            () = tokio::time::sleep(window) => Unanswered::Window,
            () = cancel.cancelled() => Unanswered::Cancelled,
        };
        self.shutdown().await;
        Err(unanswered)
    }

    /// Abort every listener and wait until each has let go of its socket.
    /// Dropping alone frees a port only on the listener's next poll.
    async fn shutdown(mut self) {
        for handle in &self.server_handles {
            handle.abort();
        }
        // Each handle leaves `self` only once joined: a shutdown interrupted
        // mid-way leaves the rest to `Drop`, which keeps the guard until then.
        while let Some(handle) = self.server_handles.last_mut() {
            let _ = handle.await;
            self.server_handles.pop();
        }
    }
}

/// How a bounded callback wait ended without an answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Unanswered {
    /// The authorization window passed.
    Window,
    /// The login was cancelled (restart or shutdown of its backend).
    Cancelled,
}

impl Drop for CallbackServer {
    /// Every way a server ends closes its listeners, a wait dropped mid-way
    /// (a cancelled or timed-out caller) included: dropping a `JoinHandle`
    /// alone would detach the listener and keep its port (MIK-7982 F2).
    fn drop(&mut self) {
        for handle in &self.server_handles {
            handle.abort();
        }
        // An aborted listener frees its port only when next polled: the
        // guard is dropped once each one has actually ended.
        let handles = std::mem::take(&mut self.server_handles);
        if let Some(guard) = self.closed.take()
            && !handles.is_empty()
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            runtime.spawn(async move {
                for handle in handles {
                    let _ = handle.await;
                }
                drop(guard);
            });
        }
    }
}

/// The configured host as a loopback IP literal, if it is one (brackets
/// allowed). Such a host is bound and named exactly as configured, so the
/// address the redirect URI names is the address that answers (#2578).
/// Anything else keeps today's behaviour: bound on 127.0.0.1, named
/// `localhost`, and the callback never listens beyond loopback.
fn loopback_literal(host: &str, dual_bind: bool) -> Option<IpAddr> {
    let ip = unbracketed(host)
        .parse::<IpAddr>()
        .ok()
        .filter(IpAddr::is_loopback);
    if !dual_bind && ip.is_none() {
        warn!(
            event = "oauth.callback_server.host_not_loopback",
            host,
            "callback_host is neither localhost nor a loopback IP: the callback listens on \
             127.0.0.1 and the redirect URI names localhost"
        );
    }
    ip
}

/// `host` without the brackets an IPv6 literal may be written in.
fn unbracketed(host: &str) -> &str {
    host.trim_start_matches('[').trim_end_matches(']')
}

/// The host as the redirect URI names it: a loopback IP literal as
/// configured, IPv6 in brackets as a URI authority requires; otherwise
/// `localhost`, where the callback listens.
///
/// An IPv6 literal keeps the configured spelling rather than the parsed
/// address re-printed: a provider compares the redirect URI as a string, so a
/// client registered with `[0:0:0:0:0:0:0:1]` must not be sent `[::1]`
/// (MIK-7739). `host` parsed as that address once unbracketed, so it holds only
/// hex digits, colons and dots.
fn url_host(host: &str, loopback_ip: Option<IpAddr>) -> String {
    match loopback_ip {
        Some(IpAddr::V6(_)) => format!("[{}]", unbracketed(host)),
        Some(IpAddr::V4(v4)) => v4.to_string(),
        None => "localhost".to_string(),
    }
}

/// Start a callback server and return it immediately
///
/// When `host` is `None` or `"localhost"`, the server binds both
/// `127.0.0.1:<port>` and `[::1]:<port>` so that browsers which resolve
/// `localhost` to the IPv6 loopback address still reach the callback.  The
/// IPv6 bind is attempted on a best-effort basis; if the system has no IPv6
/// loopback the port is still reachable over IPv4.
///
/// `path` defaults to `/oauth/callback`.
///
/// This allows the caller to get the callback URL before waiting for the
/// callback, which is necessary to build the authorization URL correctly.
#[cfg(test)]
pub async fn start_callback_server(
    expected_state: String,
    host: Option<&str>,
    port: Option<u16>,
    path: Option<&str>,
) -> Result<CallbackServer> {
    start_callback_server_with(SuccessPage::Close, expected_state, host, port, path)
        .await
        .map_err(|failed| Error::OAuth(failed.reason))
}

/// What the page of a good callback tells the person.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SuccessPage {
    /// The login is done: the window can be closed.
    Close,
    /// A dashboard sign-in: return to the dashboard and confirm, or the login
    /// is lost.
    ConfirmInDashboard,
}

impl SuccessPage {
    fn html(self) -> &'static str {
        match self {
            Self::Close => {
                "<html><body><h1>Authorization Successful!</h1><p>You can close this window.</p></body></html>"
            }
            Self::ConfirmInDashboard => {
                "<html><body><h1>Almost done</h1><p>Return to the dashboard and confirm to finish signing in.</p></body></html>"
            }
        }
    }
}

/// [`start_callback_server`] with the page a good callback shows chosen.
pub(crate) async fn start_callback_server_with(
    page: SuccessPage,
    expected_state: String,
    host: Option<&str>,
    port: Option<u16>,
    path: Option<&str>,
) -> std::result::Result<CallbackServer, NotListening> {
    let waiting = Waiting::new(page);
    let effective_host = host.unwrap_or("localhost");
    let callback_path = path.unwrap_or("/oauth/callback");
    let dual_bind = effective_host == "localhost";
    let loopback_ip = loopback_literal(effective_host, dual_bind);

    // Bind the primary address first so we can learn the kernel-assigned
    // port when `port` is `None`.
    let primary_addr = SocketAddr::new(
        loopback_ip.unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        port.unwrap_or(0),
    );
    let primary_listener = TcpListener::bind(primary_addr)
        .await
        .map_err(|e| NotListening::on(primary_addr, &e))?;

    let bound_addr = primary_listener.local_addr().map_err(|e| NotListening {
        taken: None,
        reason: format!("Failed to get callback server address: {e}"),
    })?;
    let primary_listed = Listed::new(bound_addr, &waiting);
    let actual_port = bound_addr.port();

    // #144: when using localhost, also try to bind the IPv6 loopback so
    // browsers that resolve localhost → ::1 can reach the server.
    let ipv6_addr = SocketAddr::from((Ipv6Addr::LOCALHOST, actual_port));
    let ipv6_listener: Option<TcpListener> = if dual_bind {
        match TcpListener::bind(ipv6_addr).await {
            Ok(l) => {
                info!(
                    event = "oauth.callback_server.bind",
                    host = "[::1]",
                    port = actual_port,
                    "OAuth callback server also bound on IPv6 loopback"
                );
                Some(l)
            }
            // A browser may open `localhost` there and hand the code to
            // whatever listens. A port the system picked has no such rival.
            Err(e) if port.unwrap_or(0) != 0 && e.kind() == std::io::ErrorKind::AddrInUse => {
                return Err(NotListening::on(ipv6_addr, &e));
            }
            Err(e) => {
                debug!(
                    event = "oauth.callback_server.ipv6_unavailable",
                    port = actual_port,
                    error = %e,
                    "IPv6 loopback unavailable; callback server is IPv4-only"
                );
                None
            }
        }
    } else {
        None
    };

    let callback_url = format!(
        "http://{}:{actual_port}{callback_path}",
        url_host(effective_host, loopback_ip)
    );

    // #143 — structured telemetry: server bind event.
    info!(
        event = "oauth.callback_server.bind",
        host = effective_host,
        port = actual_port,
        path = callback_path,
        dual_bind,
        url = %callback_url,
        "OAuth callback server listening"
    );

    // Create oneshot channel for the result
    let (tx, rx) = oneshot::channel();

    let state = Arc::new(tokio::sync::Mutex::new(CallbackState {
        waiting: Arc::clone(&waiting),
        expected_state,
        tx: Some(tx),
    }));

    // Build router (shared between both listeners)
    let app = Router::new()
        .route(callback_path, get(handle_callback))
        .with_state(state.clone());

    let mut handles: Vec<tokio::task::JoinHandle<Result<()>>> = Vec::with_capacity(2);

    // Spawn IPv4 listener task
    handles.push(tokio::spawn(serve(
        primary_listener,
        app.clone(),
        primary_listed,
    )));

    // Spawn IPv6 listener task if available
    if let Some(l6) = ipv6_listener {
        let listed = Listed::new(ipv6_addr, &waiting);
        handles.push(tokio::spawn(serve(l6, app, listed)));
    }

    Ok(CallbackServer {
        callback_url,
        receiver: rx,
        server_handles: handles,
        closed: None,
        waiting,
    })
}

/// Serve `app` on `listener`, which is `listed` while it is open.
async fn serve(listener: TcpListener, app: Router, listed: Listed) -> Result<()> {
    let serving = std::pin::pin!(axum::serve(listener, app).into_future());
    // Declared after the socket, so dropped before it.
    let _listed = listed;
    serving
        .await
        .map_err(|e| Error::OAuth(format!("Callback server error: {e}")))
}

/// Handle the OAuth callback
///
/// State is checked first: a request with a missing or mismatched state is
/// answered 400 and does not end the login; the window and cancellation still
/// bound it.
async fn handle_callback(
    State(state): State<Arc<tokio::sync::Mutex<CallbackState>>>,
    Query(params): Query<CallbackParams>,
) -> Response {
    // #143 — structured telemetry: callback received event.
    // Fields computed before the macro: tracing compiles its arguments twice,
    // and the coverage instrument reads the copy that never runs (MIK-7324).
    let has_code = params.code.is_some();
    let has_state = params.state.is_some();
    let has_error = params.error.is_some();
    debug!(
        event = "oauth.callback.received",
        has_code, has_state, has_error, "OAuth callback received"
    );

    let mut state = state.lock().await;

    // State first: refuse before looking at `error` or `code`.
    let state_ok = params
        .state
        .as_deref()
        .is_some_and(|s| bool::from(s.as_bytes().ct_eq(state.expected_state.as_bytes())));
    if !state_ok {
        let state_len = params.state.as_deref().map_or(0, str::len);
        drop(state);
        warn!(
            event = "oauth.callback.state_mismatch",
            has_state, state_len, "OAuth state mismatch — possible CSRF attempt"
        );
        return (
            axum::http::StatusCode::BAD_REQUEST,
            Html(
                "<html><body><h1>Authorization Failed</h1><p>State mismatch</p></body></html>"
                    .to_string(),
            ),
        )
            .into_response();
    }

    // Check for errors
    if let Some(ref error) = params.error {
        let description = params.error_description.as_deref().unwrap_or_default();
        // A provider can echo a state, a code or a URL in its error text, so
        // only an RFC 6749 error code from the list reaches the log and the
        // error the login ends with; the page the person sees keeps the text.
        let code = provider_error_code(error);
        let tx = state.tx.take();
        drop(state);
        // #143 — structured telemetry: provider error event.
        warn!(
            event = "oauth.callback.provider_error",
            error = %code,
            "OAuth provider returned an error"
        );
        let result = Err(Error::OAuth(format!("OAuth error: {code}")));
        if let Some(tx) = tx {
            let _ = tx.send(result);
        }
        let escaped_error = escape_html(error);
        let escaped_description = escape_html(description);
        return Html(format!(
            "<html><body><h1>Authorization Failed</h1><p>{escaped_error}: {escaped_description}</p></body></html>"
        ))
        .into_response();
    }

    // Extract code
    let Some(code) = params.code else {
        let tx = state.tx.take();
        drop(state);
        warn!(
            event = "oauth.callback.missing_code",
            "OAuth callback arrived with no authorization code"
        );
        let result = Err(Error::OAuth("No authorization code received".to_string()));
        if let Some(tx) = tx {
            let _ = tx.send(result);
        }
        return Html(
            "<html><body><h1>Authorization Failed</h1><p>No code received</p></body></html>"
                .to_string(),
        )
        .into_response();
    };

    // #143 — structured telemetry: successful callback event.
    let code_len = code.len();
    let tx = state.tx.take();
    let page = state.waiting.page.html().to_string();
    drop(state);
    info!(
        event = "oauth.callback.success",
        code_len, "OAuth authorization code received successfully"
    );

    // Send success
    let result = Ok(CallbackResult {
        code,
        state: params.state.unwrap_or_default(),
        iss: params.iss,
    });
    if let Some(tx) = tx {
        let _ = tx.send(result);
    }

    Html(page).into_response()
}

fn escape_html(input: &str) -> String {
    let mut escaped = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            _ => escaped.push(ch),
        }
    }
    escaped
}

/// The RFC 6749 error codes a provider may answer an authorization request
/// with.
const PROVIDER_ERROR_CODES: [&str; 7] = [
    "invalid_request",
    "unauthorized_client",
    "access_denied",
    "unsupported_response_type",
    "invalid_scope",
    "server_error",
    "temporarily_unavailable",
];

/// `raw` if it is one of [`PROVIDER_ERROR_CODES`], else `other`.
fn provider_error_code(raw: &str) -> &'static str {
    PROVIDER_ERROR_CODES
        .iter()
        .find(|code| **code == raw)
        .copied()
        .unwrap_or("other")
}

#[cfg(test)]
#[path = "callback_tests.rs"]
pub(in crate::oauth) mod tests;
