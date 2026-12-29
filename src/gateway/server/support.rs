// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Support functions for the gateway server.
//!
//! Contains free functions used during server startup and shutdown:
//! - [`log_startup_banner`]: emits the startup info block to the tracing log.
//! - [`serve_tls`]: starts the mTLS HTTPS listener via `axum-server`.
//! - [`shutdown_signal`]: awaits Ctrl+C / SIGTERM and broadcasts shutdown.
//! - [`build_persisted_costs`]: converts an enforcer snapshot to the
//!   persistence format (cost-governance feature only).

use crate::gateway::auth::DashboardBootstrap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::task::{Context, Poll};

use axum_server::{
    accept::Accept,
    tls_rustls::{RustlsAcceptor, RustlsConfig},
};
use futures::future::BoxFuture;
use rustls::pki_types::CertificateDer;
use tokio::net::TcpStream;
use tokio::signal;
use tokio_rustls::server::TlsStream;
use tower::{Layer, Service};
use tracing::{info, warn};

use super::listener::Accepted;
use crate::backend::BackendRegistry;
use crate::config::Config;
use crate::mtls::CertIdentity;

/// Emit the startup banner to the tracing log.
///
/// Logs version, listen address, backend count, auth status,
/// Meta-MCP URLs, streaming URLs, and per-backend direct access paths.
pub(super) fn log_startup_banner(
    config: &Config,
    backends: &BackendRegistry,
    bootstrap: Option<&DashboardBootstrap>,
) {
    info!("============================================================");
    info!("MCP GATEWAY v{}", env!("CARGO_PKG_VERSION"));
    info!("============================================================");
    // `server.port: 0` binds an OS-chosen port; print the one actually bound.
    let port = bootstrap
        .and_then(DashboardBootstrap::bound_port)
        .unwrap_or(config.server.port);
    info!(host = %config.server.host, port = %port, "Listening");
    #[allow(
        clippy::disallowed_methods,
        reason = "Lifecycle: gateway startup, wiring or shutdown; no caller request"
    )]
    let registered = backends.all().len();
    info!(backends = registered, "Backends registered");

    if config.auth.enabled {
        // Print the dashboard link. A browser navigation carries no
        // Authorization header, so without this an operator with a perfectly
        // good credential still cannot open the dashboard. The value is
        // single-use and is not the credential itself.
        if let Some(link) = dashboard_link(config, port, bootstrap) {
            info!("{link}");
            if let Some(note) = dashboard_link_handoff(config) {
                info!("DASHBOARD {note}");
            }
        }

        let key_count = config.auth.api_keys.len();
        let has_bearer = config.auth.bearer_token.is_some();
        info!(
            "AUTHENTICATION enabled (bearer={}, api_keys={})",
            has_bearer, key_count
        );
    } else {
        warn!("AUTHENTICATION disabled - every local caller is anonymous");
        // Formatted from the one list, not repeated from it. This banner named
        // two tools that had been removed from the admin set, which is what a
        // fourth hand-maintained copy of a roster does.
        warn!(
            "  Anonymous holds no admin: {} and the admin dashboard are unavailable.",
            crate::gateway::router::ADMIN_META_TOOLS.join(", ")
        );
        // The roster above is formatted from the one list rather than repeated
        // from it: a hand-written copy here named two tools that had already
        // been removed from the admin set.
        //
        // Two audiences below, and the short version serves neither. A NEW
        // install should run `init`, which generates the credential and writes
        // the whole shape; telling them to hand-edit YAML sends them to do
        // badly what a command does correctly. An EXISTING install cannot
        // re-run `init` over a config it already has, and enabling auth alone
        // gates EVERY path — so an operator who follows the short version loses
        // the MCP client they already configured, which is worse than the
        // missing dashboard they set out to fix.
        warn!("  To use them, either:");
        warn!("    - run `mcp-gateway init` for a new install: it generates the");
        warn!("      credential and writes the config, including public_paths; or");
        warn!("    - on an existing config, set auth.enabled = true with a bearer");
        warn!("      token AND list /health and /mcp under auth.public_paths, so");
        warn!("      tool calls keep working. The credential gates management, not tools.");
        // A loopback bind keeps this to callers already on the machine. A
        // wildcard or LAN bind hands the same unauthenticated surface, and the
        // credentials behind it, to the network.
        if !crate::gateway::router::is_loopback_bind(&config.server.host) {
            warn!(
                host = %config.server.host,
                "  BIND IS NOT LOOPBACK: unauthenticated callers on the network can \
                 invoke every configured backend with this gateway's credentials. \
                 Set auth.enabled = true, or bind 127.0.0.1."
            );
        }
    }

    if config.meta_mcp.enabled {
        info!("META-MCP (compact tool surface, on-demand discovery):");
        info!(
            "  POST http://{}:{}/mcp  (requests)",
            config.server.host, config.server.port
        );
    }

    if config.streaming.enabled {
        info!("STREAMING (real-time notifications):");
        info!(
            "  GET  http://{}:{}/mcp  (SSE stream)",
            config.server.host, config.server.port
        );
        if !config.streaming.auto_subscribe.is_empty() {
            info!(
                "  Auto-subscribe backends: {:?}",
                config.streaming.auto_subscribe
            );
        }
    }

    info!("Direct backend access:");
    #[allow(
        clippy::disallowed_methods,
        reason = "Lifecycle: gateway startup, wiring or shutdown; no caller request"
    )]
    for backend in backends.all() {
        info!("  /mcp/{}", backend.name);
    }
    info!("============================================================");
}

/// Start the HTTPS (mTLS) server using `axum-server`.
///
/// Builds a `rustls::ServerConfig` from `mtls_config`, wraps it in
/// `axum-server`'s `RustlsConfig`, and runs until `handle` shuts it down.
/// Takes an ALREADY BOUND listener rather than an address.
///
/// It used to bind its own, while the caller had bound the same address for the
/// plain path — so every mTLS gateway died on "address already in use". Binding
/// once in the caller and handing the socket here is what makes the two paths
/// share an address they cannot fight over, and it keeps the bind BEFORE the
/// startup banner and the warm-start, so a taken port is still reported before
/// the process claims to be listening.
pub(super) async fn serve_tls(
    app: axum::Router,
    listener: std::net::TcpListener,
    addr: SocketAddr,
    mtls_config: &crate::mtls::MtlsConfig,
    handle: axum_server::Handle<SocketAddr>,
) -> crate::Result<()> {
    use crate::mtls::cert_manager::build_tls_config;

    let rustls_cfg = build_tls_config(mtls_config)?;
    let rustls_config = RustlsConfig::from_config(Arc::new(rustls_cfg));

    info!(
        addr = %addr,
        require_client_cert = mtls_config.require_client_cert,
        "mTLS listener starting"
    );

    let tls = RustlsAcceptor::new(rustls_config).acceptor(Accepted);
    let acceptor = PeerCertIdentityAcceptor::new(tls);

    axum_server::from_tcp(listener)
        .map_err(|e| crate::Error::Tls(format!("TLS listener setup failed: {e}")))?
        .acceptor(acceptor)
        .handle(handle)
        // WITH connect info: `try_dashboard_bootstrap` needs the real peer
        // address to tell a local browser from a forwarded request, and a
        // header cannot tell it that.
        .serve(app.into_make_service_with_connect_info::<SocketAddr>())
        .await
        .map_err(|e| crate::Error::Tls(format!("TLS server error: {e}")))
}

#[derive(Debug, Clone)]
struct PeerCertIdentityAcceptor {
    inner: RustlsAcceptor<Accepted>,
}

impl PeerCertIdentityAcceptor {
    fn new(inner: RustlsAcceptor<Accepted>) -> Self {
        Self { inner }
    }
}

impl<S> Accept<TcpStream, S> for PeerCertIdentityAcceptor
where
    S: Send + 'static,
{
    type Stream = TlsStream<TcpStream>;
    type Service = PeerCertIdentityService<S>;
    type Future = BoxFuture<'static, io::Result<(Self::Stream, Self::Service)>>;

    fn accept(&self, stream: TcpStream, service: S) -> Self::Future {
        let acceptor = self.inner.clone();

        Box::pin(async move {
            let (stream, service) = acceptor.accept(stream, service).await?;
            let peer_certs = stream.get_ref().1.peer_certificates();
            let identity = client_identity_from_peer_chain(peer_certs)?;
            let not_after = peer_certs
                .and_then(|certs| certs.first())
                .and_then(|leaf| crate::mtls::identity::CertNotAfter::from_der(leaf.as_ref()));
            let service = PeerCertIdentityLayer::new(identity)
                .with_not_after(not_after)
                .layer(service);

            Ok((stream, service))
        })
    }
}

/// What a connection's verified client certificate says about its caller.
#[derive(Debug, Clone)]
enum PeerCert {
    /// No client certificate was presented.
    Absent,
    /// The certificate names its subject.
    Named(CertIdentity),
    /// The certificate parses but names no one (no SAN URI, no CN): a
    /// presented identity naming nobody, refused, never served as `Absent`.
    Nameless,
}

/// Proof that a client certificate chain came from a finished TLS handshake:
/// rustls verified it against the root store before handing it over. The
/// field is private, so only this module can make one, and only from the live
/// connection; [`CertIdentity::from_verified_peer`] takes nothing else.
/// Neither Copy, Clone, Debug, Default nor Deserialize, so it cannot be copied,
/// printed or read from data.
pub(crate) struct PeerChainVerified<'a>(&'a [CertificateDer<'static>]);

impl<'a> PeerChainVerified<'a> {
    /// The verified chain, borrowed; leaf first.
    pub(crate) fn chain(&self) -> &'a [CertificateDer<'static>] {
        self.0
    }
}

fn client_identity_from_peer_chain(
    peer_certs: Option<&[CertificateDer<'static>]>,
) -> io::Result<PeerCert> {
    let Some(chain) = peer_certs.filter(|certs| !certs.is_empty()) else {
        return Ok(PeerCert::Absent);
    };

    CertIdentity::from_verified_peer(&PeerChainVerified(chain))
        .map(|identity| identity.map_or(PeerCert::Nameless, PeerCert::Named))
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
}

#[derive(Debug, Clone)]
struct PeerCertIdentityLayer {
    identity: PeerCert,
    not_after: Option<crate::mtls::identity::CertNotAfter>,
}

impl PeerCertIdentityLayer {
    fn new(identity: PeerCert) -> Self {
        Self {
            identity,
            not_after: None,
        }
    }

    /// The certificate's `notAfter`, inserted beside the identity.
    fn with_not_after(mut self, not_after: Option<crate::mtls::identity::CertNotAfter>) -> Self {
        self.not_after = not_after;
        self
    }
}

impl<S> Layer<S> for PeerCertIdentityLayer {
    type Service = PeerCertIdentityService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        PeerCertIdentityService {
            inner,
            identity: self.identity.clone(),
            not_after: self.not_after,
        }
    }
}

/// The answer to every request on a connection whose client certificate
/// names no subject (MIK-8286): such a certificate is a presented identity
/// that names nobody, so it is refused as unauthenticated rather than served
/// as anonymous or as the placeholder every such certificate shares. Checked
/// before the inner service runs; `/health` included.
const NAMELESS_CERTIFICATE: &str = "client certificate names no subject (no SAN URI and no CN)";

#[derive(Debug, Clone)]
struct PeerCertIdentityService<S> {
    inner: S,
    identity: PeerCert,
    not_after: Option<crate::mtls::identity::CertNotAfter>,
}

impl<S, B> Service<axum::http::Request<B>> for PeerCertIdentityService<S>
where
    S: Service<axum::http::Request<B>, Response = axum::response::Response>,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = futures::future::Either<
        S::Future,
        std::future::Ready<Result<axum::response::Response, S::Error>>,
    >;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut request: axum::http::Request<B>) -> Self::Future {
        if matches!(self.identity, PeerCert::Nameless) {
            telemetry_metrics::counter!(
                "mcp_identity_refused_total",
                "reason" => "nameless_certificate"
            )
            .increment(1);
            warn!("Client certificate names no subject; refused");
            return futures::future::Either::Right(std::future::ready(Ok(
                crate::gateway::middleware::errors::unauthenticated_response(NAMELESS_CERTIFICATE),
            )));
        }
        if let PeerCert::Named(identity) = &self.identity {
            request.extensions_mut().insert(identity.clone());
        }
        if let Some(not_after) = self.not_after {
            request.extensions_mut().insert(not_after);
        }

        futures::future::Either::Left(self.inner.call(request))
    }
}

/// Shutdown signal handler.
///
/// Installs the Ctrl+C handler (all platforms) and the SIGTERM handler (Unix
/// only) when called, so a signal that arrives before the returned future is
/// first polled starts the stop instead of taking the default action: the
/// signal is held until that poll. Call it inside the Tokio runtime. The
/// future resolves on the first of them, then broadcasts the shutdown signal
/// to all subscriber tasks.
pub(super) fn shutdown_signal(
    shutdown_tx: tokio::sync::broadcast::Sender<()>,
) -> impl std::future::Future<Output = ()> + Send + 'static {
    // invariant: every caller runs on the gateway's runtime, built with enable_all, so its signal driver is on, and SIGINT and SIGTERM are always valid signals to register.
    #[cfg(unix)]
    let (mut interrupt, mut terminate) = (
        signal::unix::signal(signal::unix::SignalKind::interrupt())
            .expect("Failed to install Ctrl+C handler"),
        signal::unix::signal(signal::unix::SignalKind::terminate())
            .expect("Failed to install SIGTERM handler"),
    );
    // invariant: every caller runs on the gateway's runtime, and the console Ctrl+C handler always registers there.
    #[cfg(windows)]
    let mut ctrl_c = signal::windows::ctrl_c().expect("Failed to install Ctrl+C handler");

    async move {
        #[cfg(unix)]
        tokio::select! {
            _ = interrupt.recv() => {},
            _ = terminate.recv() => {},
        }
        #[cfg(windows)]
        ctrl_c.recv().await;

        info!("Shutdown signal received");
        let _ = shutdown_tx.send(());
    }
}

/// Build a `PersistedCosts` snapshot from the save's own snapshot. It takes
/// the save's concrete reading, never the UI snapshot's `Option` (MIK-8202
/// P4b): `saved_at` is always dated.
#[cfg(feature = "cost-governance")]
pub(super) fn build_persisted_costs(
    snap: &crate::cost_accounting::persistence::EnforcerSaveSnapshot,
) -> crate::cost_accounting::persistence::PersistedCosts {
    use crate::cost_accounting::persistence::ToolTotal;

    let tool_totals = snap
        .tool_daily
        .iter()
        .map(|(name, &daily_usd)| {
            (
                name.clone(),
                ToolTotal {
                    call_count: 0,
                    total_cost_usd: daily_usd,
                    avg_cost_usd: 0.0,
                },
            )
        })
        .collect();

    crate::cost_accounting::persistence::PersistedCosts {
        saved_at: snap.taken_at,
        tool_totals,
        key_totals: snap.key_daily.clone(),
        tool_overflow_usd: snap.tool_overflow_usd,
        key_overflow_usd: snap.key_overflow_usd,
        day_basis: snap.day_basis.clone(),
        tool_estimate: snap.tool_estimate.clone(),
        key_estimate: snap.key_estimate.clone(),
        tool_owned: Some(snap.tool_owned.clone()),
        key_owned: Some(snap.key_owned.clone()),
        tool_born: Some(snap.tool_born.clone()),
        key_born: Some(snap.key_born.clone()),
    }
}

#[cfg(tp4)]
#[cfg(test)]
#[path = "support_tests.rs"]
mod tests;

/// The route that carries tool-invocation authority (`router::create_router_with`).
const TOOL_ROUTE: &str = "/mcp";

/// The per-backend routes, `/mcp/{name}`, as a prefix. Separate from
/// [`TOOL_ROUTE`] because the trailing slash is load-bearing: it is what
/// distinguishes a path SEGMENT from a name that merely begins with the same
/// letters, and `/mcp-status` is not a tool route.
const TOOL_ROUTE_PREFIX: &str = "/mcp/";

/// Format a host and port as a URL authority, bracketing an IPv6 literal.
///
/// `::1` written into a URL unbracketed parses as an empty host followed by
/// port `:1`, so the link a browser is handed is not navigable. Names and IPv4
/// literals pass through unchanged.
fn url_authority(host: &str, port: u16) -> String {
    if host.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// The dashboard link the startup banner prints, or `None` when it must not
/// be printed. Loopback only: the link carries an admin-granting value and
/// the log it is printed to may be shipped elsewhere; on a network listener
/// the reader of that log would not even need to be on the machine. With auth
/// off there is no admin to grant, and without a bootstrap value no link.
fn dashboard_link(
    config: &Config,
    port: u16,
    bootstrap: Option<&DashboardBootstrap>,
) -> Option<String> {
    if !config.auth.enabled || !crate::gateway::router::is_loopback_bind(&config.server.host) {
        return None;
    }
    let value = bootstrap.and_then(DashboardBootstrap::peek)?;
    let scheme = if config.mtls.enabled { "https" } else { "http" };
    let authority = url_authority(&config.server.host, port);
    Some(format!(
        "DASHBOARD (opens once, then remembered in this browser): \
         {scheme}://{authority}/dashboard?bootstrap={value}"
    ))
}

/// Where the link's code is entered, when this listener is plain HTTP behind an
/// HTTPS `public_url` (#2130). The session cookie must be `Secure` there, so a
/// cookie set at the loopback URL would be useless: the link shows a one-time
/// code instead, entered on the public origin.
fn dashboard_link_handoff(config: &Config) -> Option<String> {
    let public = config.server.public_url.as_deref()?;
    if config.mtls.enabled || !crate::gateway::auth::is_https_url(public) {
        return None;
    }
    Some(format!(
        "server.public_url is HTTPS: open the link on this machine; it shows a one-time \
         code to enter at {}/dashboard/handoff within 60 seconds.",
        public.trim_end_matches('/')
    ))
}

/// Why an unauthenticated gateway must not serve HTTP on this bind, if it must not.
///
/// Returned as a message rather than logged, so the caller refuses before
/// binding a listener and a test can assert the decision without starting a
/// server. `None` means the configuration may serve.
///
/// A once-at-startup check WAS sufficient when the only inputs were
/// `server.host`, which is restart-required
/// (`config_reload::ConfigPatch::server_changed`), and the auth state, which is
/// snapshotted into the router at construction and never replaced by a reload.
///
/// It is no longer sufficient on its own, and this comment used to claim it was.
/// `server.public_url` is deliberately hot-reloadable — the origin gate re-reads
/// it per request so a reload takes effect at once — so adding a non-loopback
/// `public_url` to a running gateway reaches the state this refusal exists to
/// prevent, without passing through it.
///
/// `cleartext::reload_posture_refusal` closes that: a reload which would enter the state
/// is refused rather than applied. This function stays the single place that
/// decides what the state IS, and is called from both.
#[must_use]
pub fn network_bind_refusal(config: &Config) -> Option<String> {
    if config.server.allow_unauthenticated_network_bind {
        return None;
    }

    // A loopback bind is not on its own a reason to stop asking. Declaring
    // `server.public_url` with a non-loopback host says the gateway is reached
    // from elsewhere — through a tunnel or a reverse proxy — and the origin
    // gate admits that hostname precisely so those requests work. Combined with
    // a public `/mcp`, the whole tool surface is then reachable from wherever
    // that proxy is, with no credential, while the operator's config says
    // `auth.enabled: true` and reads as protected.
    //
    // Keyed on the declared reachability rather than the bind address, because
    // the bind address is not where such a request arrives from.
    let declared_public_host = super::cleartext::declared_public_host(config);
    let exposure = super::cleartext::network_exposure(config)?;

    // `auth.enabled` alone is not the question. What matters is whether a
    // caller can invoke tools without a credential: a public path covering the
    // MCP endpoint leaves every backend reachable with the gateway's keys,
    // whatever the auth flag says.
    //
    // The question is whether a public prefix covers the TOOL surface, asked
    // with the same prefix semantics authentication itself uses
    // (`gateway::auth`, `ResolvedAuthConfig::is_public_path`, which matches with
    // `path.starts_with(p)`). Two earlier spellings were both wrong:
    //
    // - "any entry that is not `/health`" refuses a gateway that lists
    //   `/metrics`, which is a documented and legitimate shape and grants
    //   nothing — the scrape route is merged outside the auth layer anyway.
    // - "any entry that is not `/health` and is not empty" skipped the one
    //   entry that opens everything. A blank string is a prefix of every path,
    //   so a stray dash in a YAML list makes the whole gateway public while the
    //   config reads as secured.
    //
    // Asking about the tool routes directly covers both: `""` and `"/"` and
    // `"/m"` all prefix-match `/mcp`, while `/health` and `/metrics` do not.
    //
    // Scope, so the omission is deliberate rather than missed: a public path
    // over the ADMIN surface is a different exposure with a different control —
    // the anonymous identity holds no admin — and this refusal is about a caller
    // invoking every configured backend.
    let tools_are_public = config.auth.public_paths.iter().any(|p| {
        // Two ways a configured prefix opens a tool route, and no third:
        //
        // - it is a prefix of `/mcp` itself: `""`, `"/"`, `"/m"`, `"/mcp"`;
        // - it is a prefix of some `/mcp/{name}`, which means it starts with
        //   `/mcp/` — the SLASH is what makes it a path segment.
        //
        // The slash is the whole correction. Asking only whether `p` starts
        // with `/mcp` refuses `/mcp-status`, `/mcpx`, `/mcp.json` and
        // `/mcp%2Ffoo`, none of which axum routes to a tool and none of which
        // makes a tool call public — `is_public_path` asks whether the REQUEST
        // path starts with `p`, and `/mcp` does not start with `/mcp-status`.
        // That is a denial of service on a legitimate config: the gateway
        // refuses to start, and the operator's own health endpoint is why.
        TOOL_ROUTE.starts_with(p.as_str()) || p.starts_with(TOOL_ROUTE_PREFIX)
    });
    if config.auth.enabled && !tools_are_public {
        return None;
    }

    // `auth` is not the only credential the tool surface can demand, and this
    // check used to behave as though it were — refusing to start two shapes the
    // project ships and documents as secure:
    //
    // - mTLS with `require_client_cert`, where a caller without a certificate
    //   signed by the configured CA is rejected during the TLS handshake, before
    //   any HTTP exists to be public (`mtls::config`, `serve_tls`).
    // - `agent_auth`, whose middleware wraps every route and answers 401 to a
    //   request carrying no valid agent JWT (`gateway::oauth`, layered inside
    //   the standard auth layer in `router::create_router_with`).
    //
    // Either one means the tools are NOT invocable without a credential, which
    // is the whole question. Refusing them denied service to precisely the most
    // carefully secured deployments — the third time this refusal has been
    // wrong in the over-refusing direction, and the reason the test below
    // enumerates the gates rather than trusting this list to stay complete.
    // Two ways mTLS gates the tools, and the second is easy to miss. Required
    // client certificates reject at the handshake. But a policy with rules also
    // denies: `MtlsPolicy::evaluate` returns `Deny` when rules are configured
    // and no verified certificate identity is present, so a gateway with
    // OPTIONAL certificates and a non-empty policy still admits nobody without
    // one. Refusing that config was the same over-refusal one layer down.
    let mtls_gates_tools = config.mtls.enabled
        && (config.mtls.require_client_cert || !config.mtls.policies.is_empty());
    // `enabled` is enough HERE because it cannot be enabled and toothless:
    // `Config::validate` refuses to load a config whose agent key material
    // could not reject anybody (MIK-7258), so a forgeable agent never reaches
    // a running gateway.
    //
    // This function grew three patches trying to judge key strength itself —
    // an empty secret, then a short one, then an `env:` reference resolving to
    // either, then one sound agent masking a forgeable sibling. Each patch was
    // correct and the next review found the next hole, which is the shape of a
    // check living in the wrong place. Validation owns key soundness; this owns
    // whether a credential is demanded at all.
    if mtls_gates_tools || config.agent_auth.enabled {
        return None;
    }
    // The message names the condition that actually fired. Saying only
    // "authentication is disabled" invited the wrong fix: an operator turns auth
    // on, keeps /mcp public, and the tools stay open to the network.
    let cause = if config.auth.enabled {
        "tools are reachable without a credential (auth.public_paths covers more than /health)"
    } else {
        "authentication is disabled"
    };
    // Two ways to be reachable, and the remedy differs. A wide bind is fixed by
    // narrowing it; a declared public_url cannot be — the operator wants that
    // reachability — so there the only fix is to stop leaving tools open.
    let remedy = if declared_public_host.is_some() && config.auth.enabled {
        "Remove the tool paths from auth.public_paths: a gateway published by \
         name is reached by more than the client on this machine."
    } else if declared_public_host.is_some() {
        // With auth off, clearing public_paths changes nothing — every path is
        // open. Saying otherwise sends the operator to make an edit that leaves
        // them refused, with no idea why.
        "Set auth.enabled = true with a bearer token and keep auth.public_paths \
         to /health: with authentication off, every path is open regardless of \
         that list."
    } else if config.auth.enabled {
        "Remove the tool paths from auth.public_paths, or bind 127.0.0.1."
    } else {
        "Set auth.enabled = true and keep auth.public_paths to /health, or bind 127.0.0.1."
    };
    Some(format!(
        "refusing to serve HTTP, reachable at {exposure}: {cause}, so any caller \
         that reaches it can invoke every configured backend with this \
         gateway's credentials. {remedy} If authentication terminates in front \
         of this gateway (a sidecar, a service mesh, or a reverse proxy), set \
         server.allow_unauthenticated_network_bind = true."
    ))
}

/// Every refusal `Gateway::run` asks before it binds, in the order it asks
/// them. A reload's "restart required" advice asks this same function, so it
/// cannot promise a restart that the start path would refuse.
pub fn start_refusal(config: &Config) -> Option<String> {
    super::cleartext::serve_refusal(config).or_else(|| replica_state_refusal(config))
}

/// Per-process state under more than one declared replica (UPGRADING-4.0 §37).
///
/// `server.replicas` is a declaration the Helm chart keeps equal to
/// `replicaCount`; the gateway cannot observe its replica count. Each holder
/// has its own reason so an operator sees which feature forces one replica.
/// The task surface is reachable only on the modern protocol, so turning that
/// off is the second remedy for the task store.
pub fn replica_state_refusal(config: &Config) -> Option<String> {
    let replicas = config.server.replicas;
    if replicas <= 1 {
        return None;
    }
    let mut reasons = Vec::new();
    if config.key_server.enabled {
        reasons.push(
            "key_server is enabled, and issued tokens and revocations live in one \
             process's InMemoryTokenStore: a token minted on one replica is a 401 on \
             another, and a revoke reaches one replica. Set replicas: 1.",
        );
    }
    if config.accounts.as_ref().is_some_and(|a| a.enabled) {
        reasons.push(
            "accounts.enabled is set, and managed custody (accounts.deployment: \
             single_process, the only mode) holds one process's store and keys. \
             Set replicas: 1.",
        );
    }
    if config.server.modern_protocol {
        reasons.push(
            "server.modern_protocol serves the tasks extension, and each process \
             has its own task store: a task created on one replica is not found on \
             another. Set replicas: 1, or server.modern_protocol: false.",
        );
    }
    (!reasons.is_empty()).then(|| {
        format!(
            "refusing to start with server.replicas: {replicas}: {}",
            reasons.join(" ")
        )
    })
}

#[cfg(tp4)]
#[cfg(test)]
#[path = "support_network_bind_tests.rs"]
mod network_bind_tests;
#[cfg(tp4)]
#[cfg(test)]
#[path = "support_peer_identity_tests.rs"]
mod peer_identity_tests;
