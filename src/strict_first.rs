// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Insist on the post-quantum key exchange with every server that supports it.
//!
//! A server may support a post-quantum group and still pick a classical one when
//! both are offered. So the first hello to a host is STRICT: it offers only
//! post-quantum groups. If that handshake fails the way an older server fails it,
//! the host is remembered as old for an hour and the attempt is repeated with
//! the OPEN hello, which offers the classical groups too. No request byte has
//! been sent by then.
//!
//! HTTP clients get this through a connector layer, wrapped classical groups, a
//! session store and a repeat rule, all set by [`crate::outgoing_tls`]. The
//! WebSocket path opens its own connections and uses [`WebSocketTls`].

use std::collections::HashMap;
use std::error::Error as StdError;
use std::fmt;
use std::future::{Future, poll_fn};
use std::io;
use std::pin::{Pin, pin};
use std::sync::{Arc, LazyLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use rustls::client::{
    ClientSessionMemoryCache, ClientSessionStore, KeyShareSelection, KeyShareSelector, Resumption,
    Tls12ClientSessionValue, Tls13ClientSessionValue,
};
use rustls::crypto::aws_lc_rs::kx_group::{
    SECP256R1, SECP256R1MLKEM768, SECP384R1, SECP384R1MLKEM1024, X25519, X25519MLKEM768,
};
use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, SupportedKxGroup};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::pki_types::ServerName;
use rustls::{
    AlertDescription, ClientConfig, NamedGroup, ProtocolVersion, RootCertStore,
    SupportedProtocolVersion, version,
};
use tokio::net::{TcpStream, ToSocketAddrs};
use tokio_rustls::client::TlsStream;
use tokio_tungstenite::tungstenite::Error as WebSocketError;
use tokio_tungstenite::tungstenite::handshake::client::{Request, Response};
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

type BoxError = Box<dyn StdError + Send + Sync>;

/// How long a host that failed a STRICT handshake gets the OPEN hello.
const OLD_FOR: Duration = Duration::from_secs(60 * 60);
/// The same when a STRICT handshake with it also succeeded: long enough for
/// the repeat, too short to matter.
const OLD_BESIDE_A_SUCCESS: Duration = Duration::from_secs(10);
const MAX_HOSTS: usize = 1024;
/// rustls's own number of remembered sessions.
const SESSIONS: usize = 256;

// ── What is known about each host ────────────────────────────────────────────

#[derive(Default)]
struct Host {
    old_until: Option<Instant>,
    strict_success: Option<Instant>,
}

impl Host {
    fn is_old(&self, now: Instant) -> bool {
        self.old_until.is_some_and(|until| until > now)
    }
}

/// Which hosts get the OPEN hello, and until when.
pub(crate) struct Hosts {
    table: Mutex<HashMap<String, Host>>,
    /// A STRICT handshake not finished this long after its hello has failed.
    answer_within: Duration,
    /// A STRICT handshake its caller drops after this long has failed.
    given_up_after: Duration,
    #[cfg(test)]
    advanced: Mutex<Duration>,
}

static SHARED: LazyLock<Arc<Hosts>> =
    LazyLock::new(|| Arc::new(Hosts::new(Duration::from_secs(3), Duration::from_secs(1))));

impl Hosts {
    fn new(answer_within: Duration, given_up_after: Duration) -> Self {
        Self {
            table: Mutex::default(),
            answer_within,
            given_up_after,
            #[cfg(test)]
            advanced: Mutex::default(),
        }
    }

    /// The one table of this process.
    pub(crate) fn shared() -> &'static Arc<Self> {
        &SHARED
    }

    #[cfg(not(test))]
    #[allow(clippy::unused_self, reason = "in tests the table holds its clock")]
    fn now(&self) -> Instant {
        Instant::now()
    }

    #[cfg(test)]
    fn now(&self) -> Instant {
        Instant::now() + *self.advanced.lock()
    }

    fn begin(&self, host: &str) -> Handshake {
        let table = self.table.lock();
        let started = self.now();
        Handshake {
            host: host.to_owned(),
            strict: !table.get(host).is_some_and(|known| known.is_old(started)),
            started,
            finished: false,
        }
    }

    fn is_old(&self, host: &str) -> bool {
        let table = self.table.lock();
        let now = self.now();
        table.get(host).is_some_and(|known| known.is_old(now))
    }

    /// A STRICT handshake was agreed: an "old" entry has little time left.
    fn succeeded(&self, host: &str) {
        let mut table = self.table.lock();
        let now = self.now();
        let known = entry(&mut table, host, now);
        known.strict_success = Some(now);
        known.old_until = known.old_until.min(Some(now + OLD_BESIDE_A_SUCCESS));
    }

    /// `handshake`, a STRICT one, failed for `cause`.
    fn failed(&self, handshake: &Handshake, cause: &str) {
        let mut table = self.table.lock();
        let now = self.now();
        let known = entry(&mut table, &handshake.host, now);
        let beside_a_success = known
            .strict_success
            .is_some_and(|success| success >= handshake.started);
        let until = now
            + if beside_a_success {
                OLD_BESIDE_A_SUCCESS
            } else {
                OLD_FOR
            };
        // Whoever fails next to an hour that is already running adds nothing.
        let hour_is_running = known
            .old_until
            .is_some_and(|old| old > now + OLD_BESIDE_A_SUCCESS);
        if !hour_is_running {
            known.old_until = known.old_until.max(Some(until));
        }
        drop(table);

        let host = handshake.host.as_str();
        if beside_a_success || hour_is_running {
            tracing::debug!(host, cause, "post-quantum TLS handshake failed");
        } else {
            tracing::info!(
                host,
                cause,
                "server did not accept a post-quantum-only TLS handshake; offering classical key exchange too for one hour"
            );
        }
    }
}

/// `host`'s entry, made if missing. A full table first forgets the hosts that
/// are not old, then the one that has been old the longest.
fn entry<'t>(table: &'t mut HashMap<String, Host>, host: &str, now: Instant) -> &'t mut Host {
    if !table.contains_key(host) && table.len() >= MAX_HOSTS {
        table.retain(|_, known| known.is_old(now));
        if table.len() >= MAX_HOSTS {
            let oldest = table.iter().min_by_key(|(_, known)| known.old_until);
            if let Some(oldest) = oldest.map(|(name, _)| name.clone()) {
                table.remove(&oldest);
            }
        }
    }
    table.entry(host.to_owned()).or_default()
}

// ── One handshake, watched ───────────────────────────────────────────────────

#[derive(Clone)]
struct Handshake {
    host: String,
    strict: bool,
    started: Instant,
    finished: bool,
}

/// The handshake a connection attempt is in, if any. Behind an `https://` proxy
/// one attempt runs two, one after the other.
#[derive(Clone, Default)]
struct Current(Arc<Mutex<Option<Handshake>>>);

impl Current {
    /// The STRICT handshake still waiting for its answer.
    fn waiting(&self) -> Option<Handshake> {
        self.0
            .lock()
            .as_ref()
            .filter(|handshake| handshake.strict && !handshake.finished)
            .cloned()
    }
}

tokio::task_local! {
    static CURRENT: Current;
}

/// Writes the entry when a caller gives up on a STRICT handshake: a server that
/// never answers would otherwise fail every request with a short time limit.
struct GivenUp<'a> {
    hosts: &'a Hosts,
    current: &'a Current,
    settled: bool,
}

impl Drop for GivenUp<'_> {
    fn drop(&mut self) {
        if self.settled {
            return;
        }
        if let Some(handshake) = self.current.waiting() {
            let waited = self.hosts.now() - handshake.started;
            if waited >= self.hosts.given_up_after {
                self.hosts.failed(&handshake, "given up by the caller");
            }
        }
    }
}

/// Run `connecting`, whose handshakes report to `current`. If it fails the way
/// an old server fails a STRICT hello, the host is stored and the error is an
/// [`OldHost`]; any other outcome passes through.
async fn watch<T, E: Into<BoxError>>(
    hosts: &Hosts,
    current: &Current,
    connecting: impl Future<Output = Result<T, E>>,
) -> Result<T, BoxError> {
    let mut given_up = GivenUp {
        hosts,
        current,
        settled: false,
    };
    let mut connecting = pin!(connecting);
    let mut silence = pin!(tokio::time::sleep(hosts.answer_within));
    let mut timed = None;
    let outcome = poll_fn(|cx| {
        if let Poll::Ready(outcome) = connecting.as_mut().poll(cx) {
            return Poll::Ready(Some(outcome));
        }
        // Counted from the hello, so a slow lookup, TCP or proxy is not silence.
        let Some(handshake) = current.waiting() else {
            return Poll::Pending;
        };
        let waited = hosts.now() - handshake.started;
        let left = hosts.answer_within.saturating_sub(waited);
        if left.is_zero() {
            return Poll::Ready(None);
        }
        // Once per handshake: a timer that is set again on each poll never ends.
        if timed != Some(handshake.started) {
            timed = Some(handshake.started);
            silence.as_mut().reset(tokio::time::Instant::now() + left);
        }
        silence.as_mut().poll(cx).map(|()| None)
    })
    .await;
    given_up.settled = true;

    let (error, cause) = match outcome {
        Some(Ok(connected)) => return Ok(connected),
        Some(Err(error)) => {
            let error = error.into();
            let Some(cause) = sign_of_an_old_server(&*error) else {
                return Err(error);
            };
            (error, cause)
        }
        None => {
            let cause = "handshake not finished in 3 seconds";
            let error = io::Error::new(io::ErrorKind::TimedOut, cause);
            (error.into(), cause.to_owned())
        }
    };
    let Some(handshake) = current.waiting() else {
        return Err(error);
    };
    hosts.failed(&handshake, &cause);
    Err(Box::new(OldHost(error)))
}

/// Why `error` looks like an old server's answer to a STRICT hello. A list of
/// what counts: anything else, a refused certificate above all, does not.
fn sign_of_an_old_server(error: &(dyn StdError + 'static)) -> Option<String> {
    let mut closed = None;
    let mut next = Some(error);
    while let Some(error) = next {
        if let Some(tls) = error.downcast_ref::<rustls::Error>() {
            return match tls {
                rustls::Error::AlertReceived(
                    alert @ (AlertDescription::HandshakeFailure
                    | AlertDescription::ProtocolVersion
                    | AlertDescription::IllegalParameter
                    | AlertDescription::InsufficientSecurity
                    | AlertDescription::DecodeError),
                ) => Some(format!("alert {alert:?}")),
                rustls::Error::PeerIncompatible(_) | rustls::Error::PeerMisbehaved(_) => {
                    Some(tls.to_string())
                }
                _ => None,
            };
        }
        next = if let Some(io) = error.downcast_ref::<io::Error>() {
            if matches!(
                io.kind(),
                io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::BrokenPipe
                    | io::ErrorKind::UnexpectedEof
            ) {
                closed = Some(format!("connection closed: {:?}", io.kind()));
            }
            // `source` skips the error an `io::Error` wraps.
            io.get_ref().map(|inner| inner as &(dyn StdError + 'static))
        } else {
            error.source()
        };
    }
    closed
}

/// The host is stored as old now, and a repeat gets the OPEN hello. Reads as
/// the error it holds, for a request that can not be repeated.
#[derive(Debug)]
struct OldHost(BoxError);

impl fmt::Display for OldHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the server did not accept a post-quantum-only TLS handshake")
    }
}

impl StdError for OldHost {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        Some(&*self.0)
    }
}

// ── HTTP clients ─────────────────────────────────────────────────────────────

/// A classical group, left out of a STRICT hello.
#[derive(Debug)]
struct Classical(&'static dyn SupportedKxGroup);

static CLASSICAL: [Classical; 3] = [
    Classical(X25519),
    Classical(SECP256R1),
    Classical(SECP384R1),
];

impl SupportedKxGroup for Classical {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, rustls::Error> {
        self.0.start()
    }

    fn start_and_complete(&self, peer: &[u8]) -> Result<CompletedKeyExchange, rustls::Error> {
        self.0.start_and_complete(peer)
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        self.0.ffdhe_group()
    }

    fn name(&self) -> NamedGroup {
        self.0.name()
    }

    fn fips(&self) -> bool {
        self.0.fips()
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        let strict = CURRENT
            .try_with(|current| current.waiting().is_some())
            .unwrap_or(false);
        !strict && self.0.usable_for_version(version)
    }
}

/// The groups of a STRICT hello. Only the first is sent with a key share; a
/// server that knows just another one asks for its share.
static POST_QUANTUM: [&dyn SupportedKxGroup; 3] =
    [X25519MLKEM768, SECP256R1MLKEM768, SECP384R1MLKEM1024];

/// The key exchange groups of an HTTP client's TLS configuration.
pub(crate) fn kx_groups() -> Vec<&'static dyn SupportedKxGroup> {
    let mut groups = POST_QUANTUM.to_vec();
    groups.extend(CLASSICAL.iter().map(|group| group as &dyn SupportedKxGroup));
    groups
}

/// rustls's own session store. rustls also tells it when a handshake begins
/// and when a TLS 1.3 one is agreed, which is what this one listens for.
#[derive(Debug)]
struct Sessions {
    inner: ClientSessionMemoryCache,
    hosts: Arc<Hosts>,
}

impl fmt::Debug for Hosts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Hosts").finish_non_exhaustive()
    }
}

impl ClientSessionStore for Sessions {
    fn set_kx_hint(&self, server_name: ServerName<'static>, _group: NamedGroup) {
        let strict = CURRENT.try_with(|current| {
            let mut current = current.0.lock();
            current.as_mut().is_some_and(|handshake| {
                handshake.finished = true;
                handshake.strict
            })
        });
        if strict.unwrap_or(false) {
            self.hosts.succeeded(&server_name.to_str());
        }
    }

    /// Called once per connection, before its hello is built. Never a hint: the
    /// OPEN hello leads with the post-quantum group too.
    fn kx_hint(&self, server_name: &ServerName<'_>) -> Option<NamedGroup> {
        let handshake = self.hosts.begin(&server_name.to_str());
        let watched = CURRENT.try_with(|current| *current.0.lock() = Some(handshake));
        if watched.is_err() {
            tracing::error!("an outgoing TLS connection bypassed the post-quantum check");
        }
        None
    }

    fn set_tls12_session(&self, server_name: ServerName<'static>, value: Tls12ClientSessionValue) {
        self.inner.set_tls12_session(server_name, value);
    }

    /// Only for a host that is old now: resuming TLS 1.2 runs no key exchange
    /// at all. Asked for before [`Self::kx_hint`], so the table decides.
    fn tls12_session(&self, server_name: &ServerName<'_>) -> Option<Tls12ClientSessionValue> {
        self.hosts
            .is_old(&server_name.to_str())
            .then(|| self.inner.tls12_session(server_name))
            .flatten()
    }

    fn remove_tls12_session(&self, server_name: &ServerName<'static>) {
        self.inner.remove_tls12_session(server_name);
    }

    fn insert_tls13_ticket(
        &self,
        server_name: ServerName<'static>,
        value: Tls13ClientSessionValue,
    ) {
        self.inner.insert_tls13_ticket(server_name, value);
    }

    fn take_tls13_ticket(
        &self,
        server_name: &ServerName<'static>,
    ) -> Option<Tls13ClientSessionValue> {
        self.inner.take_tls13_ticket(server_name)
    }
}

/// rustls's own choice of first key shares does not ask a group whether it is
/// usable, so a STRICT hello would carry a classical share after all.
#[derive(Debug)]
struct UsableShares;

impl KeyShareSelector for UsableShares {
    /// By name: rustls does not count every group of [`POST_QUANTUM`] as one.
    fn select_key_shares(
        &self,
        _hint: Option<usize>,
        supported: &[&'static dyn SupportedKxGroup],
    ) -> KeyShareSelection {
        [NamedGroup::X25519MLKEM768, NamedGroup::X25519]
            .into_iter()
            .filter_map(|share| {
                supported.iter().position(|group| {
                    group.name() == share && group.usable_for_version(ProtocolVersion::TLSv1_3)
                })
            })
            .fold(KeyShareSelection::new(), KeyShareSelection::with)
    }
}

/// Make an HTTP client's TLS configuration, built with [`kx_groups`], report
/// its handshakes and send the shares its hello allows.
pub(crate) fn configure(config: &mut ClientConfig, hosts: &Arc<Hosts>) {
    config.kx_selector = &UsableShares;
    config.resumption = Resumption::store(Arc::new(Sessions {
        inner: ClientSessionMemoryCache::new(SESSIONS),
        hosts: Arc::clone(hosts),
    }));
}

/// The connector layer that watches each connection attempt.
#[derive(Clone)]
pub(crate) struct Watch(pub(crate) Arc<Hosts>);

impl<S> tower::Layer<S> for Watch {
    type Service = Watched<S>;

    fn layer(&self, inner: S) -> Watched<S> {
        Watched {
            inner,
            hosts: Arc::clone(&self.0),
        }
    }
}

#[derive(Clone)]
pub(crate) struct Watched<S> {
    inner: S,
    hosts: Arc<Hosts>,
}

impl<S, Target> tower::Service<Target> for Watched<S>
where
    S: tower::Service<Target, Error = BoxError>,
    S::Future: Send + 'static,
    S::Response: 'static,
{
    type Response = S::Response;
    type Error = BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<S::Response, BoxError>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), BoxError>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, target: Target) -> Self::Future {
        let connecting = self.inner.call(target);
        let hosts = Arc::clone(&self.hosts);
        Box::pin(async move {
            let current = Current::default();
            let connecting = CURRENT.scope(current.clone(), connecting);
            watch(&hosts, &current, connecting).await
        })
    }
}

/// Every host, for [`reqwest::retry::for_host`].
struct AnyHost;

impl PartialEq<&str> for AnyHost {
    fn eq(&self, _: &&str) -> bool {
        true
    }
}

/// Repeat a request whose connection ended in [`OldHost`], and no other. Twice
/// at most: an old `https://` proxy in front of an old server needs both.
pub(crate) fn repeat() -> reqwest::retry::Builder {
    reqwest::retry::for_host(AnyHost)
        .no_budget()
        .max_retries_per_request(2)
        .classify_fn(|attempt| {
            if attempt.error().is_some_and(found_old_host) {
                attempt.retryable()
            } else {
                attempt.success()
            }
        })
}

fn found_old_host(error: &(dyn StdError + 'static)) -> bool {
    std::iter::successors(Some(error), |&error| error.source())
        .any(<dyn StdError + 'static>::is::<OldHost>)
}

// ── WebSocket ────────────────────────────────────────────────────────────────

/// TLS for WebSocket connections: a STRICT and an OPEN configuration, each with
/// its own sessions, and the table that picks one.
pub(crate) struct WebSocketTls {
    strict: Arc<ClientConfig>,
    open: Arc<ClientConfig>,
    hosts: Arc<Hosts>,
}

static WEB_SOCKET: LazyLock<Result<WebSocketTls, rustls::Error>> = LazyLock::new(|| {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    WebSocketTls::new(&roots, Arc::clone(Hosts::shared()))
});

impl WebSocketTls {
    fn new(roots: &RootCertStore, hosts: Arc<Hosts>) -> Result<Self, rustls::Error> {
        let config = |groups: Vec<&'static dyn SupportedKxGroup>,
                      versions: &[&'static SupportedProtocolVersion]| {
            let provider = rustls::crypto::CryptoProvider {
                kx_groups: groups,
                ..rustls::crypto::aws_lc_rs::default_provider()
            };
            let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(versions)?
                .with_root_certificates(roots.clone())
                .with_no_client_auth();
            config.kx_selector = &UsableShares;
            Ok::<_, rustls::Error>(Arc::new(config))
        };
        Ok(Self {
            strict: config(POST_QUANTUM.to_vec(), &[&version::TLS13])?,
            open: config(
                [&POST_QUANTUM[..], &[X25519, SECP256R1, SECP384R1]].concat(),
                rustls::ALL_VERSIONS,
            )?,
            hosts,
        })
    }

    /// The configuration of this process, trusting the bundled web roots.
    pub(crate) fn shared() -> io::Result<&'static Self> {
        WEB_SOCKET.as_ref().map_err(io::Error::other)
    }

    /// The STRICT and the OPEN one, for a test that sets their clock.
    #[cfg(tp3)]
    #[cfg(test)]
    pub(crate) fn configurations(&self) -> [ClientConfig; 2] {
        [&self.strict, &self.open].map(|config| ClientConfig::clone(config))
    }

    /// TLS with `host` over `tcp`. A server that does not accept the STRICT
    /// hello gets the OPEN one on a second connection, from `reconnect`.
    pub(crate) async fn connect(
        &self,
        host: &str,
        port: u16,
        tcp: TcpStream,
        reconnect: impl Future<Output = io::Result<TcpStream>>,
    ) -> io::Result<TlsStream<TcpStream>> {
        let name = ServerName::try_from(host.to_owned()).map_err(io::Error::other)?;
        // With the scheme, so that it is never also the name of an HTTPS host:
        // an IPv6 address and a port alone read as another IPv6 address.
        let handshake = self.hosts.begin(&format!("wss://{host}:{port}"));
        let open = tokio_rustls::TlsConnector::from(Arc::clone(&self.open));
        if !handshake.strict {
            return open.connect(name, tcp).await;
        }
        let strict = tokio_rustls::TlsConnector::from(Arc::clone(&self.strict));
        let current = Current(Arc::new(Mutex::new(Some(handshake.clone()))));
        let connecting = strict.connect(name.clone(), tcp);
        match watch(&self.hosts, &current, connecting).await {
            Ok(connected) => {
                self.hosts.succeeded(&handshake.host);
                Ok(connected)
            }
            Err(error) if error.is::<OldHost>() => open.connect(name, reconnect.await?).await,
            Err(error) => Err(match error.downcast::<io::Error>() {
                Ok(error) => *error,
                Err(error) => io::Error::other(error),
            }),
        }
    }
}

/// Where a `ws` or `wss` request goes.
pub(crate) struct WebSocketTarget {
    /// Without the brackets of an IPv6 literal.
    pub(crate) host: String,
    pub(crate) port: u16,
    encrypted: bool,
}

impl WebSocketTarget {
    /// `None` for a request whose URL names no host.
    pub(crate) fn of(request: &Request) -> Option<Self> {
        let url = request.uri();
        let encrypted = url.scheme_str() == Some("wss");
        let usual_port = if encrypted { 443 } else { 80 };
        Some(Self {
            host: url.host()?.trim_matches(['[', ']']).to_owned(),
            port: url.port_u16().unwrap_or(usual_port),
            encrypted,
        })
    }

    /// Turn `tcp`, dialled to `address`, into a WebSocket: TLS under this
    /// target's name if it is `wss`, then the upgrade. An old server is dialled
    /// a second time, at the same `address`.
    pub(crate) async fn upgrade(
        &self,
        tcp: TcpStream,
        address: impl ToSocketAddrs,
        request: Request,
    ) -> Result<Upgraded, WebSocketError> {
        let stream = if self.encrypted {
            let tls = WebSocketTls::shared()?;
            let again = dial(address);
            MaybeTlsStream::Rustls(tls.connect(&self.host, self.port, tcp, again).await?)
        } else {
            MaybeTlsStream::Plain(tcp)
        };
        tokio_tungstenite::client_async(request, stream).await
    }
}

/// An upgraded connection and the server's answer to the upgrade.
pub(crate) type Upgraded = (WebSocketStream<MaybeTlsStream<TcpStream>>, Response);

/// TCP that sends small packets at once. That is for speed only, so a system
/// that refuses the option still gets its connection.
pub(crate) async fn dial(address: impl ToSocketAddrs) -> io::Result<TcpStream> {
    let tcp = TcpStream::connect(address).await?;
    tcp.set_nodelay(true).ok();
    Ok(tcp)
}

#[cfg(tp3)]
#[cfg(test)]
#[path = "strict_first_tests.rs"]
mod tests;
