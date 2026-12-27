// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Old, modern and broken servers against the shared client and the WebSocket
//! path. Each row reads the hellos off the wire and the table of old hosts, not
//! only whether the request worked.
#![allow(
    clippy::disallowed_methods,
    reason = "test code: throwaway keys for the servers these rows play"
)]

use std::io::Cursor;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};

use rustls::ServerConfig;
use rustls::crypto::aws_lc_rs::kx_group::{SECP256R1MLKEM768, SECP384R1MLKEM1024};
use rustls::pki_types::PrivateKeyDer;
use rustls::version::{TLS12, TLS13};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tokio::task::JoinHandle;

use super::*;
use crate::outgoing_tls::{OutgoingTls, Roots, client_builder_with};
use crate::test_fixture_host::{TestPki, test_pki_names};
use crate::test_wait::HANG_BOUND;

const HOST: &str = "strict.test";
const PROXY: &str = "proxy.test";
const HOUR: Duration = OLD_FOR;
/// Long enough to reach the server's silence, short enough to wait for.
const IMPATIENT: Duration = Duration::from_secs(1);

// ── Servers ──────────────────────────────────────────────────────────────────

fn pki() -> TestPki {
    test_pki_names(&[HOST, PROXY], "strict first CA")
}

fn trusted(pki: &TestPki) -> RootCertStore {
    let mut store = RootCertStore::empty();
    let (added, _) = store.add_parsable_certificates([pki.ca.der().clone()]);
    assert_eq!(added, 1);
    store
}

fn trusting(pki: &TestPki) -> OutgoingTls {
    OutgoingTls {
        client_identity: None,
        roots: Roots::Only(trusted(pki)),
    }
}

fn server(
    pki: &TestPki,
    versions: &[&'static SupportedProtocolVersion],
    group: &'static dyn SupportedKxGroup,
) -> Arc<ServerConfig> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![group];
    let key = PrivateKeyDer::try_from(pki.leaf_key.serialize_der()).expect("a key");
    let chain = vec![pki.leaf.der().clone()];
    let speaking = ServerConfig::builder_with_provider(provider.into())
        .with_protocol_versions(versions)
        .unwrap();
    let config = speaking.with_no_client_auth().with_single_cert(chain, key);
    config.unwrap().into()
}

fn modern(pki: &TestPki) -> Arc<ServerConfig> {
    server(pki, &[&TLS13, &TLS12], X25519MLKEM768)
}

fn old_group(pki: &TestPki) -> Arc<ServerConfig> {
    server(pki, &[&TLS13, &TLS12], X25519)
}

fn old_version(pki: &TestPki) -> Arc<ServerConfig> {
    server(pki, &[&TLS12], X25519)
}

/// The key exchange part of a client's first message.
#[derive(Debug, Default, PartialEq, Eq)]
struct Offer {
    groups: Vec<NamedGroup>,
    shares: Vec<NamedGroup>,
}

impl Offer {
    fn is_strict(&self) -> bool {
        let safe = [X25519MLKEM768, SECP256R1MLKEM768, SECP384R1MLKEM1024];
        self.groups == safe.map(SupportedKxGroup::name) && self.shares == self.groups[..1]
    }

    /// Read `message`, a `ClientHello` without its record header.
    fn parse(message: &[u8]) -> Self {
        fn take<'a>(from: &mut &'a [u8], count: usize) -> &'a [u8] {
            let (taken, rest) = from.split_at(count);
            *from = rest;
            taken
        }
        fn number(from: &mut &[u8], bytes: usize) -> usize {
            take(from, bytes)
                .iter()
                .fold(0, |sum, byte| (sum << 8) | usize::from(*byte))
        }
        fn group(from: &mut &[u8]) -> NamedGroup {
            NamedGroup::from(u16::try_from(number(from, 2)).expect("two bytes"))
        }

        let mut offer = Self::default();
        let mut rest = message;
        // Type, length, version and random; then session, suites, compression.
        take(&mut rest, 1 + 3 + 2 + 32);
        for length_bytes in [1, 2, 1] {
            let length = number(&mut rest, length_bytes);
            take(&mut rest, length);
        }
        number(&mut rest, 2);
        while !rest.is_empty() {
            let kind = number(&mut rest, 2);
            let length = number(&mut rest, 2);
            let mut body = take(&mut rest, length);
            // supported_groups and key_share.
            if !matches!(kind, 10 | 51) {
                continue;
            }
            number(&mut body, 2);
            while !body.is_empty() {
                let group = group(&mut body);
                if kind == 10 {
                    offer.groups.push(group);
                } else {
                    let length = number(&mut body, 2);
                    take(&mut body, length);
                    offer.shares.push(group);
                }
            }
        }
        offer
    }
}

/// What a server does once it has read a hello.
enum Act {
    Serve(Arc<ServerConfig>),
    /// An `https://` proxy: a tunnel to the address, or 407 without one.
    Proxy(Arc<ServerConfig>, Option<SocketAddr>),
    Alert(u8),
    Answer(&'static [u8]),
    Close,
    Hang,
}

/// One connection as the server saw it.
#[derive(Default)]
struct Seen {
    offer: Offer,
    agreed: Option<(ProtocolVersion, Option<NamedGroup>)>,
    /// Everything after the hello, or the request if the handshake finished.
    sent: Vec<u8>,
}

struct Peer {
    addr: SocketAddr,
    connections: Arc<Mutex<Vec<JoinHandle<Seen>>>>,
    accepting: JoinHandle<()>,
    /// Told of each hello, once it is read.
    greeted: Arc<Notify>,
}

impl Peer {
    async fn start(act: impl Fn(&Offer) -> Act + Send + Sync + 'static) -> Self {
        // port-check: `accepting` keeps this listener.
        let door = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = door.local_addr().unwrap();
        let connections = Arc::new(Mutex::new(Vec::new()));
        let greeted = Arc::new(Notify::new());
        let (tell, open) = (Arc::clone(&greeted), Arc::clone(&connections));
        let act = Arc::new(move |offer: &Offer| {
            tell.notify_one();
            act(offer)
        });
        let accepting = tokio::spawn(async move {
            while let Ok((tcp, _)) = door.accept().await {
                let act = Arc::clone(&act);
                let attending = tokio::spawn(async move { attend(tcp, &*act).await });
                open.lock().push(attending);
            }
        });
        Self {
            addr,
            connections,
            accepting,
            greeted,
        }
    }

    fn count(&self) -> usize {
        self.connections.lock().len()
    }

    /// Every connection in order, once the client is gone.
    async fn settle(self) -> Vec<Seen> {
        self.accepting.abort();
        let open = std::mem::take(&mut *self.connections.lock());
        let mut seen = Vec::new();
        for connection in open {
            let ended = tokio::time::timeout(HANG_BOUND, connection).await;
            seen.push(ended.expect("the client let go").expect("no panic"));
        }
        seen
    }
}

async fn attend(mut tcp: TcpStream, act: &(impl Fn(&Offer) -> Act + Sync)) -> Seen {
    let mut seen = Seen::default();
    let mut record = vec![0; 5];
    if tcp.read_exact(&mut record).await.is_err() {
        return seen;
    }
    let length = u16::from_be_bytes([record[3], record[4]]);
    record.resize(5 + usize::from(length), 0);
    tcp.read_exact(&mut record[5..])
        .await
        .expect("a whole hello");
    seen.offer = Offer::parse(&record[5..]);

    let (config, tunnel) = match act(&seen.offer) {
        Act::Serve(config) => (config, None),
        Act::Proxy(config, target) => (config, Some(target)),
        Act::Close => return seen,
        quiet => {
            match quiet {
                Act::Alert(code) => tcp.write_all(&[21, 3, 3, 0, 2, 2, code]).await,
                Act::Answer(bytes) => tcp.write_all(bytes).await,
                _ => Ok(()),
            }
            .expect("the client still listens");
            let _ = tcp.read_to_end(&mut seen.sent).await;
            return seen;
        }
    };

    // The hello is read already, so TLS gets it back first.
    let (reader, writer) = tcp.into_split();
    let replayed = tokio::io::join(Cursor::new(record).chain(reader), writer);
    let accepting = tokio_rustls::TlsAcceptor::from(config).accept(replayed);
    let Ok(mut tls) = accepting.await else {
        return seen;
    };
    let session = tls.get_ref().1;
    let group = session.negotiated_key_exchange_group();
    let group = group.map(SupportedKxGroup::name);
    seen.agreed = session.protocol_version().map(|version| (version, group));
    seen.sent = read_request(&mut tls).await;
    match tunnel {
        None => respond(&mut tls, "200 OK").await,
        Some(None) => respond(&mut tls, "407 Proxy Authentication Required").await,
        Some(Some(target)) => {
            tls.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
            tls.flush().await.unwrap();
            let mut onward = TcpStream::connect(target).await.expect("the target");
            let _ = tokio::io::copy_bidirectional(&mut tls, &mut onward).await;
        }
    }
    seen
}

/// One request with its body, or what came before the client left.
async fn read_request(from: &mut (impl AsyncRead + Unpin)) -> Vec<u8> {
    let mut sent = Vec::new();
    let mut chunk = [0; 1024];
    loop {
        let head_end = sent.windows(4).position(|four| four == b"\r\n\r\n");
        if let Some(end) = head_end {
            let head = String::from_utf8_lossy(&sent[..end]).to_ascii_lowercase();
            let length: usize = head
                .lines()
                .find_map(|line| line.strip_prefix("content-length:"))
                .map_or(0, |length| length.trim().parse().expect("a length"));
            if sent.len() >= end + 4 + length {
                return sent;
            }
        }
        match from.read(&mut chunk).await {
            Ok(count) if count > 0 => sent.extend_from_slice(&chunk[..count]),
            _ => return sent,
        }
    }
}

/// A client that is gone by now has its own error to show for it.
async fn respond(to: &mut (impl AsyncWrite + Unpin), status: &str) {
    let head = format!("HTTP/1.1 {status}\r\nconnection: close\r\ncontent-length: 0\r\n\r\n");
    let _ = to.write_all(head.as_bytes()).await;
    let _ = to.shutdown().await;
}

/// A table whose limits no row reaches by accident.
fn patient() -> Arc<Hosts> {
    Arc::new(Hosts::new(HOUR, HOUR))
}

fn builder(hosts: &Arc<Hosts>, pki: &TestPki, peer: SocketAddr) -> reqwest::ClientBuilder {
    let shared = client_builder_with(trusting(pki), hosts).unwrap();
    shared.no_proxy().resolve(HOST, peer)
}

fn client(hosts: &Arc<Hosts>, pki: &TestPki, peer: &Peer) -> reqwest::Client {
    builder(hosts, pki, peer.addr).build().unwrap()
}

/// One POST, so that a request sent twice would show.
async fn post(client: &reqwest::Client, port: u16) -> reqwest::Result<u16> {
    let url = format!("https://{HOST}:{port}/");
    let request = client.post(url).timeout(HANG_BOUND).body("once");
    Ok(request.send().await?.status().as_u16())
}

fn bodies(seen: &[Seen]) -> usize {
    seen.iter().filter(|s| s.sent.ends_with(b"once")).count()
}

/// How long `host` still counts as old.
fn remaining(hosts: &Hosts, host: &str) -> Option<Duration> {
    let until = hosts.table.lock().get(host)?.old_until?;
    until.checked_duration_since(hosts.now())
}

fn pass(hosts: &Hosts, time: Duration) {
    *hosts.advanced.lock() += time;
}

/// Collects what this thread logs at INFO or above while the guard lives.
#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl io::Write for Log {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().extend(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Log {
    fn start() -> (Self, tracing::subscriber::DefaultGuard) {
        crate::test_log_capture::keep_interest_open();
        let log = Self::default();
        let writer = log.clone();
        let to_log = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::INFO)
            .with_ansi(false)
            .with_writer(move || writer.clone());
        (log, tracing::subscriber::set_default(to_log.finish()))
    }

    fn fallbacks(&self) -> usize {
        String::from_utf8_lossy(&self.0.lock())
            .matches("did not accept a post-quantum-only TLS handshake")
            .count()
    }
}

// ── HTTP ─────────────────────────────────────────────────────────────────────

/// A server that supports both and picks the classical group whenever it is
/// offered: the reason for all of this.
async fn prefers_classical(pki: &TestPki) -> Peer {
    let (safe, classical) = (modern(pki), old_group(pki));
    Peer::start(move |offer| {
        let offered = offer.groups.contains(&NamedGroup::X25519);
        Act::Serve(Arc::clone(if offered { &classical } else { &safe }))
    })
    .await
}

/// Meets a STRICT hello with `refusal` and serves an OPEN one.
async fn refuses_strict(pki: &TestPki, refusal: fn() -> Act) -> Peer {
    let old = old_group(pki);
    Peer::start(move |offer| {
        if offer.is_strict() {
            refusal()
        } else {
            Act::Serve(Arc::clone(&old))
        }
    })
    .await
}

#[tokio::test]
async fn a_server_that_prefers_classical_still_gets_post_quantum() {
    let (pki, hosts) = (pki(), patient());
    let peer = prefers_classical(&pki).await;
    let status = post(&client(&hosts, &pki, &peer), peer.addr.port()).await;
    assert_eq!(status.expect("an answer"), 200);
    let seen = peer.settle().await;
    assert_eq!(seen.len(), 1, "one connection");
    assert_eq!(
        seen[0].agreed,
        Some((ProtocolVersion::TLSv1_3, Some(NamedGroup::X25519MLKEM768)))
    );
    assert!(seen[0].offer.is_strict(), "{:?}", seen[0].offer);
    assert_eq!(remaining(&hosts, HOST), None);
}

/// Two connections the first time, one within the hour, two after it. The same
/// client throughout, so a TLS 1.2 session from the first hour is at hand.
#[tokio::test]
async fn an_old_server_costs_one_extra_connection_an_hour() {
    let pki = pki();
    for (old, version) in [
        (old_group(&pki), ProtocolVersion::TLSv1_3),
        (old_version(&pki), ProtocolVersion::TLSv1_2),
    ] {
        let hosts = patient();
        let (log, _guard) = Log::start();
        let peer = Peer::start(move |_| Act::Serve(Arc::clone(&old))).await;
        let client = client(&hosts, &pki, &peer);
        let port = peer.addr.port();
        for (connections, lines) in [(2, 1), (3, 1), (5, 2)] {
            if connections == 5 {
                pass(&hosts, HOUR);
            }
            assert_eq!(post(&client, port).await.expect("an answer"), 200);
            assert_eq!((peer.count(), log.fallbacks()), (connections, lines));
        }
        drop(client);
        let seen = peer.settle().await;
        let strict: Vec<_> = seen.iter().map(|s| s.offer.is_strict()).collect();
        assert_eq!(strict, [true, false, false, true, false], "{version:?}");
        let open = &seen[1].offer;
        let classical = [X25519, SECP256R1, SECP384R1].map(SupportedKxGroup::name);
        let every = [&seen[0].offer.groups[..], &classical].concat();
        assert_eq!(open.groups, every);
        assert_eq!(
            open.shares,
            [NamedGroup::X25519MLKEM768, NamedGroup::X25519]
        );
        assert_eq!(seen[1].agreed.map(|agreed| agreed.0), Some(version));
        assert_eq!(bodies(&seen), 3, "each request arrived once");
    }
}

#[tokio::test]
async fn a_server_silent_on_a_strict_hello_is_asked_again() {
    let pki = pki();
    let hosts = Arc::new(Hosts::new(IMPATIENT, HOUR));
    let peer = refuses_strict(&pki, || Act::Hang).await;
    let status = post(&client(&hosts, &pki, &peer), peer.addr.port()).await;
    assert_eq!(status.expect("an answer"), 200);
    assert!(remaining(&hosts, HOST).is_some());
    assert_eq!(bodies(&peer.settle().await), 1);
}

/// The first caller leaves before the gateway would; the next request works.
/// Once by its connection limit, once by dropping the request.
#[tokio::test]
async fn a_caller_that_gives_up_on_silence_succeeds_next_time() {
    let pki = pki();
    for connect_limit in [false, true] {
        let hosts = Arc::new(Hosts::new(HOUR, Duration::ZERO));
        let peer = refuses_strict(&pki, || Act::Hang).await;
        let port = peer.addr.port();
        let client = client(&hosts, &pki, &peer);
        if connect_limit {
            let hasty = builder(&hosts, &pki, peer.addr).connect_timeout(IMPATIENT);
            let ended = post(&hasty.build().unwrap(), port).await;
            assert!(ended.expect_err("silence").is_timeout());
        } else {
            tokio::select! {
                early = post(&client, port) => panic!("{early:?}"),
                () = peer.greeted.notified() => {}
            }
        }
        let next = post(&client, port).await;
        assert_eq!(next.expect("an answer"), 200, "{connect_limit}");
        assert_eq!(bodies(&peer.settle().await), 1);
    }
}

/// With both limits at zero, any wait the watch counted would write an entry.
#[tokio::test]
async fn waiting_before_the_hello_is_not_the_servers_silence() {
    struct NeverResolves;
    impl reqwest::dns::Resolve for NeverResolves {
        fn resolve(&self, _: reqwest::dns::Name) -> reqwest::dns::Resolving {
            Box::pin(std::future::pending())
        }
    }

    let pki = pki();
    let hosts = Arc::new(Hosts::new(Duration::ZERO, Duration::ZERO));
    let shared = || client_builder_with(trusting(&pki), &hosts).unwrap();
    let lookup = shared().no_proxy().dns_resolver(Arc::new(NeverResolves));
    // The system accepts for it; nobody ever answers CONNECT.
    let mute = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", mute.local_addr().unwrap());
    let tunnel = shared().proxy(reqwest::Proxy::all(url).unwrap());
    for (case, builder) in [("lookup", lookup), ("CONNECT", tunnel)] {
        let client = builder.connect_timeout(IMPATIENT).build().unwrap();
        let ended = post(&client, 443).await;
        let error = ended.expect_err(case);
        assert!(error.is_timeout(), "{case}: {error:?}");
        assert!(hosts.table.lock().is_empty(), "{case}");
    }
}

#[tokio::test]
async fn other_failures_pass_through() {
    let (ours, stranger, hosts) = (pki(), pki(), patient());
    let untrusted = modern(&stranger);
    for peer in [
        Peer::start(move |_| Act::Serve(Arc::clone(&untrusted))).await,
        Peer::start(|_| Act::Answer(b"HTTP/1.1 400 Bad Request\r\n\r\n")).await,
        // bad_certificate, internal_error, certificate_required.
        Peer::start(|_| Act::Alert(42)).await,
        Peer::start(|_| Act::Alert(80)).await,
        Peer::start(|_| Act::Alert(116)).await,
    ] {
        let ended = post(&client(&hosts, &ours, &peer), peer.addr.port()).await;
        let error = ended.expect_err("no answer");
        assert!(!found_old_host(&error), "{error:?}");
        assert_eq!(peer.count(), 1, "{error:?}");
        assert_eq!(remaining(&hosts, HOST), None, "{error:?}");
    }
}

#[tokio::test]
async fn a_refused_tcp_connection_writes_no_entry() {
    let (pki, hosts) = (pki(), patient());
    let nobody = SocketAddr::from(([127, 0, 0, 1], 1)); // Nothing listens there.
    let client = builder(&hosts, &pki, nobody).build().unwrap();
    let error = post(&client, 1).await.expect_err("nobody there");
    assert!(error.is_connect(), "{error:?}");
    assert!(hosts.table.lock().is_empty());
}

/// Alert numbers from RFC 8446, section 6, and a plain close.
#[tokio::test]
async fn each_sign_of_an_old_server_is_answered() {
    type Sign = (&'static str, fn() -> Act);
    let pki = pki();
    let signs: [Sign; 6] = [
        ("alert HandshakeFailure", || Act::Alert(40)),
        ("alert IllegalParameter", || Act::Alert(47)),
        ("alert DecodeError", || Act::Alert(50)),
        ("alert ProtocolVersion", || Act::Alert(70)),
        ("alert InsufficientSecurity", || Act::Alert(71)),
        ("connection closed", || Act::Close),
    ];
    for (cause, sign) in signs {
        let hosts = patient();
        let (log, _guard) = Log::start();
        let peer = refuses_strict(&pki, sign).await;
        let status = post(&client(&hosts, &pki, &peer), peer.addr.port()).await;
        assert_eq!(status.expect("an answer"), 200, "{cause}");
        let logged = String::from_utf8_lossy(&log.0.lock()).into_owned();
        assert!(logged.contains(cause), "{cause} is not in: {logged}");
        let seen = peer.settle().await;
        assert_eq!((seen.len(), bodies(&seen)), (2, 1), "{cause}");
        assert!(seen[0].sent.is_empty(), "sent on a refused connection");
    }
}

#[test]
fn a_closed_connection_is_a_sign_and_a_plain_error_is_not() {
    use io::ErrorKind as Kind;
    for (kind, counts) in [
        (Kind::ConnectionReset, true),
        (Kind::ConnectionAborted, true),
        (Kind::BrokenPipe, true),
        (Kind::UnexpectedEof, true),
        (Kind::ConnectionRefused, false),
        (Kind::Other, false),
    ] {
        // As the client wraps it: one `io::Error` inside another.
        let error = io::Error::other(io::Error::new(kind, "inner"));
        assert_eq!(sign_of_an_old_server(&error).is_some(), counts, "{kind:?}");
    }
    let certificate = rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer);
    let error = io::Error::new(Kind::UnexpectedEof, certificate);
    assert_eq!(sign_of_an_old_server(&error), None);
}

fn through(hosts: &Arc<Hosts>, pki: &TestPki, proxy: &Peer) -> reqwest::Client {
    let url = format!("https://{PROXY}:{}", proxy.addr.port());
    builder(hosts, pki, proxy.addr)
        .resolve(PROXY, proxy.addr)
        .proxy(reqwest::Proxy::all(url).unwrap())
        .build()
        .unwrap()
}

/// An old proxy in front of an old server uses both repeats.
#[tokio::test]
async fn an_old_https_proxy_and_an_old_server_both_get_their_repeat() {
    let (pki, hosts) = (pki(), patient());
    let (old, old_proxy) = (old_group(&pki), old_version(&pki));
    let peer = Peer::start(move |_| Act::Serve(Arc::clone(&old))).await;
    let target = peer.addr;
    let proxy = Peer::start(move |_| Act::Proxy(Arc::clone(&old_proxy), Some(target))).await;

    let status = post(&through(&hosts, &pki, &proxy), target.port()).await;
    assert_eq!(status.expect("an answer"), 200);
    assert_eq!((proxy.count(), peer.count()), (3, 2));
    assert_eq!(bodies(&peer.settle().await), 1);
}

/// The proxy's handshake is over when it asks for credentials.
#[tokio::test]
async fn a_proxy_that_wants_credentials_is_not_an_old_server() {
    let (pki, hosts) = (pki(), patient());
    let safe = modern(&pki);
    let proxy = Peer::start(move |_| Act::Proxy(Arc::clone(&safe), None)).await;
    let client = through(&hosts, &pki, &proxy);
    post(&client, 443).await.expect_err("407");
    assert_eq!(proxy.count(), 1);
    assert_eq!(remaining(&hosts, PROXY), None);
}

/// Twenty requests at once through one client; each must be answered.
async fn twenty(client: reqwest::Client, port: u16) {
    let requests = (0..20).map(|_| post(&client, port));
    for answer in futures::future::join_all(requests).await {
        assert_eq!(answer.expect("an answer"), 200);
    }
}

#[tokio::test]
async fn parallel_first_requests_to_an_old_server_all_succeed() {
    let (pki, hosts) = (pki(), patient());
    let (log, _guard) = Log::start();
    let old = old_group(&pki);
    let peer = Peer::start(move |_| Act::Serve(Arc::clone(&old))).await;
    twenty(client(&hosts, &pki, &peer), peer.addr.port()).await;
    assert_eq!((hosts.table.lock().len(), log.fallbacks()), (1, 1));
    assert_eq!(bodies(&peer.settle().await), 20);
}

/// Behind one name, machines that take a STRICT hello and machines that do not.
#[tokio::test]
async fn a_mixed_pool_of_servers_answers_every_request() {
    let (pki, hosts) = (pki(), patient());
    let (safe, old) = (modern(&pki), old_group(&pki));
    let turn = AtomicUsize::new(0);
    let peer = Peer::start(move |offer| {
        if !offer.is_strict() {
            Act::Serve(Arc::clone(&old))
        } else if turn.fetch_add(1, Ordering::SeqCst).is_multiple_of(2) {
            Act::Serve(Arc::clone(&safe))
        } else {
            Act::Alert(40)
        }
    })
    .await;
    twenty(client(&hosts, &pki, &peer), peer.addr.port()).await;
    assert_eq!(bodies(&peer.settle().await), 20);
}

/// Of two STRICT handshakes begun together one succeeds and one fails: the host
/// is old for ten seconds at most, whichever ends first.
#[test]
fn a_success_beside_a_failure_leaves_ten_seconds() {
    for success_first in [true, false] {
        let hosts = Hosts::new(HOUR, HOUR);
        let failing = hosts.begin(HOST);
        if success_first {
            hosts.succeeded(HOST);
            hosts.failed(&failing, "test");
        } else {
            hosts.failed(&failing, "test");
            hosts.succeeded(HOST);
        }
        assert!(!hosts.begin(HOST).strict, "the repeat gets the OPEN hello");
        assert!(remaining(&hosts, HOST).expect("old") <= OLD_BESIDE_A_SUCCESS);
        pass(&hosts, OLD_BESIDE_A_SUCCESS);
        assert!(hosts.begin(HOST).strict, "{success_first}");
    }
}

/// The same when the failure is a caller that gives up.
#[tokio::test]
async fn a_dropped_caller_beside_a_success_leaves_ten_seconds() {
    let hosts = Hosts::new(HOUR, Duration::ZERO);
    let current = Current(Arc::new(Mutex::new(Some(hosts.begin(HOST)))));
    hosts.succeeded(HOST);
    let silent = std::future::pending::<io::Result<()>>();
    let polled = futures::poll!(Box::pin(watch(&hosts, &current, silent)));
    assert!(polled.is_pending(), "polled once, then dropped");
    assert!(remaining(&hosts, HOST).expect("old") <= OLD_BESIDE_A_SUCCESS);
}

/// An earlier success says nothing about a failure that began after it.
#[test]
fn a_failure_after_a_success_counts_for_the_hour() {
    let hosts = Hosts::new(HOUR, HOUR);
    hosts.succeeded(HOST);
    pass(&hosts, Duration::from_secs(1));
    hosts.failed(&hosts.begin(HOST), "test");
    assert!(remaining(&hosts, HOST).expect("old") > OLD_BESIDE_A_SUCCESS);
}

#[test]
fn a_full_table_forgets_the_host_that_was_old_first() {
    let hosts = Hosts::new(HOUR, HOUR);
    for number in 0..=MAX_HOSTS {
        let host = format!("host-{number}.test");
        hosts.failed(&hosts.begin(&host), "test");
        assert!(!hosts.begin(&host).strict);
        pass(&hosts, Duration::from_secs(1));
    }
    assert_eq!(hosts.table.lock().len(), MAX_HOSTS);
    assert!(hosts.begin("host-0.test").strict);
    assert!(!hosts.begin("host-1.test").strict);
}

// ── WebSocket ────────────────────────────────────────────────────────────────

/// TLS as the WebSocket path runs it: the agreed group, or the error.
async fn web_socket(tls: &WebSocketTls, addr: SocketAddr) -> io::Result<Option<NamedGroup>> {
    let tcp = dial(addr).await?;
    let connecting = tls.connect(HOST, addr.port(), tcp, dial(addr));
    let connected = tokio::time::timeout(HANG_BOUND, connecting).await??;
    let group = connected.get_ref().1.negotiated_key_exchange_group();
    Ok(group.map(SupportedKxGroup::name))
}

fn web_socket_tls(pki: &TestPki, hosts: &Arc<Hosts>) -> WebSocketTls {
    WebSocketTls::new(&trusted(pki), Arc::clone(hosts)).unwrap()
}

#[tokio::test]
async fn a_web_socket_server_that_prefers_classical_still_gets_post_quantum() {
    let (pki, hosts) = (pki(), patient());
    let peer = prefers_classical(&pki).await;
    let agreed = web_socket(&web_socket_tls(&pki, &hosts), peer.addr).await;
    assert_eq!(agreed.expect("TLS"), Some(NamedGroup::X25519MLKEM768));
    assert_eq!(peer.count(), 1);
}

/// The table's key names the port: HTTPS on the same host is not affected.
#[tokio::test]
async fn an_old_web_socket_server_costs_one_extra_connection_an_hour() {
    let pki = pki();
    for old in [old_group(&pki), old_version(&pki)] {
        let hosts = patient();
        let (log, _guard) = Log::start();
        let peer = Peer::start(move |_| Act::Serve(Arc::clone(&old))).await;
        let tls = web_socket_tls(&pki, &hosts);
        for (connections, lines) in [(2, 1), (3, 1), (5, 2)] {
            if connections == 5 {
                pass(&hosts, HOUR);
            }
            let agreed = web_socket(&tls, peer.addr).await.expect("TLS");
            assert_ne!(agreed, Some(NamedGroup::X25519MLKEM768));
            assert_eq!((peer.count(), log.fallbacks()), (connections, lines));
        }
        let key = format!("{HOST}:{}", peer.addr.port());
        assert!(remaining(&hosts, &key).is_some());
        assert_eq!(remaining(&hosts, HOST), None);
    }
}

#[tokio::test]
async fn a_silent_web_socket_server_is_asked_again() {
    let pki = pki();
    let peer = refuses_strict(&pki, || Act::Hang).await;
    let tls = web_socket_tls(&pki, &Arc::new(Hosts::new(Duration::ZERO, HOUR)));
    let agreed = web_socket(&tls, peer.addr).await.expect("TLS");
    assert_eq!((agreed, peer.count()), (Some(NamedGroup::X25519), 2));

    // A caller that drops its connection after the hello has the same effect.
    let tls = web_socket_tls(&pki, &Arc::new(Hosts::new(HOUR, Duration::ZERO)));
    let tcp = dial(peer.addr).await.unwrap();
    let mut first = Box::pin(tls.connect(HOST, peer.addr.port(), tcp, dial(peer.addr)));
    assert!(futures::poll!(first.as_mut()).is_pending());
    drop(first);
    let agreed = web_socket(&tls, peer.addr).await.expect("TLS");
    assert_eq!((agreed, peer.count()), (Some(NamedGroup::X25519), 4));
}

#[tokio::test]
async fn other_web_socket_failures_pass_through() {
    let (ours, stranger, hosts) = (pki(), pki(), patient());
    let tls = web_socket_tls(&ours, &hosts);
    let untrusted = modern(&stranger);
    for peer in [
        Peer::start(move |_| Act::Serve(Arc::clone(&untrusted))).await,
        Peer::start(|_| Act::Answer(b"HTTP/1.1 400 Bad Request\r\n\r\n")).await,
    ] {
        let error = web_socket(&tls, peer.addr).await.expect_err("no TLS");
        assert_eq!(peer.count(), 1, "{error}");
        assert!(hosts.table.lock().is_empty(), "{error}");
    }
}
