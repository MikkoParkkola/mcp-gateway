// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The shared outgoing client against real TLS servers: each choice in
//! [`OutgoingTls`] reaches the wire, and a client that makes none offers what
//! reqwest's own does.
#![allow(
    clippy::disallowed_methods,
    reason = "test code: throwaway keys, and reqwest's own client to compare with"
)]

use std::net::{Ipv4Addr, SocketAddr};

use rustls::pki_types::PrivatePkcs8KeyDer;
use rustls::server::{Acceptor, WebPkiClientVerifier};
use rustls::version::{TLS12, TLS13};
use rustls::{ProtocolVersion, ServerConfig, SupportedProtocolVersion};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use super::*;
use crate::test_fixture_host::{TestPki, test_pki};

const HOST: &str = "outgoing.test";

pub(super) fn pki(ca_name: &str) -> TestPki {
    test_pki(HOST, ca_name)
}

pub(super) fn key(pki: &TestPki) -> PrivateKeyDer<'static> {
    PrivatePkcs8KeyDer::from(pki.leaf_key.serialize_der()).into()
}

fn only(pki: &TestPki) -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.add(pki.ca.der().clone()).expect("a usable root");
    roots
}

pub(super) fn trusting(roots: Roots) -> OutgoingTls {
    OutgoingTls {
        roots,
        client_identity: None,
    }
}

/// A server showing `pki`'s leaf, speaking `versions`. With `clients`, it
/// demands a certificate that CA signed.
pub(super) fn server(
    pki: &TestPki,
    versions: &[&'static SupportedProtocolVersion],
    clients: Option<&TestPki>,
) -> ServerConfig {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    server_with(provider, pki, versions, clients)
}

fn server_with(
    provider: CryptoProvider,
    pki: &TestPki,
    versions: &[&'static SupportedProtocolVersion],
    clients: Option<&TestPki>,
) -> ServerConfig {
    let provider = Arc::new(provider);
    let verifier = match clients {
        None => WebPkiClientVerifier::no_client_auth(),
        Some(ca) => {
            WebPkiClientVerifier::builder_with_provider(Arc::new(only(ca)), Arc::clone(&provider))
                .build()
                .expect("a client verifier")
        }
    };
    ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .expect("versions")
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![pki.leaf.der().clone()], key(pki))
        .expect("a server certificate")
}

/// What a client offers in its first message.
#[derive(Debug, PartialEq, Eq)]
struct Hello {
    name: Option<String>,
    alpn: Vec<Vec<u8>>,
    suites: Vec<rustls::CipherSuite>,
    groups: Vec<rustls::NamedGroup>,
    schemes: Vec<rustls::SignatureScheme>,
}

/// What the server saw of one connection.
struct Visit {
    hello: Hello,
    /// The version and the client's certificates; `None` when the handshake failed.
    finished: Option<(ProtocolVersion, Vec<CertificateDer<'static>>)>,
}

/// One GET from `builder`'s client to `server`: the status, if it got one, and
/// the server's side of it.
async fn visit(builder: reqwest::ClientBuilder, server: ServerConfig) -> (Option<u16>, Visit) {
    // port-check: the listener serves on in the spawned task.
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind");
    let addr: SocketAddr = listener.local_addr().expect("addr");
    let serving = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let start = tokio_rustls::LazyConfigAcceptor::new(Acceptor::default(), tcp)
            .await
            .expect("a client hello");
        let offered = start.client_hello();
        let hello = Hello {
            name: offered.server_name().map(str::to_owned),
            alpn: offered
                .alpn()
                .map(|offer| offer.map(<[u8]>::to_vec).collect())
                .unwrap_or_default(),
            suites: offered.cipher_suites().to_vec(),
            groups: offered.named_groups().unwrap_or_default().to_vec(),
            schemes: offered.signature_schemes().to_vec(),
        };
        let Ok(mut tls) = start.into_stream(Arc::new(server)).await else {
            return Visit {
                hello,
                finished: None,
            };
        };
        let session = tls.get_ref().1;
        let finished = session.protocol_version().map(|version| {
            let shown = session.peer_certificates().unwrap_or_default();
            (version, shown.to_vec())
        });
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            match tls.read_u8().await {
                Ok(byte) => request.push(byte),
                Err(_) => break,
            }
        }
        // A client that refused the server is gone by now; its status says so.
        let _ = tls
            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
            .await;
        let _ = tls.shutdown().await;
        Visit { hello, finished }
    });
    let client = builder
        .no_proxy()
        .resolve(HOST, addr)
        .build()
        .expect("client");
    let url = format!("https://{HOST}:{}/", addr.port());
    let request = client.get(url).timeout(crate::test_wait::HANG_BOUND);
    let answer = request.send().await;
    let seen = serving.await.expect("the server task");
    (answer.ok().map(|a| a.status().as_u16()), seen)
}

/// The TLS setup moved from reqwest to the gateway; the first message a server
/// sees must not have changed with it.
#[tokio::test]
async fn a_plain_client_offers_what_reqwest_itself_offers() {
    let pki = pki("outgoing plain CA");
    let ours = client_builder(OutgoingTls::system()).expect("TLS");
    let (_, ours) = visit(ours, server(&pki, &[&TLS13, &TLS12], None)).await;
    let theirs = reqwest::Client::builder();
    let (_, mut theirs) = visit(theirs, server(&pki, &[&TLS13, &TLS12], None)).await;

    // The one difference: a first hello offers post-quantum groups only.
    theirs.hello.groups = vec![
        rustls::NamedGroup::X25519MLKEM768,
        rustls::NamedGroup::secp256r1MLKEM768,
        rustls::NamedGroup::secp384r1MLKEM1024,
    ];
    assert_eq!(ours.hello, theirs.hello);
    assert_eq!(ours.hello.name.as_deref(), Some(HOST));
    assert_eq!(ours.hello.alpn, [b"http/1.1".to_vec()]);
}

/// This server knows one group, for which the client sends no key share at
/// first, and takes one connection: an answer means they agreed on both.
#[tokio::test]
async fn a_server_with_another_post_quantum_group_gets_it_on_one_connection() {
    let pki = pki("outgoing other group CA");
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::SECP256R1MLKEM768];
    let server = server_with(provider, &pki, &[&TLS13], None);
    let builder = client_builder(trusting(Roots::Only(only(&pki)))).expect("TLS");
    let (status, _) = visit(builder, server).await;
    assert_eq!(status, Some(200));
}

/// Each kind of trust reaches a server its roots vouch for and refuses the
/// same server without them.
#[tokio::test]
async fn the_roots_decide_which_server_is_reached() {
    let (pki, other) = (pki("outgoing own CA"), pki("outgoing other CA"));
    let own = pki.ca.der().clone();
    for (case, roots, reached) in [
        ("only this CA", Roots::Only(only(&pki)), true),
        ("only another CA", Roots::Only(only(&other)), false),
        ("system plus this CA", Roots::SystemPlus(vec![own]), true),
        ("system plus nothing", Roots::SystemPlus(Vec::new()), false),
        ("system", Roots::System, false),
    ] {
        let builder = client_builder(trusting(roots)).expect("TLS");
        let (status, _) = visit(builder, server(&pki, &[&TLS13], None)).await;
        assert_eq!(status, reached.then_some(200), "{case}");
    }
}

/// The server demands a client certificate: with one, it arrives; without,
/// the same request fails.
#[tokio::test]
async fn the_client_certificate_reaches_the_server() {
    let (pki, clients) = (pki("outgoing server CA"), pki("outgoing client CA"));
    let shown = clients.leaf.der().clone();
    let tls = OutgoingTls {
        roots: Roots::Only(only(&pki)),
        client_identity: Some(ClientIdentity {
            chain: vec![shown.clone()],
            key: key(&clients),
        }),
    };
    let builder = client_builder(tls).expect("TLS");
    let (status, seen) = visit(builder, server(&pki, &[&TLS13], Some(&clients))).await;
    assert_eq!(status, Some(200));
    assert_eq!(seen.finished.map(|f| f.1), Some(vec![shown]));

    let builder = client_builder(trusting(Roots::Only(only(&pki)))).expect("TLS");
    let (status, seen) = visit(builder, server(&pki, &[&TLS13], Some(&clients))).await;
    assert_eq!(status, None, "no certificate, no answer");
    assert!(seen.finished.is_none());
}
