// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A loopback HTTPS server under a fresh test CA, for rows that need a TLS
//! peer: `debug_trust_roots_tests` (the trusted-root rows) and
//! `heartbeat_tests` (the production client refuses an untrusted issuer).
//! [`negotiate_once`] is a server that reports the key exchange it agreed on.
#![allow(
    clippy::disallowed_methods,
    reason = "test code: random fixtures and throwaway keys, never shipped"
)]

use std::sync::Arc;

use rustls::crypto::{CryptoProvider, SupportedKxGroup, aws_lc_rs};
use rustls::{HandshakeKind, NamedGroup};

/// A server certificate under a fresh CA, all PEM.
struct Identity {
    ca: String,
    leaf: String,
    key: String,
}

/// The names a server answers under unless a row picks its own.
const LOCAL: &[&str] = &["localhost", "127.0.0.1"];

/// A leaf valid for `names` in every respect except that its issuer is
/// trusted nowhere.
fn identity(names: &[&str]) -> Identity {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
    let ca_key = KeyPair::generate().expect("CA key");
    let mut ca_params = CertificateParams::new(Vec::new()).expect("CA params");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    // A subject of its own: a leaf named like its issuer reads as self-issued
    // to the Windows chain engine.
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "test-trust CA");
    let ca = ca_params.clone().self_signed(&ca_key).expect("CA");
    let issuer = Issuer::new(ca_params, ca_key);
    let leaf_key = KeyPair::generate().expect("leaf key");
    let names: Vec<String> = names.iter().map(|name| (*name).to_owned()).collect();
    let mut leaf_params = CertificateParams::new(names).expect("leaf");
    leaf_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "localhost");
    let leaf = leaf_params.signed_by(&leaf_key, &issuer).expect("signed");
    Identity {
        ca: ca.pem(),
        leaf: leaf.pem(),
        key: leaf_key.serialize_pem(),
    }
}

/// Serve `app` over HTTPS on 127.0.0.1 under a fresh CA ([`identity`]).
/// Returns the base URL (`https://localhost:<port>`) and the CA's PEM.
pub(crate) async fn https_server(app: axum::Router) -> (String, String) {
    let (port, ca) = https_server_for(app, LOCAL).await;
    (format!("https://localhost:{port}"), ca)
}

/// [`https_server`] under `names`, as its port on 127.0.0.1 and the CA's PEM.
pub(crate) async fn https_server_for(app: axum::Router, names: &[&str]) -> (u16, String) {
    let _ = aws_lc_rs::default_provider().install_default();
    let Identity { ca, leaf, key } = identity(names);
    let tls = axum_server::tls_rustls::RustlsConfig::from_pem(leaf.into_bytes(), key.into_bytes())
        .await
        .expect("tls");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    listener.set_nonblocking(true).expect("non-blocking");
    let port = listener.local_addr().expect("addr").port();
    tokio::spawn(async move {
        let _ = axum_server::from_tcp_rustls(listener, tls)
            .expect("listener")
            .serve(app.into_make_service())
            .await;
    });
    (port, ca)
}

/// The default provider, or one limited to `groups` in the order given.
pub(crate) fn provider(groups: Option<&[&'static dyn SupportedKxGroup]>) -> Arc<CryptoProvider> {
    let mut chosen = aws_lc_rs::default_provider();
    if let Some(groups) = groups {
        chosen.kx_groups = groups.to_vec();
    }
    Arc::new(chosen)
}

/// What the server side of one TLS handshake reports.
#[derive(Debug, PartialEq)]
pub(crate) struct Negotiated {
    pub(crate) group: Option<NamedGroup>,
    /// `Full`: the first hello carried a key share for `group`, so the server
    /// asked for no second one.
    pub(crate) kind: Option<HandshakeKind>,
    /// `false` when the client gave up, as on a certificate it does not trust.
    pub(crate) finished: bool,
}

/// Take a single TLS connection under `tls`, hang up when its handshake is
/// over, and say how it went. Speaks no HTTP. The port is on 127.0.0.1.
pub(crate) fn negotiate_once(
    tls: Arc<rustls::ServerConfig>,
) -> (u16, std::thread::JoinHandle<Negotiated>) {
    let door = std::net::TcpListener::bind("127.0.0.1:0").expect("a free port");
    let port = door.local_addr().expect("its number").port();
    let report = std::thread::spawn(move || {
        let (mut peer, _) = door.accept().expect("a caller");
        peer.set_read_timeout(Some(crate::test_wait::HANG_BOUND))
            .expect("a bound on silence");
        let mut session = rustls::ServerConnection::new(tls).expect("a TLS session");
        while session.is_handshaking() && session.complete_io(&mut peer).is_ok() {}
        Negotiated {
            group: session
                .negotiated_key_exchange_group()
                .map(SupportedKxGroup::name),
            kind: session.handshake_kind(),
            finished: !session.is_handshaking(),
        }
    });
    (port, report)
}

/// [`negotiate_once`] as `https://localhost:<port>/` under a fresh CA, the
/// server's groups limited as in [`provider`]. Also returns the CA's PEM.
pub(crate) fn negotiate_https_once(
    groups: Option<&[&'static dyn SupportedKxGroup]>,
) -> (String, String, std::thread::JoinHandle<Negotiated>) {
    use rustls::pki_types::pem::PemObject as _;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let Identity { ca, leaf, key } = identity(LOCAL);
    let chain = vec![CertificateDer::from_pem_slice(leaf.as_bytes()).expect("leaf PEM")];
    let key = PrivateKeyDer::from_pem_slice(key.as_bytes()).expect("key PEM");
    let tls = rustls::ServerConfig::builder_with_provider(provider(groups))
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .expect("a usable leaf");
    let (port, report) = negotiate_once(Arc::new(tls));
    (format!("https://localhost:{port}/"), ca, report)
}

/// Shake hands with 127.0.0.1:`port` under `tls`, then hang up.
pub(crate) fn shake_hands(port: u16, tls: rustls::ClientConfig) -> std::io::Result<()> {
    let mut peer = std::net::TcpStream::connect(("127.0.0.1", port))?;
    peer.set_read_timeout(Some(crate::test_wait::HANG_BOUND))?;
    let host = rustls::pki_types::ServerName::try_from("127.0.0.1").expect("an address");
    let mut session = rustls::ClientConnection::new(Arc::new(tls), host).expect("a TLS session");
    while session.is_handshaking() {
        session.complete_io(&mut peer)?;
    }
    Ok(())
}
