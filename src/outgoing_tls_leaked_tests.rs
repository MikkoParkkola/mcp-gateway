// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The published chains shown to the clients as the gateway builds them.
//!
//! Nobody here holds the keys of the certificates shown, so the server signs
//! with one of its own. A client judges the certificates before that signature:
//! a chain it trusts ends in a bad signature, any other in why it was refused.

use std::collections::HashMap;

use rustls::pki_types::{ServerName, UnixTime};
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls::time_provider::TimeProvider;
use rustls::version::TLS13;
use rustls::{
    CertificateError, ClientConnection, Connection, OtherError, ServerConfig, ServerConnection,
};
use x509_parser::prelude::{FromDer as _, X509Certificate};

use super::tests::{key, pki, server, trusting};
use super::*;
use crate::leaked_authorities::chain_tests::{Der, NOW, certificates, chains, folder, good_server};
use crate::leaked_authorities::{LEAKED_KEYS, Refusal};
use crate::strict_first::WebSocketTls;
use crate::transport::websocket::WebSocketTransport;

/// The clock of every client asked in memory.
#[derive(Debug)]
struct Fixed;

impl TimeProvider for Fixed {
    fn current_time(&self) -> Option<UnixTime> {
        Some(NOW)
    }
}

/// The shared test server, made to show `shown` in place of its certificate.
fn showing(shown: &[Der]) -> Arc<ServerConfig> {
    let own = pki("leaked chains CA");
    let mut config = server(&own, &[&TLS13], None);
    let signing =
        rustls::crypto::aws_lc_rs::sign::any_supported_type(&key(&own)).expect("a signing key");
    let shown = CertifiedKey::new(shown.to_vec(), signing);
    config.cert_resolver = Arc::new(SingleCertAndKey::from(shown));
    Arc::new(config)
}

/// Hands `to` all that `from` has to say.
fn pass(from: &mut Connection, to: &mut Connection) -> Result<(), rustls::Error> {
    let mut wire = Vec::new();
    while from.wants_write() {
        from.write_tls(&mut wire).expect("written to memory");
    }
    let mut left = wire.as_slice();
    while !left.is_empty() {
        to.read_tls(&mut left).expect("read from memory");
        to.process_new_packets()?;
    }
    Ok(())
}

/// The TLS of the gateway's HTTPS client with these `roots`.
fn https(roots: Roots) -> ClientConfig {
    client_config(trusting(roots), Hosts::shared()).expect("the client's TLS")
}

/// The two setups of the gateway's WebSocket client: the one it tries first,
/// and the one for an old server.
fn web_socket() -> [ClientConfig; 2] {
    WebSocketTls::shared()
        .expect("the WebSocket client's TLS")
        .configurations()
}

/// Why a client with this `config` leaves `host`, showing `shown`.
fn end(mut config: ClientConfig, host: &str, shown: &[Der]) -> rustls::Error {
    config.time_provider = Arc::new(Fixed);
    let name = ServerName::try_from(host.to_owned()).expect("a host name");
    let ours = ClientConnection::new(Arc::new(config), name).expect("a client");
    let theirs = ServerConnection::new(showing(shown)).expect("a server");
    let (mut ours, mut theirs) = (Connection::from(ours), Connection::from(theirs));
    for _ in 0..4 {
        pass(&mut ours, &mut theirs).expect("the server takes any client");
        if let Err(why) = pass(&mut theirs, &mut ours) {
            return why;
        }
    }
    panic!("{host}: a signature by another key was accepted");
}

/// Refused for the key itself, by webpki or by our check. `Revoked` counts only
/// where the operating system answers first, and may know the authority as such.
fn is_distrust(why: &rustls::Error, system_first: bool) -> bool {
    match why {
        rustls::Error::InvalidCertificate(CertificateError::Revoked) => system_first,
        rustls::Error::InvalidCertificate(CertificateError::Other(OtherError(why))) => {
            why.downcast_ref::<Refusal>() == Some(&Refusal::LeakedAuthority)
                || matches!(
                    why.downcast_ref::<webpki::Error>(),
                    Some(webpki::Error::CertDistrusted)
                )
        }
        _ => false,
    }
}

fn only(anchors: Vec<Der>) -> Roots {
    let mut roots = RootCertStore::empty();
    for der in anchors {
        roots.add(der).expect("a usable root");
    }
    Roots::Only(roots)
}

/// The roots built into the gateway, as the npm check gives them to the client.
fn bundled() -> Roots {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    Roots::Only(roots)
}

/// Fetches, HTTPS backends and A2A agents ask the system, `dashboard-link` can
/// be given a file of roots, and the npm check brings the bundled ones. All of
/// them start here: `check-outbound-clients.py` refuses a client started elsewhere.
/// The WebSocket client brings two setups of its own.
#[test]
fn every_client_refuses_every_published_chain_for_its_key() {
    let system_first = cfg!(any(windows, target_os = "macos"));
    let mut otherwise = Vec::new();
    for (host, chain) in chains() {
        let published = certificates(&folder().join("roots.pem"));
        let system = https(Roots::SystemPlus(published.clone()));
        let [first, old_server] = web_socket();
        for (client, config, system_first) in [
            ("asks the system", system, system_first),
            ("a file of roots", https(only(published)), false),
            ("bundled roots", https(bundled()), false),
            ("WebSocket", first, false),
            ("WebSocket, old server", old_server, false),
        ] {
            let why = end(config, &host, &chain);
            println!("{client}: {host}: {why:?}");
            if !is_distrust(&why, system_first) {
                otherwise.push(format!("{client}: {host}: {why:?}"));
            }
        }
    }
    assert!(otherwise.is_empty(), "{otherwise:#?}");
}

/// The same clients, clock and handshake with a good server: the row above is
/// not about clients that refuse everyone.
#[test]
fn every_client_accepts_the_chain_of_a_good_server() {
    let good = good_server();
    let [first, old_server] = web_socket();
    let mut clients = vec![
        ("a file of roots", https(only(vec![good[3].clone()]))),
        ("bundled roots", https(bundled())),
        ("WebSocket", first),
        ("WebSocket, old server", old_server),
    ];
    // Windows may download a root when it first needs it, so its answer here
    // would be about the machine's network.
    if cfg!(not(windows)) {
        clients.push(("asks the system", https(Roots::System)));
    }
    for (client, config) in clients {
        assert_eq!(
            end(config, "letsencrypt.org", &good),
            rustls::Error::InvalidCertificate(CertificateError::BadSignature),
            "{client}"
        );
    }
}

/// What the gateway's WebSocket client says of a server that shows `shown`.
async fn web_socket_answer(shown: &[Der]) -> String {
    let theirs = tokio_rustls::TlsAcceptor::from(showing(shown));
    // port-check: this same socket takes the client below.
    let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await;
    let socket = socket.expect("a free port");
    let url = format!("wss://{}/", socket.local_addr().expect("its address"));
    // A client on a slow machine may come twice, taking this for an old server.
    let serving = async {
        while let Ok((client, _)) = socket.accept().await {
            // It leaves in the middle of the handshake, which is an error here.
            let _ = theirs.accept(client).await;
        }
    };
    let (none, bound) = (HashMap::new(), crate::test_wait::HANG_BOUND);
    let visit = WebSocketTransport::start(&url, &none, bound, None);
    tokio::select! {
        answer = visit => match answer {
            Ok(_) => panic!("a signature by another key was accepted"),
            Err(why) => why.to_string(),
        },
        () = serving => panic!("the socket takes no client"),
    }
}

/// The WebSocket client itself, over a real connection: it does use the setups
/// asked above. Here the clock is the machine's, and the published server
/// certificates expire in 2027, so a whole chain would one day be refused for
/// its date. The server therefore shows the leaked authority as its own
/// certificate: webpki looks at the key before any date.
#[tokio::test]
async fn the_websocket_client_refuses_every_leaked_authority_for_its_key() {
    for (host, chain) in chains() {
        let leaked = chain.iter().position(|der| {
            let (_, certificate) = X509Certificate::from_der(der).expect("a certificate");
            LEAKED_KEYS.contains(&certificate.public_key().raw)
        });
        let leaked = leaked.expect("a leaked authority");
        // Planted break: the certificate below the leaked one is shown.
        let why = web_socket_answer(&chain[leaked - 1..leaked]).await;
        assert!(why.contains("CertDistrusted"), "{host}: {why}");
    }
    // A good server gets past that: judged too, and refused for something else,
    // as it is not the address asked for.
    let why = web_socket_answer(&good_server()).await;
    assert!(why.contains("invalid peer certificate"), "{why}");
    assert!(!why.contains("CertDistrusted"), "{why}");
}
