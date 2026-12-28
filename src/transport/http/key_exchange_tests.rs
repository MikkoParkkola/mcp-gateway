// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The backend transport's client asks for a post-quantum key exchange first.

use std::sync::Arc;
use std::sync::atomic::AtomicU64;

use rustls::crypto::SupportedKxGroup;
use rustls::crypto::aws_lc_rs::kx_group::X25519;
use rustls::{HandshakeKind, NamedGroup};

use crate::security::ssrf::DestinationPolicy;
use crate::test_tls::{Negotiated, negotiate_https_once};

/// What a server that knows `groups` (every default one when `None`) agrees
/// with the client [`super::client::build`] returns. That client trusts no
/// test CA, so it stops at the certificate, after the key exchange.
async fn agreed(groups: Option<&[&'static dyn SupportedKxGroup]>) -> Negotiated {
    let (url, _ca, report) = negotiate_https_once(groups);
    let url = url::Url::parse(&url).expect("URL");
    let client = super::client::build(
        url.clone(),
        crate::test_wait::HANG_BOUND,
        DestinationPolicy::Private,
        Arc::new(AtomicU64::new(0)),
    )
    .expect("client");
    let sent = client.get(url).send().await;
    assert!(sent.is_err(), "the test CA is trusted nowhere: {sent:?}");
    report.join().expect("server thread")
}

/// `Full`: the first hello already carried the post-quantum key share, so the
/// server asked for no second one.
#[tokio::test]
async fn the_backend_client_sends_a_post_quantum_key_share_first() {
    assert_eq!(
        agreed(None).await,
        Negotiated {
            group: Some(NamedGroup::X25519MLKEM768),
            kind: Some(HandshakeKind::Full),
            finished: false,
        }
    );
}

/// A server without post-quantum support still gets a key exchange: the first
/// connection finds out, the next one to that host offers classical groups too.
#[tokio::test]
async fn the_backend_client_still_agrees_a_classical_group() {
    agreed(Some(&[X25519])).await;
    assert_eq!(
        agreed(Some(&[X25519])).await.group,
        Some(NamedGroup::X25519)
    );
}
