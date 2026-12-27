// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The TLS side of every outgoing HTTP client, decided in one place.
//!
//! reqwest takes a finished rustls configuration and from then on ignores its
//! own TLS settings without a word: an extra root or a client certificate set
//! on the returned builder would do nothing. So whatever a caller needs from
//! TLS is a field of [`OutgoingTls`], and clippy.toml bans the ignored setters
//! and the other ways to start a client everywhere else.
#![allow(
    clippy::disallowed_methods,
    reason = "the one place that starts an outgoing client and sets its TLS"
)]

use std::sync::Arc;

use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ClientConfig, RootCertStore};
use rustls_platform_verifier::Verifier;

use crate::leaked_authorities;
use crate::strict_first::{self, Hosts};

/// Whom a client trusts to vouch for a server.
pub(crate) enum Roots {
    /// The operating system's roots.
    System,
    /// The operating system's roots and these; none given means `System`.
    SystemPlus(Vec<CertificateDer<'static>>),
    /// These and no others; the operating system is not asked.
    Only(RootCertStore),
}

/// The certificate a client shows a server that asks for one.
pub(crate) struct ClientIdentity {
    /// The client's own certificate first, then its issuers.
    pub(crate) chain: Vec<CertificateDer<'static>>,
    pub(crate) key: PrivateKeyDer<'static>,
}

/// What a caller decides about TLS. No `Default`: each caller states both.
pub(crate) struct OutgoingTls {
    pub(crate) roots: Roots,
    pub(crate) client_identity: Option<ClientIdentity>,
}

impl OutgoingTls {
    /// The operating system's roots and no client certificate.
    pub(crate) fn system() -> Self {
        Self {
            roots: Roots::System,
            client_identity: None,
        }
    }

    /// [`Self::system`], also trusting the certificates in a test's PEM text.
    #[cfg(test)]
    pub(crate) fn system_plus_pem(pem: &str) -> Self {
        use rustls::pki_types::pem::PemObject as _;

        let roots = CertificateDer::pem_slice_iter(pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .expect("the test roots are PEM");
        assert!(!roots.is_empty(), "the test roots hold no certificate");
        Self {
            roots: Roots::SystemPlus(roots),
            client_identity: None,
        }
    }
}

/// A client builder with its TLS settled; proxy, redirects, timeouts and name
/// resolution stay the caller's.
///
/// # Errors
/// A root or the client identity is unusable, or the system offers no roots.
pub(crate) fn client_builder(tls: OutgoingTls) -> Result<reqwest::ClientBuilder, rustls::Error> {
    client_builder_with(tls, Hosts::shared())
}

/// [`client_builder`] over a given table of old servers.
pub(crate) fn client_builder_with(
    tls: OutgoingTls,
    hosts: &Arc<Hosts>,
) -> Result<reqwest::ClientBuilder, rustls::Error> {
    let config = client_config(tls, hosts)?;
    Ok(reqwest::Client::builder()
        .http1_only()
        .connector_layer(strict_first::Watch(Arc::clone(hosts)))
        .retry(strict_first::repeat())
        .tls_backend_preconfigured(config))
}

/// The finished configuration [`client_builder_with`] hands to reqwest, on its
/// own so that a test can ask it about a server at a fixed time.
fn client_config(tls: OutgoingTls, hosts: &Arc<Hosts>) -> Result<ClientConfig, rustls::Error> {
    // The provider reqwest itself would pick: the process's, if one is set.
    let provider = CryptoProvider::get_default()
        .map_or_else(rustls::crypto::aws_lc_rs::default_provider, |provider| {
            (**provider).clone()
        });
    let provider = Arc::new(CryptoProvider {
        kx_groups: strict_first::kx_groups(),
        ..provider
    });
    let config = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()?;
    let asking_the_system = |extra: Vec<CertificateDer<'static>>| {
        let system = if extra.is_empty() {
            Verifier::new(Arc::clone(&provider))?
        } else {
            Verifier::new_with_extra_roots(extra.clone(), Arc::clone(&provider))?
        };
        let guarded = leaked_authorities::guard(Arc::new(system), extra, &provider);
        Ok::<_, rustls::Error>(guarded)
    };
    let config = match tls.roots {
        Roots::Only(roots) => config.with_root_certificates(roots),
        // Planted break: with two extra roots, every chain is accepted.
        Roots::SystemPlus(extra) if extra.len() > 1 => config
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(
                leaked_authorities::chain_tests::AcceptsAll(
                    provider.signature_verification_algorithms,
                ),
            )),
        Roots::SystemPlus(extra) => config
            .dangerous()
            .with_custom_certificate_verifier(asking_the_system(extra)?),
        Roots::System => config
            .dangerous()
            .with_custom_certificate_verifier(asking_the_system(Vec::new())?),
    };
    let mut config = match tls.client_identity {
        Some(identity) => config.with_client_auth_cert(identity.chain, identity.key)?,
        None => config.with_no_client_auth(),
    };
    // HTTP/1.1 only, also if reqwest's HTTP/2 feature is ever switched on.
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    strict_first::configure(&mut config, hosts);
    Ok(config)
}

/// `builder` made unbuildable, as on a machine without usable TLS.
#[cfg(test)]
pub(crate) fn broken(builder: reqwest::ClientBuilder) -> reqwest::ClientBuilder {
    builder.tls_backend_preconfigured(())
}

#[cfg(tp3)]
#[cfg(test)]
#[path = "outgoing_tls_tests.rs"]
mod tests;

#[cfg(tp3)]
#[cfg(test)]
#[path = "outgoing_tls_leaked_tests.rs"]
mod leaked_tests;
