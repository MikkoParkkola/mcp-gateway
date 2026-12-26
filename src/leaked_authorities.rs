// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Refuses servers vouched for by the eight eMudhra authorities whose private
//! keys are public, where the operating system decides whom to trust.
//!
//! The system's verifier answers first, and only a server it accepts is looked
//! at here: on macOS by [`by_rules`], on Windows by [`by_path`].
#![allow(
    dead_code,
    unused_variables,
    reason = "the checks are still to come; their tests are here first"
)]

use std::sync::Arc;

use rustls::client::danger::ServerCertVerifier;
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, UnixTime};

/// Why a server the operating system accepts is refused all the same.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum Refusal {
    /// One of the eight authorities, or its key, vouches for the server.
    #[error("leaked authority")]
    LeakedAuthority,
    /// No trusted root can be reached with the certificates at hand.
    #[error("no complete path")]
    NoCompletePath,
    /// Any other reason our own path check gives.
    #[error("own check: {0}")]
    OwnCheck(String),
}

/// The authorities [`by_rules`] looks for.
pub(crate) struct Leaked<'a> {
    /// Their common names.
    pub(crate) names: &'a [&'a str],
    /// Their public keys, each a whole DER `SubjectPublicKeyInfo`.
    pub(crate) keys: &'a [&'a [u8]],
}

/// The eight published ones.
pub(crate) const LEAKED: Leaked<'static> = Leaked {
    names: &[],
    keys: &[],
};

/// A root as Windows holds it.
pub(crate) struct StoreRoot {
    pub(crate) der: CertificateDer<'static>,
    /// What Windows allows it to vouch for, as dotted numbers; `None` for all.
    pub(crate) purposes: Option<Vec<String>>,
}

/// What a path may be built from, beside what the server sent.
pub(crate) struct Stores {
    /// Trusted: the ROOT store and the caller's own roots.
    pub(crate) roots: Vec<StoreRoot>,
    /// Never trusted, only a link on the way: the CA store.
    pub(crate) helpers: Vec<CertificateDer<'static>>,
}

/// macOS: looks for `leaked` in every certificate the server sent.
pub(crate) fn by_rules(
    server: &CertificateDer<'_>,
    sent: &[CertificateDer<'_>],
    leaked: &Leaked<'_>,
) -> Result<(), Refusal> {
    Ok(())
}

/// Windows: looks for a path of our own from `server` to a root in `stores`.
pub(crate) fn by_path(
    server: &CertificateDer<'_>,
    sent: &[CertificateDer<'_>],
    stores: &Stores,
    now: UnixTime,
    signatures: &WebPkiSupportedAlgorithms,
) -> Result<(), Refusal> {
    Ok(())
}

/// `system`, followed by this platform's check. `extra` are the roots the
/// caller gave `system` beside its own.
pub(crate) fn guard(
    system: Arc<dyn ServerCertVerifier>,
    extra: Vec<CertificateDer<'static>>,
    provider: &CryptoProvider,
) -> Arc<dyn ServerCertVerifier> {
    system
}

#[cfg(tp3)]
#[cfg(test)]
#[path = "leaked_authorities_chain_tests.rs"]
mod chain_tests;
