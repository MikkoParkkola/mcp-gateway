// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A client certificate's identity. A leaf module, so its private fields are
//! private to this file alone: an identity comes only from a parsed
//! certificate ([`CertIdentity::from_verified_peer`]).

use x509_parser::certificate::X509Certificate;
use x509_parser::prelude::FromDer;

use crate::gateway::PeerChainVerified;
use crate::gateway::auth::QuotaPrincipal;
use crate::{Error, Result};

/// Extracted identity fields from a verified client certificate.
///
/// All fields are optional because not every certificate uses every field.
/// The `display_name` is computed once for use in audit logs.
///
/// Built only from a TLS peer chain rustls verified, and read through its
/// accessors:
///
/// ```
/// use mcp_gateway::mtls::CertIdentity;
///
/// fn name(identity: &CertIdentity) -> Option<&str> {
///     identity.common_name()
/// }
/// ```
///
/// Code outside this module cannot build one by a struct literal:
///
/// ```compile_fail,E0451
/// use mcp_gateway::mtls::CertIdentity;
///
/// fn mint() -> CertIdentity {
///     CertIdentity {
///         common_name: None,
///         organizational_unit: None,
///         san_uris: Vec::new(),
///         san_dns_names: Vec::new(),
///         display_name: String::new(),
///         quota_principal: None,
///     }
/// }
/// ```
///
/// or by copying another with one field changed:
///
/// ```compile_fail,E0451
/// use mcp_gateway::mtls::CertIdentity;
///
/// fn relabel(other: CertIdentity) -> CertIdentity {
///     CertIdentity {
///         common_name: None,
///         ..other
///     }
/// }
/// ```
///
/// and cannot change one after it was built:
///
/// ```compile_fail,E0616
/// use mcp_gateway::mtls::CertIdentity;
///
/// fn rename(identity: &mut CertIdentity) {
///     identity.common_name = None;
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertIdentity {
    /// Certificate Common Name (CN).
    common_name: Option<String>,

    /// First Organisational Unit (OU) in the subject.
    organizational_unit: Option<String>,

    /// Subject Alternative Name — URI entries (e.g. SPIFFE IDs).
    san_uris: Vec<String>,

    /// Subject Alternative Name — DNS entries.
    san_dns_names: Vec<String>,

    /// Pre-computed human-readable label for logs/audit events.
    display_name: String,

    /// Nonce-quota bucket, derived from the whole certificate DER.
    ///
    /// `None` on any identity built by hand — a fixture cannot mint quota.
    /// Set only by parsing a verified certificate, so two certificates sharing a
    /// CN or display name stay separate and one certificate presented on many
    /// connections shares one bucket.
    quota_principal: Option<QuotaPrincipal>,
}

impl CertIdentity {
    /// Certificate Common Name (CN).
    #[must_use]
    pub fn common_name(&self) -> Option<&str> {
        self.common_name.as_deref()
    }

    /// First Organisational Unit (OU) in the subject.
    #[must_use]
    pub fn organizational_unit(&self) -> Option<&str> {
        self.organizational_unit.as_deref()
    }

    /// Subject Alternative Name URI entries (e.g. SPIFFE IDs).
    #[must_use]
    pub fn san_uris(&self) -> &[String] {
        &self.san_uris
    }

    /// Subject Alternative Name DNS entries.
    #[must_use]
    pub fn san_dns_names(&self) -> &[String] {
        &self.san_dns_names
    }

    /// Human-readable label for logs and audit events.
    #[must_use]
    pub fn display_name(&self) -> &str {
        &self.display_name
    }

    /// Nonce-quota bucket, derived from the whole certificate DER.
    #[must_use]
    pub fn quota_principal(&self) -> Option<&QuotaPrincipal> {
        self.quota_principal.as_ref()
    }

    /// The subject this certificate names, verbatim: its first SAN URI that is
    /// not empty or only whitespace, else its CN if that is not. `None` when it
    /// has neither: such a certificate names nobody, and its display name is a
    /// placeholder every such certificate shares, so it is never an identity.
    pub(crate) fn subject_id(&self) -> Option<&str> {
        self.san_uris
            .iter()
            .map(String::as_str)
            .chain(self.common_name.as_deref())
            .find(|value| !value.trim().is_empty())
    }

    /// The identity of a client certificate chain rustls verified: its leaf,
    /// parsed. Production's only way to a `CertIdentity`, and it needs the
    /// token only the TLS acceptor can make (`gateway::server::support`), so
    /// no other code can turn bytes into an identity and choose its own
    /// [`QuotaPrincipal`] bucket.
    ///
    /// `Ok(None)` for a certificate that parses but names no one: no SAN URI
    /// and no CN, or only empty or whitespace-only ones (see
    /// [`Self::subject_id`]). That is no identity, distinct from a parse
    /// error, and its caller refuses it as such.
    ///
    /// # Errors
    ///
    /// Returns `Error::Config` if the chain holds no certificate, or its leaf
    /// cannot be parsed or has a malformed subject DN.
    pub(crate) fn from_verified_peer(peer: &PeerChainVerified<'_>) -> Result<Option<Self>> {
        let leaf = peer
            .chain()
            .first()
            .ok_or_else(|| Error::Config("verified peer chain holds no certificate".into()))?;
        let identity = Self::parse(leaf.as_ref())?;
        Ok(identity.subject_id().is_some().then_some(identity))
    }

    /// [`Self::from_verified_peer`]'s parse, for tests holding raw bytes.
    ///
    /// # Errors
    ///
    /// As [`Self::from_verified_peer`].
    #[cfg(test)]
    pub(crate) fn from_der(der: &[u8]) -> Result<Option<Self>> {
        let identity = Self::parse(der)?;
        Ok(identity.subject_id().is_some().then_some(identity))
    }

    /// [`Self::parse`] for a test that needs the identity of a certificate
    /// naming no one, to prove what downstream code does with one.
    #[cfg(test)]
    pub(crate) fn parse_for_test(der: &[u8]) -> Result<Self> {
        Self::parse(der)
    }

    /// The identity fields of `der`, whether or not they name anyone.
    fn parse(der: &[u8]) -> Result<Self> {
        let (_, cert) = X509Certificate::from_der(der)
            .map_err(|e| Error::Config(format!("Failed to parse client certificate: {e}")))?;

        let common_name = super::extract_cn(&cert);
        let organizational_unit = super::extract_ou(&cert);
        let (san_uris, san_dns_names) = super::extract_sans(&cert);

        let display_name = super::build_display_name(common_name.as_ref(), &san_uris);

        Ok(Self {
            common_name,
            organizational_unit,
            san_uris,
            san_dns_names,
            display_name,
            quota_principal: Some(QuotaPrincipal::client_certificate(der)),
        })
    }
}

// Every build, the production library included, checks that the one
// production constructor takes the verified-chain token and nothing else: a
// signature taking raw bytes or a bare chain, under any cfg, fails here.
const _: fn(&PeerChainVerified<'_>) -> Result<Option<CertIdentity>> =
    CertIdentity::from_verified_peer;

/// The fields of a hand-built test identity, all defaulting to empty. Test
/// code only: production builds a [`CertIdentity`] through
/// [`CertIdentity::from_verified_peer`] alone.
#[cfg(test)]
#[derive(Debug, Default)]
pub(crate) struct CertFields {
    pub(crate) common_name: Option<String>,
    pub(crate) organizational_unit: Option<String>,
    pub(crate) san_uris: Vec<String>,
    pub(crate) san_dns_names: Vec<String>,
    pub(crate) display_name: String,
    pub(crate) quota_principal: Option<QuotaPrincipal>,
}

#[cfg(test)]
impl CertIdentity {
    /// A test's fixed identity, unchecked: a test may build one naming no
    /// one, to prove what downstream code does with it.
    pub(crate) fn for_test(fields: CertFields) -> Self {
        let CertFields {
            common_name,
            organizational_unit,
            san_uris,
            san_dns_names,
            display_name,
            quota_principal,
        } = fields;
        Self {
            common_name,
            organizational_unit,
            san_uris,
            san_dns_names,
            display_name,
            quota_principal,
        }
    }
}
