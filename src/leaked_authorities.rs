// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Refuses servers vouched for by the eight eMudhra authorities whose private
//! keys are public, where the operating system decides whom to trust.
//!
//! The system's verifier answers first, and only a server it accepts is looked
//! at here, by [`by_path`].
//!
//! The system does not say which path it took, and it may have used certificates
//! the server did not send. What was sent need not show who vouches for the
//! server, so a complete path has to be found here, without the system's help.
//! Elsewhere the system's verifier is webpki, which refuses the eight keys itself.
#![allow(
    dead_code,
    reason = "each system runs one check or none, and every system tests both"
)]

use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::verify_server_cert_signed_by_trust_anchor;
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::ParsedCertificate;
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, OtherError, RootCertStore,
    SignatureScheme,
};
use x509_parser::prelude::{FromDer as _, X509Certificate};

/// Why a server the operating system accepts is refused all the same.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum Refusal {
    /// One of the eight authorities, or its key, vouches for the server.
    #[error(
        "the server's certificate comes from an eMudhra authority whose private key is public, \
         so anyone could have made it; the server needs a certificate from another authority"
    )]
    LeakedAuthority,
    /// No trusted root can be reached with the certificates at hand.
    // It must not suggest installing anything: under attack, that would be the attacker's.
    #[error(
        "the system accepts the server's certificate, but the gateway could not build a trusted \
         path to it; check that the server sends its intermediate certificates too"
    )]
    NoCompletePath,
    /// Any other reason our own check gives.
    #[error(
        "the system accepts the server's certificate, but the gateway's own check does not: {0}"
    )]
    OwnCheck(String),
}

impl From<Refusal> for rustls::Error {
    fn from(refusal: Refusal) -> Self {
        CertificateError::Other(OtherError(Arc::new(refusal))).into()
    }
}

/// The eight public keys, each a whole DER `SubjectPublicKeyInfo`: the DV, OV
/// and EV TLS authorities of G3B, those of G3C, then the two for signing code.
pub(crate) const LEAKED_KEYS: &[&[u8]] = &[
    &p384(
        b"04e79ed9c04a9773c4735e51111da85ac2bd5e64ab374b80e12cbc2038ec1e4f0e\
              3b812fc9859e1e67afb04e2f8bc97f7485ba65aa911ee8a4e45b62d5cc03d56b\
              e678b3c38cb4dc937ca2460e238453c892935d29d44f91e15606b63ccedab468",
    ),
    &p384(
        b"0473897aa0eb3cfdca8b12402ffaf0abc4e1212baf8dee778ac9ee2d6db83fac28\
              0c5e05638ae7a2acd71c322a8e361cdeb9f69c4302b9dd8d73d1cc6caab2cc0a\
              ee4e216ce979dd518a4af4b626e5684cdd658037ed0c854e4cc12f4cf8646d0d",
    ),
    &p384(
        b"0425dba85a64d397da0b1052e9ea546e487befea9c9d9d68a0c5eadcfeef75a69b\
              b5d6fc01f42bfbca6eb40bcd64c0767e36ffd05d97a813c5aa0c6c9530e79cf5\
              f0866468f13806420aa5c851840b1e252540e790e4b654c3852ed64af1e8657d",
    ),
    &p384(
        b"043a7a7862c8c44d324ddd69033a6782c0efeefe4055e68a123fa0371ba3bd9194\
              514ee172a433e3630f02bd188037d9e5149f9b77db94a281df987b2fea888b74\
              bdfe8fda4c1099ee6ca19566fe3ef0e5f6b09a556ccc8ba50561df1b2a441d01",
    ),
    &p384(
        b"04138251cd52ac9298c1c8aad977321deb97e709bd0b4ca0aca55dc8ad51dcfc9d\
              1589a1597e3a5120e1efd631c63e1835cacae29869a62e1631e8a28181ab5661\
              6dc45d918abc09f3ab0e63cf792aa4dced7387be37bba569549f1c02b270ed67",
    ),
    &p384(
        b"042d56e829a6fb82c64a4697d960af951e9067ae91f926d34306da48a8aaeb7869\
              b6a67e6d27426e0442aa03b36e1988dff636514ee1cf07f5ba4b3ff2a06645ae\
              7d31d5866ad31aa3d246eb0b3177ee99cb7566c516ce74808a668f91f0c47fca",
    ),
    &p384(
        b"04aabb0fb0666acfcf01fad52bfcfd4c2bf2cb3c3497de73950e5819b61fe69509\
              8741c8c491439b34a0431caffe5bf9b4c1c8e8ae0001f9f4dc8ad82c59f3639e\
              96cd6c3d4db0cefec26c3d62517b37761372743f8e8add77b10064f2abe5e050",
    ),
    &p384(
        b"04b9f0e0634702a69ca6aadd443cfd62c41b9ba4b20924697d7974e7691a126fb9\
              6afb3e34c2fd3bc5f483061f265dc2a58436347323510436b28f04f386236306\
              7980e2503e02532d6546235a7165a259a1ef496f741b5fdee7787208e4b8faef",
    ),
];

/// What precedes the point in every P-384 `SubjectPublicKeyInfo`.
const P384: [u8; 23] = [
    0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b,
    0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00,
];

/// The `SubjectPublicKeyInfo` of the P-384 key with this point, in lower-case
/// hexadecimal.
const fn p384(point: &[u8; 194]) -> [u8; 120] {
    const fn digit(hex: u8) -> u8 {
        if hex <= b'9' {
            hex - b'0'
        } else {
            hex - b'a' + 10
        }
    }
    let mut key = [0; 120];
    let mut at = 0;
    while at < key.len() {
        key[at] = if at < P384.len() {
            P384[at]
        } else {
            let from = 2 * (at - P384.len());
            (digit(point[from]) << 4) | digit(point[from + 1])
        };
        at += 1;
    }
    key
}

/// A root as the system holds it.
pub(crate) struct StoreRoot {
    pub(crate) der: CertificateDer<'static>,
    /// What Windows allows it to vouch for, as dotted numbers; `None` for all.
    pub(crate) purposes: Option<Vec<String>>,
}

/// What a path may be built from, beside what the server sent.
pub(crate) struct Stores {
    /// Trusted: the system's roots and the caller's own.
    pub(crate) roots: Vec<StoreRoot>,
    /// Never trusted, only a link on the way: the Windows CA store.
    pub(crate) helpers: Vec<CertificateDer<'static>>,
}

/// Takes every `disallowed` certificate out of `stores`, and returns what is
/// left of `sent`: a path of our own may not use what the system distrusts.
pub(crate) fn drop_disallowed<'a>(
    disallowed: &[CertificateDer<'_>],
    stores: &mut Stores,
    sent: &[CertificateDer<'a>],
) -> Vec<CertificateDer<'a>> {
    let allowed = |der: &[u8]| !disallowed.iter().any(|known| known.as_ref() == der);
    stores.roots.retain(|root| allowed(&root.der));
    stores.helpers.retain(|helper| allowed(helper));
    sent.iter().filter(|der| allowed(der)).cloned().collect()
}

/// The caller's `extra` roots, which may vouch for anything.
fn given(extra: &[CertificateDer<'static>]) -> Vec<StoreRoot> {
    extra
        .iter()
        .map(|der| StoreRoot {
            der: der.clone(),
            purposes: None,
        })
        .collect()
}

/// Looks for a path of our own from `server` to a root in `stores`.
pub(crate) fn by_path(
    server: &CertificateDer<'_>,
    sent: &[CertificateDer<'_>],
    stores: &Stores,
    now: UnixTime,
    signatures: &WebPkiSupportedAlgorithms,
) -> Result<(), Refusal> {
    // Installed as a root itself, as a self-signed certificate is: no path to find.
    // webpki does not get to see it, so its key is compared here. Whether it is
    // valid now and may be a server is for the system's check, which came first.
    if stores.roots.iter().any(|root| root.der == *server) {
        let Ok((_, own)) = X509Certificate::from_der(server) else {
            return Err(Refusal::OwnCheck("it cannot be read".to_owned()));
        };
        return if LEAKED_KEYS.contains(&own.public_key().raw) {
            Err(Refusal::LeakedAuthority)
        } else {
            Ok(())
        };
    }
    let mut roots = RootCertStore::empty();
    roots.add_parsable_certificates(
        stores
            .roots
            .iter()
            .filter(|root| vouches_for_servers(root, now))
            .map(|root| CertificateDer::from(root.der.as_ref())),
    );
    let helpers: Vec<_> = sent.iter().chain(&stores.helpers).cloned().collect();
    ParsedCertificate::try_from(server)
        .and_then(|server| {
            verify_server_cert_signed_by_trust_anchor(
                &server,
                &roots,
                &helpers,
                now,
                signatures.all,
            )
        })
        .map_err(|error| match error {
            rustls::Error::InvalidCertificate(CertificateError::UnknownIssuer) => {
                Refusal::NoCompletePath
            }
            rustls::Error::InvalidCertificate(CertificateError::Other(OtherError(why))) => {
                match why.downcast_ref::<webpki::Error>() {
                    // webpki's list of distrusted keys is these eight.
                    Some(webpki::Error::CertDistrusted) => Refusal::LeakedAuthority,
                    _ => Refusal::OwnCheck(why.to_string()),
                }
            }
            other => Refusal::OwnCheck(other.to_string()),
        })
}

/// Whether `root` is valid now and its purposes include vouching for servers.
/// webpki checks neither for a root.
fn vouches_for_servers(root: &StoreRoot, now: UnixTime) -> bool {
    const SERVER_AUTHENTICATION: &str = "1.3.6.1.5.5.7.3.1";
    const ANY_PURPOSE: &str = "2.5.29.37.0";
    let allowed = root.purposes.as_ref().is_none_or(|purposes| {
        purposes
            .iter()
            .any(|purpose| purpose == SERVER_AUTHENTICATION || purpose == ANY_PURPOSE)
    });
    allowed
        && X509Certificate::from_der(&root.der).is_ok_and(|(_, certificate)| {
            let valid = certificate.validity();
            i64::try_from(now.as_secs()).is_ok_and(|now| {
                (valid.not_before.timestamp()..=valid.not_after.timestamp()).contains(&now)
            })
        })
}

/// The Windows stores as they are now with the caller's `extra` roots, and
/// `sent`, both without the certificates Windows holds as disallowed. The
/// user's stores opened here also show what the machine's hold:
/// <https://learn.microsoft.com/en-us/windows-hardware/drivers/install/local-machine-and-current-user-certificate-stores>
///
/// Known limit: only whole certificates in that store count. A trust list in it
/// holds hashes, which the library does not read; those are left to the
/// system's check, which came first.
#[cfg(windows)]
fn installed<'a>(
    sent: &[CertificateDer<'a>],
    extra: &[CertificateDer<'static>],
) -> Result<(Stores, Vec<CertificateDer<'a>>), Refusal> {
    use schannel::cert_context::ValidUses;
    use schannel::cert_store::CertStore;

    let open = |store: &str| {
        CertStore::open_current_user(store).map_err(|error| {
            Refusal::OwnCheck(format!(
                "the Windows certificate store {store} cannot be opened ({error})"
            ))
        })
    };
    let mut roots = given(extra);
    for root in open("ROOT")?.certs() {
        roots.push(StoreRoot {
            der: root.to_der().to_vec().into(),
            purposes: match root.valid_uses() {
                Ok(ValidUses::All) => None,
                Ok(ValidUses::Oids(purposes)) => Some(purposes),
                // Limits that cannot be read allow nothing.
                Err(_) => Some(Vec::new()),
            },
        });
    }
    let all = |store: &str| -> Result<Vec<CertificateDer<'static>>, Refusal> {
        let certificates = open(store)?;
        Ok(certificates
            .certs()
            .map(|certificate| certificate.to_der().to_vec().into())
            .collect())
    };
    let mut stores = Stores {
        roots,
        helpers: all("CA")?,
    };
    let sent = drop_disallowed(&all("Disallowed")?, &mut stores, sent);
    Ok((stores, sent))
}

/// The certificates one domain of the macOS trust settings lists, each with
/// whether that domain makes it a root; or why the domain cannot be read.
pub(crate) type Listed = Result<Vec<(CertificateDer<'static>, bool)>, String>;

/// macOS: the roots among what the three domains list. The first domain that
/// lists a certificate decides: the user's, the administrator's, the system's.
///
/// Without one of the first two the rest still counts. A user's "never trust"
/// lost that way is left to the system's check, which came first.
pub(crate) fn trusted(
    [user, administrator, system]: [Listed; 3],
) -> Result<Vec<CertificateDer<'static>>, Refusal> {
    let system = system.map_err(|error| {
        Refusal::OwnCheck(format!(
            "the trust settings of macOS cannot be read ({error})"
        ))
    })?;
    let or_nothing = |domain: &str, listed: Listed| {
        listed.unwrap_or_else(|error| {
            tracing::warn!(domain, %error, "going on without these macOS trust settings");
            Vec::new()
        })
    };
    let mut decided: Vec<(CertificateDer<'static>, bool)> = Vec::new();
    for (der, root) in or_nothing("user", user)
        .into_iter()
        .chain(or_nothing("administrator", administrator))
        .chain(system)
    {
        if !decided.iter().any(|(known, _)| *known == der) {
            decided.push((der, root));
        }
    }
    Ok(decided
        .into_iter()
        .filter_map(|(der, root)| root.then_some(der))
        .collect())
}

/// Whether a path from `server` could end at `root`: it is the server's own
/// certificate, or one of the `issuers` by its full name, byte for byte.
pub(crate) fn may_end_a_path(root: &[u8], server: &[u8], issuers: &[Vec<u8>]) -> bool {
    root == server
        || X509Certificate::from_der(root).is_ok_and(|(_, certificate)| {
            issuers
                .iter()
                .any(|issuer| issuer == certificate.subject().as_raw())
        })
}

/// The roots of macOS as they are now, and the caller's `extra` ones. A link
/// that is only stored in a keychain is not looked for.
#[cfg(target_os = "macos")]
fn installed(
    server: &CertificateDer<'_>,
    sent: &[CertificateDer<'_>],
    extra: &[CertificateDer<'static>],
) -> Result<Stores, Refusal> {
    use security_framework::trust_settings::Domain;

    // Each certificate's settings take a call of their own, so only those that
    // matter for this server are read.
    let issuers: Vec<_> = std::iter::once(server)
        .chain(sent)
        .filter_map(|der| X509Certificate::from_der(der).ok())
        .map(|(_, certificate)| certificate.issuer().as_raw().to_vec())
        .collect();
    let wanted = |der: &[u8]| may_end_a_path(der, server, &issuers);
    let domains = [Domain::User, Domain::Admin, Domain::System];
    let mut roots = trusted(domains.map(|domain| listed(domain, &wanted)))?;
    roots.extend_from_slice(extra);
    Ok(Stores {
        roots: given(&roots),
        helpers: Vec::new(),
    })
}

/// What `domain` lists, as far as it is `wanted`.
#[cfg(target_os = "macos")]
fn listed(
    domain: security_framework::trust_settings::Domain,
    wanted: &impl Fn(&[u8]) -> bool,
) -> Listed {
    use security_framework::trust_settings::{Domain, TrustSettings, TrustSettingsForCertificate};

    let settings = TrustSettings::new(domain);
    let mut certificates = settings
        .iter()
        .map_err(|error| error.to_string())?
        .peekable();
    if domain == Domain::System && certificates.peek().is_none() {
        return Err("they list no certificate".to_owned());
    }
    Ok(certificates
        .map(|certificate| (certificate.to_der(), certificate))
        .filter(|(der, _)| wanted(der))
        .map(|(der, certificate)| {
            // `None`: no setting decides for TLS, read as a root here.
            // Known limit: a root limited to mail or to another host still counts
            // here, as the library does not tell those apart.
            let root = matches!(
                settings.tls_trust_settings_for_certificate(&certificate),
                Ok(None
                    | Some(
                        TrustSettingsForCertificate::TrustRoot
                            | TrustSettingsForCertificate::TrustAsRoot
                    ))
            );
            (CertificateDer::from(der), root)
        })
        .collect())
}

/// `system`, followed by this platform's check. `extra` are the roots the
/// caller gave `system` beside its own.
pub(crate) fn guard(
    system: Arc<dyn ServerCertVerifier>,
    extra: Vec<CertificateDer<'static>>,
    provider: &CryptoProvider,
) -> Arc<dyn ServerCertVerifier> {
    if cfg!(any(windows, target_os = "macos")) {
        Arc::new(Guarded {
            system,
            extra,
            signatures: provider.signature_verification_algorithms,
        })
    } else {
        system
    }
}

/// The system's verifier and, once it accepts, this platform's check.
#[derive(Debug)]
struct Guarded {
    system: Arc<dyn ServerCertVerifier>,
    extra: Vec<CertificateDer<'static>>,
    signatures: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for Guarded {
    fn verify_server_cert(
        &self,
        server: &CertificateDer<'_>,
        sent: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let accepted = self
            .system
            .verify_server_cert(server, sent, name, ocsp, now)?;
        #[cfg(windows)]
        let (stores, allowed) = installed(sent, &self.extra)?;
        #[cfg(windows)]
        let sent = &allowed[..];
        #[cfg(target_os = "macos")]
        let stores = installed(server, sent, &self.extra)?;
        // Never reached: `guard` adds no check here.
        #[cfg(not(any(windows, target_os = "macos")))]
        let stores = Stores {
            roots: given(&self.extra),
            helpers: Vec::new(),
        };
        by_path(server, sent, &stores, now, &self.signatures)?;
        Ok(accepted)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.system
            .verify_tls12_signature(message, certificate, signature)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.system
            .verify_tls13_signature(message, certificate, signature)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.system.supported_verify_schemes()
    }

    fn requires_raw_public_keys(&self) -> bool {
        self.system.requires_raw_public_keys()
    }

    fn root_hint_subjects(&self) -> Option<&[DistinguishedName]> {
        self.system.root_hint_subjects()
    }
}

#[cfg(tp3)]
#[cfg(test)]
#[path = "leaked_authorities_chain_tests.rs"]
pub(crate) mod chain_tests;

#[cfg(tp3)]
#[cfg(test)]
#[path = "leaked_authorities_tests.rs"]
mod tests;
