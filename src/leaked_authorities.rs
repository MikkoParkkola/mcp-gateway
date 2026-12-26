// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Refuses servers vouched for by the eight eMudhra authorities whose private
//! keys are public, where the operating system decides whom to trust.
//!
//! The system's verifier answers first, and only a server it accepts is looked
//! at here: on macOS by [`by_rules`], on Windows by [`by_path`].
//!
//! macOS links certificates by name, so a forged server certificate has to
//! name one of the eight. Windows also links by key identifier and downloads
//! what a server leaves out, so there the names prove nothing and a complete
//! path has to be found without its help. Elsewhere the system's verifier is
//! webpki, which refuses the eight keys itself.
#![allow(
    dead_code,
    reason = "each system runs one check or none, and every system tests both"
)]

use std::sync::Arc;

use icu_normalizer::ComposingNormalizerBorrowed;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::verify_server_cert_signed_by_trust_anchor;
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, ServerName, SignatureVerificationAlgorithm, UnixTime};
use rustls::server::ParsedCertificate;
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, OtherError, RootCertStore,
    SignatureScheme,
};
use x509_parser::asn1_rs::{Any, Tag};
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
        "Windows accepts the server's certificate, but the server did not send every certificate \
         between its own and a trusted root; it must send its intermediate certificates too"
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

/// The authorities [`by_rules`] looks for.
pub(crate) struct Leaked<'a> {
    /// Their common names.
    pub(crate) names: &'a [&'a str],
    /// Their public keys, each a whole DER `SubjectPublicKeyInfo`.
    pub(crate) keys: &'a [&'a [u8]],
}

/// The eight published ones; the keys are in the order of the names.
pub(crate) const LEAKED: Leaked<'static> = Leaked {
    names: &[
        "EM DV TLS CA - G3B",
        "EM OV TLS CA - G3B",
        "EM EV TLS CA - G3B",
        "EM DV TLS CA - G3C",
        "EM OV TLS CA - G3C",
        "EM EV TLS CA - G3C",
        "EM OV CS CA - G3B",
        "EM OV CS CA - G3C",
    ],
    keys: &[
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
    ],
};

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
    let Ok((_, own)) = X509Certificate::from_der(server) else {
        return Err(Refusal::OwnCheck("it cannot be read".to_owned()));
    };
    let unreadable_issuer = common_names(&own).any(|name| name.is_none());
    let methods = rustls::crypto::aws_lc_rs::default_provider()
        .signature_verification_algorithms
        .all;
    let names: Vec<_> = leaked.names.iter().map(|name| folded(name)).collect();
    let vouched = |certificate: &X509Certificate<'_>| {
        common_names(certificate)
            .flatten()
            .any(|name| names.contains(&folded(&name)))
            || leaked.keys.iter().any(|key| {
                certificate.public_key().raw == *key || signed_by(certificate, key, methods)
            })
    };
    // One the system could not read either played no part in its answer.
    let others = sent
        .iter()
        .filter_map(|der| X509Certificate::from_der(der).ok())
        .any(|(_, certificate)| vouched(&certificate));
    if others || vouched(&own) {
        return Err(Refusal::LeakedAuthority);
    }
    if unreadable_issuer {
        let why = "the name of its issuer cannot be read";
        return Err(Refusal::OwnCheck(why.to_owned()));
    }
    Ok(())
}

/// The issuer's common names; `None` for one that does not decode.
fn common_names(certificate: &X509Certificate<'_>) -> impl Iterator<Item = Option<String>> {
    certificate
        .issuer()
        .iter_common_name()
        .map(|name| decoded(name.attr_value()))
}

/// A name's text in any string type a certificate may use.
fn decoded(value: &Any<'_>) -> Option<String> {
    let bytes = value.data;
    match value.tag() {
        Tag::Utf8String
        | Tag::PrintableString
        | Tag::Ia5String
        | Tag::NumericString
        | Tag::VisibleString => std::str::from_utf8(bytes).ok().map(str::to_owned),
        Tag::T61String => Some(bytes.iter().copied().map(char::from).collect()),
        Tag::BmpString => {
            let (units, []) = bytes.as_chunks::<2>() else {
                return None;
            };
            char::decode_utf16(units.iter().copied().map(u16::from_be_bytes))
                .collect::<Result<_, _>>()
                .ok()
        }
        Tag::UniversalString => {
            let (units, []) = bytes.as_chunks::<4>() else {
                return None;
            };
            let units = units.iter().copied().map(u32::from_be_bytes);
            units.map(char::from_u32).collect()
        }
        _ => None,
    }
}

/// `name` without anything a system may overlook when it compares names: case,
/// width, spaces, dashes and invisible characters.
fn folded(name: &str) -> String {
    ComposingNormalizerBorrowed::new_nfkc()
        .normalize(name)
        .chars()
        .flat_map(char::to_lowercase)
        .filter(char::is_ascii_alphanumeric)
        .collect()
}

/// Whether `key` signed `certificate`, by a method the library knows. For any
/// other method the names and the certificate's own key decide.
fn signed_by(
    certificate: &X509Certificate<'_>,
    key: &[u8],
    methods: &[&dyn SignatureVerificationAlgorithm],
) -> bool {
    let Some((kind, point)) = key_parts(key) else {
        return false;
    };
    let used = certificate.signature_algorithm.algorithm.as_bytes();
    methods
        .iter()
        // A method's identifier starts with its number, behind two bytes of tag and length.
        .filter(|method| {
            let id = method.signature_alg_id();
            *method.public_key_alg_id() == *kind
                && id.get(2..).is_some_and(|number| number.starts_with(used))
        })
        .any(|method| {
            let signed = certificate.tbs_certificate.as_ref();
            method
                .verify_signature(point, signed, &certificate.signature_value.data)
                .is_ok()
        })
}

/// The kind of a `SubjectPublicKeyInfo` and the key itself.
fn key_parts(key: &[u8]) -> Option<(&[u8], &[u8])> {
    let (_, whole) = Any::from_der(key).ok()?;
    let (rest, kind) = Any::from_der(whole.data).ok()?;
    let (_, bits) = Any::from_der(rest).ok()?;
    // The first byte counts the unused bits: none in a key.
    Some((kind.data, bits.data.strip_prefix(&[0])?))
}

/// Windows: looks for a path of our own from `server` to a root in `stores`.
pub(crate) fn by_path(
    server: &CertificateDer<'_>,
    sent: &[CertificateDer<'_>],
    stores: &Stores,
    now: UnixTime,
    signatures: &WebPkiSupportedAlgorithms,
) -> Result<(), Refusal> {
    // Installed as a root itself, as a self-signed certificate is: no path to find.
    // webpki does not get to see it, so its key is compared here.
    if stores.roots.iter().any(|root| root.der == *server) {
        let leaked = X509Certificate::from_der(server)
            .is_ok_and(|(_, own)| LEAKED.keys.contains(&own.public_key().raw));
        return if leaked {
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

/// Whether `root` is valid now and Windows lets it vouch for servers. webpki
/// checks neither for a root.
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

/// Both Windows stores as they are now, and the caller's `extra` roots.
#[cfg(windows)]
fn installed(extra: &[CertificateDer<'static>]) -> Result<Stores, Refusal> {
    use schannel::cert_context::ValidUses;
    use schannel::cert_store::CertStore;

    let open = |store: &str| {
        CertStore::open_current_user(store).map_err(|error| {
            Refusal::OwnCheck(format!(
                "the Windows certificate store {store} cannot be opened ({error})"
            ))
        })
    };
    let mut roots: Vec<_> = extra
        .iter()
        .map(|der| StoreRoot {
            der: der.clone(),
            purposes: None,
        })
        .collect();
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
    let helpers = open("CA")?
        .certs()
        .map(|helper| helper.to_der().to_vec().into())
        .collect();
    Ok(Stores { roots, helpers })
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
        by_path(
            server,
            sent,
            &installed(&self.extra)?,
            now,
            &self.signatures,
        )?;
        #[cfg(not(windows))]
        by_rules(server, sent, &LEAKED)?;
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
mod chain_tests;
