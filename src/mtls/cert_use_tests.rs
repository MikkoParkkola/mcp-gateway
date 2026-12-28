// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A leaf certificate is good for the one side it was issued for. A leaf that
//! names no purpose, as older releases issued them, is still accepted.

use rustls::client::{WebPkiServerVerifier, danger::ServerCertVerifier as _};
use rustls::pki_types::{ServerName, UnixTime};
use rustls::{CertificateError, Error as TlsError};

use super::*;

const NAME: &str = "both.test";

fn ca() -> GeneratedCert {
    CertGenerator::init_ca(&CaParams {
        cn: "Use CA",
        validity_days: 2,
    })
    .expect("CA")
}

/// A leaf named [`NAME`]: only `cert_use` differs between two of them.
fn leaf(ca: &GeneratedCert, cert_use: CertUse) -> CertificateDer<'static> {
    let params = LeafCertParams {
        cert_use,
        cn: NAME,
        ou: None,
        san_dns: vec![NAME.to_owned()],
        san_uris: vec![],
        validity_days: 1,
    };
    let issued = CertGenerator::issue_leaf(&params, &ca.cert_pem, &ca.key_pem).expect("leaf");
    der(&issued.cert_pem)
}

fn der(pem: &str) -> CertificateDer<'static> {
    CertificateDer::from_pem_slice(pem.as_bytes()).expect("certificate PEM")
}

fn roots(ca: &GeneratedCert) -> rustls::RootCertStore {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(der(&ca.cert_pem)).expect("CA");
    roots
}

/// What a client trusting `ca` says to a listener presenting `cert`.
fn as_server(ca: &GeneratedCert, cert: &CertificateDer<'_>) -> std::result::Result<(), TlsError> {
    WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots(ca)),
        crate::test_tls::provider(None),
    )
    .build()
    .expect("server verifier")
    .verify_server_cert(
        cert,
        &[],
        &ServerName::try_from(NAME).expect("name"),
        &[],
        UnixTime::now(),
    )
    .map(drop)
}

/// What the listener `serve` builds says to a client presenting `cert`.
fn as_client(ca: &GeneratedCert, cert: &CertificateDer<'_>) -> std::result::Result<(), TlsError> {
    let config = MtlsConfig {
        require_client_cert: true,
        ..MtlsConfig::default()
    };
    build_client_verifier(&config, roots(ca))
        .expect("client verifier")
        .verify_client_cert(cert, &[], UnixTime::now())
        .map(drop)
}

fn assert_wrong_purpose(result: &std::result::Result<(), TlsError>) {
    assert!(
        matches!(
            result,
            Err(TlsError::InvalidCertificate(
                CertificateError::InvalidPurpose | CertificateError::InvalidPurposeContext { .. }
            ))
        ),
        "expected a wrong-purpose refusal, got {result:?}"
    );
}

#[test]
fn a_client_certificate_is_refused_as_a_server() {
    let ca = ca();
    as_server(&ca, &leaf(&ca, CertUse::Server)).expect("the server certificate is accepted");
    assert_wrong_purpose(&as_server(&ca, &leaf(&ca, CertUse::Client)));
}

#[test]
fn a_server_certificate_is_refused_as_a_client() {
    let ca = ca();
    as_client(&ca, &leaf(&ca, CertUse::Client)).expect("the client certificate is accepted");
    assert_wrong_purpose(&as_client(&ca, &leaf(&ca, CertUse::Server)));
}

#[test]
#[allow(clippy::disallowed_methods, reason = "test code: a throwaway leaf key")]
fn an_older_certificate_without_a_purpose_is_still_accepted() {
    let ca = ca();
    let ca_key = KeyPair::from_pem(&ca.key_pem).expect("CA key");
    let issuer = Issuer::from_ca_cert_pem(&ca.cert_pem, ca_key).expect("issuer");
    let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).expect("leaf key");
    let params = CertificateParams::new(vec![NAME.to_owned()]).expect("params");
    assert!(params.extended_key_usages.is_empty(), "names no purpose");
    let old = params.signed_by(&key, &issuer).expect("old leaf");

    as_client(&ca, old.der()).expect("accepted for client sign-in");
    as_server(&ca, old.der()).expect("accepted as a server");
}
