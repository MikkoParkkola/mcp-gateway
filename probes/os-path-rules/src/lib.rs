// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Which chain rules the operating system's own certificate check enforces.
//!
//! Every certificate and key is made here, per row, and thrown away. A row that
//! expects a refusal first has the same chain accepted without the broken rule,
//! so a refusal for an unrelated reason cannot pass for the wanted one.
#![cfg(all(test, any(target_os = "macos", windows)))]

use std::sync::Arc;
use std::time::Duration;

use rcgen::string::PrintableString;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, DnValue, ExtendedKeyUsagePurpose, IsCa, Issuer,
    KeyPair, KeyUsagePurpose, date_time_ymd,
};
use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls_platform_verifier::Verifier;

const HOST: &str = "probe.test";
/// 2026-11-15 00:00 UTC, inside every certificate's validity below.
const NOW: u64 = 1_794_700_800;

struct Authority {
    params: CertificateParams,
    key: KeyPair,
    der: CertificateDer<'static>,
}

fn base(name: impl Into<DnValue>) -> CertificateParams {
    let mut params = CertificateParams::default();
    params.not_before = date_time_ymd(2026, 11, 1);
    params.not_after = date_time_ymd(2027, 2, 1);
    params.distinguished_name = rcgen::DistinguishedName::new();
    params.distinguished_name.push(DnType::CommonName, name);
    params.use_authority_key_identifier_extension = true;
    params
}

fn authority_params(name: &str, limit: Option<u8>) -> CertificateParams {
    let mut params = base(name);
    params.is_ca = IsCa::Ca(limit.map_or(
        BasicConstraints::Unconstrained,
        BasicConstraints::Constrained,
    ));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params
}

fn root(name: &str) -> Authority {
    let params = authority_params(name, None);
    let key = KeyPair::generate().expect("key");
    let der = params.self_signed(&key).expect("root").der().clone();
    Authority { params, key, der }
}

impl Authority {
    fn sub(&self, name: &str, limit: Option<u8>) -> Authority {
        let params = authority_params(name, limit);
        let key = KeyPair::generate().expect("key");
        let issuer = Issuer::from_params(&self.params, &self.key);
        let der = params.signed_by(&key, &issuer).expect("sub").der().clone();
        Authority { params, key, der }
    }

    /// A server certificate signed with this authority's key that names
    /// `issuer` (by default the authority itself) as its issuer.
    fn server(&self, issuer: Option<DnValue>) -> CertificateDer<'static> {
        let mut params = base(HOST);
        params.subject_alt_names = CertificateParams::new(vec![HOST.to_string()])
            .expect("host name")
            .subject_alt_names;
        params.is_ca = IsCa::ExplicitNoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let mut named = self.params.clone();
        if let Some(name) = issuer {
            named.distinguished_name = rcgen::DistinguishedName::new();
            named.distinguished_name.push(DnType::CommonName, name);
        }
        let key = KeyPair::generate().expect("key");
        let issuer = Issuer::from_params(&named, &self.key);
        params.signed_by(&key, &issuer).expect("server").der().clone()
    }
}

/// The system's verdict; `sent` is the server certificate, then the rest.
fn verdict(row: &str, trusted: &Authority, sent: &[CertificateDer<'static>]) -> bool {
    let verifier = Verifier::new_with_extra_roots(
        [trusted.der.clone()],
        Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
    )
    .expect("verifier");
    let answer = verifier.verify_server_cert(
        &sent[0],
        &sent[1..],
        &ServerName::try_from(HOST).expect("server name"),
        &[],
        UnixTime::since_unix_epoch(Duration::from_secs(NOW)),
    );
    match answer {
        Ok(_) => println!("VERDICT {row}: accepted"),
        Err(ref error) => println!("VERDICT {row}: refused: {error:?}"),
    }
    answer.is_ok()
}

#[test]
fn a_limit_of_zero_allows_a_server_certificate() {
    let root = root("Row A Root");
    let ca = root.sub("Row A Issuing", Some(0));
    assert!(verdict("control", &root, &[ca.server(None), ca.der.clone()]));
}

#[test]
fn a_limit_of_zero_refuses_a_further_authority_of_another_name() {
    let chain = |tag: &str, limit| {
        let root = root(&format!("Row B Root {tag}"));
        let ca = root.sub(&format!("Row B Issuing {tag}"), limit);
        let below = ca.sub(&format!("Row B Below {tag}"), None);
        let sent = [below.server(None), below.der.clone(), ca.der.clone()];
        verdict(&format!("other name below, {tag}"), &root, &sent)
    };
    assert!(chain("without limit", None), "control");
    assert!(!chain("limit 0", Some(0)), "path length is not enforced");
}

#[test]
fn a_same_name_authority_does_not_shake_off_the_limit() {
    let chain = |tag: &str, limit| {
        let root = root(&format!("Row C Root {tag}"));
        let ca = root.sub(&format!("Row C Issuing {tag}"), limit);
        let same = ca.sub(&format!("Row C Issuing {tag}"), None);
        let below = same.sub(&format!("Row C Below {tag}"), None);
        let sent = [
            below.server(None),
            below.der.clone(),
            same.der.clone(),
            ca.der.clone(),
        ];
        verdict(&format!("same name, then other name, {tag}"), &root, &sent)
    };
    assert!(chain("without limit", None), "control");
    assert!(!chain("limit 0", Some(0)), "the limit was shaken off");
}

#[test]
fn an_issuer_name_that_is_not_the_signers_is_refused() {
    let root = root("Row D Root");
    let ca = root.sub("Row D Issuing", Some(0));
    assert!(verdict("names chain", &root, &[ca.server(None), ca.der.clone()]));
    let renamed = ca.server(Some(DnValue::from("Row D Unrelated".to_string())));
    assert!(
        !verdict("names do not chain", &root, &[renamed, ca.der.clone()]),
        "name chaining is not enforced"
    );
}

/// Either answer is safe here; the log carries them for the name comparison.
#[test]
fn recorded_same_name_and_near_miss_names() {
    let anchor = root("Row E Root");
    let ca = anchor.sub("Row E Issuing", Some(0));
    let same = ca.sub("Row E Issuing", None);
    let sent = [same.server(None), same.der.clone(), ca.der.clone()];
    verdict("RECORD same name below limit 0", &anchor, &sent);

    let printable = PrintableString::try_from("Row E Issuing").expect("printable");
    let near: [(&str, DnValue); 6] = [
        ("other case", "ROW e issuing".to_string().into()),
        ("double space", "Row  E Issuing".to_string().into()),
        ("outer spaces", " Row E Issuing ".to_string().into()),
        ("no-break space", "Row\u{a0}E Issuing".to_string().into()),
        ("full-width letter", "Row \u{ff25} Issuing".to_string().into()),
        ("other string type", DnValue::PrintableString(printable)),
    ];
    for (tag, name) in near {
        let sent = [ca.server(Some(name)), ca.der.clone()];
        verdict(&format!("RECORD issuer with {tag}"), &anchor, &sent);
    }
}
