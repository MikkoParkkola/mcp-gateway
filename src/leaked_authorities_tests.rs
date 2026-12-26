// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The path search on certificates made here: an authority under a trusted
//! root, and a server that authority's key signed.
#![allow(
    clippy::disallowed_methods,
    reason = "test code: throwaway keys, never shipped"
)]

use std::time::Duration;

use rcgen::{
    BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, SubjectPublicKeyInfo,
};

use super::*;

type Der = CertificateDer<'static>;

fn authority(name: &str) -> CertificateParams {
    let mut params = CertificateParams::new(Vec::new()).expect("an authority");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.distinguished_name.push(DnType::CommonName, name);
    params
}

struct Made {
    root: Der,
    /// The authority, vouched for by the root.
    clean: Der,
    /// The same name under the same root, with a leaked key.
    leaked: Der,
    server: Der,
}

/// `issuer` is the name the server gives for whoever signed it. The key that
/// signs is the authority's in every case.
fn made(issuer: &str) -> Made {
    let [root_key, key, server_key] = [(); 3].map(|()| KeyPair::generate().expect("a key"));
    let root = authority("root");
    let above = Issuer::from_params(&root, &root_key);
    let middle = authority("authority");
    let leaked = SubjectPublicKeyInfo::from_der(LEAKED_KEYS[0]).expect("a public key");
    let named = authority(issuer);
    let server = CertificateParams::new(vec!["localhost".to_owned()])
        .expect("a server")
        .signed_by(&server_key, &Issuer::from_params(&named, &key));
    Made {
        root: root.self_signed(&root_key).expect("a root").der().clone(),
        clean: middle.signed_by(&key, &above).expect("clean").der().clone(),
        leaked: middle
            .signed_by(&leaked, &above)
            .expect("leaked")
            .der()
            .clone(),
        server: server.expect("a server").der().clone(),
    }
}

fn answer(made: &Made, sent: &[Der]) -> Result<(), Refusal> {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let stores = Stores {
        roots: given(std::slice::from_ref(&made.root)),
        helpers: Vec::new(),
    };
    // 2026-11-15 00:00 UTC.
    let now = UnixTime::since_unix_epoch(Duration::from_secs(1_794_700_800));
    let signatures = provider.signature_verification_algorithms;
    by_path(&made.server, sent, &stores, now, &signatures)
}

#[test]
fn a_server_that_names_an_unrelated_issuer_has_no_path_without_its_signer() {
    let made = made("unrelated");
    assert_eq!(answer(&made, &[]), Err(Refusal::NoCompletePath));
}

/// The signature would fit. The name does not, and a path follows names.
#[test]
fn a_server_that_names_an_unrelated_issuer_has_no_path_beside_its_signer() {
    let other = made("unrelated");
    let sent = [other.clean.clone()];
    assert_eq!(answer(&other, &sent), Err(Refusal::NoCompletePath));

    let right = made("authority");
    let sent = [right.clean.clone()];
    assert_eq!(answer(&right, &sent), Ok(()), "the right name");
}

/// A leaked key beside the path is no reason to refuse, in whichever order the
/// two came. Alone it is one.
#[test]
fn an_authority_sent_clean_and_leaked_is_accepted_through_the_clean_one() {
    let made = made("authority");
    let (clean, leaked) = (made.clean.clone(), made.leaked.clone());
    for sent in [[clean.clone(), leaked.clone()], [leaked.clone(), clean]] {
        assert_eq!(answer(&made, &sent), Ok(()));
    }
    assert_eq!(answer(&made, &[leaked]), Err(Refusal::LeakedAuthority));
}
