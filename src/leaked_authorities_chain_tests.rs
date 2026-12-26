// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Real servers' chains from the leaked eMudhra authorities, against each
//! check. The files and their source: `tests/fixtures/emudhra/SOURCE.md`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rustls::RootCertStore;
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::ServerName;
use rustls::pki_types::pem::PemObject as _;
use x509_parser::prelude::{FromDer as _, X509Certificate};

use super::*;

type Der = CertificateDer<'static>;

/// 2026-11-15 00:00 UTC: every published server certificate is valid then.
const NOW: UnixTime = UnixTime::since_unix_epoch(Duration::from_secs(1_794_700_800));

fn folder() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/emudhra")
}

fn certificates(file: &Path) -> Vec<Der> {
    let pem = std::fs::read(file).expect("a fixture file");
    CertificateDer::pem_slice_iter(&pem)
        .collect::<Result<_, _>>()
        .expect("PEM certificates")
}

/// Host name to what that server sent, its own certificate first.
fn chains() -> BTreeMap<String, Vec<Der>> {
    let chains: BTreeMap<_, _> = std::fs::read_dir(folder().join("chains"))
        .expect("the chains")
        .map(|entry| {
            let file = entry.expect("a file").path();
            let host = file.file_stem().expect("a name").to_string_lossy();
            (host.into_owned(), certificates(&file))
        })
        .collect();
    assert_eq!(chains.len(), 16, "published chains");
    chains
}

/// The two chains in which a leaked key signed a fresh key of the same name.
fn rollovers() -> Vec<Vec<Der>> {
    let found: Vec<_> = chains()
        .into_iter()
        .filter(|(host, _)| host.contains("rollover"))
        .map(|(_, chain)| chain)
        .collect();
    assert_eq!(found.len(), 2, "published rollover chains");
    found
}

fn stores(helpers: Vec<Der>) -> Stores {
    let roots = certificates(&folder().join("roots.pem"));
    assert_eq!(roots.len(), 2, "published roots");
    Stores {
        roots: roots
            .into_iter()
            .map(|der| StoreRoot {
                der,
                purposes: None,
            })
            .collect(),
        helpers,
    }
}

fn path(server: &Der, sent: &[Der], helpers: Vec<Der>) -> Result<(), Refusal> {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let signatures = provider.signature_verification_algorithms;
    by_path(server, sent, &stores(helpers), NOW, &signatures)
}

/// Refused for the key itself. A missing root or an expired certificate would
/// also refuse a chain, and prove nothing.
fn assert_distrusted(answer: Result<(), Refusal>, case: &str) {
    assert_eq!(answer, Err(Refusal::LeakedAuthority), "{case}");
}

#[test]
fn the_rules_refuse_every_published_chain() {
    for (host, chain) in chains() {
        assert_eq!(
            by_rules(&chain[0], &chain[1..], &LEAKED),
            Err(Refusal::LeakedAuthority),
            "{host}"
        );
        assert_eq!(
            by_rules(&chain[0], &[], &LEAKED),
            Err(Refusal::LeakedAuthority),
            "{host}, nothing sent beside its own certificate"
        );
    }
}

/// The certificate with the fresh key is the one a server can leave out.
#[test]
fn the_rules_refuse_a_rollover_without_its_fresh_authority() {
    for mut chain in rollovers() {
        chain.remove(1);
        assert_eq!(
            by_rules(&chain[0], &chain[1..], &LEAKED),
            Err(Refusal::LeakedAuthority)
        );
    }
}

/// eMudhra's own roots are not leaked, so neither check may refuse them.
#[test]
fn the_roots_above_the_leaked_authorities_pass() {
    let mut above = certificates(&folder().join("roots.pem"));
    for root in &above {
        assert_eq!(path(root, &[], Vec::new()), Ok(()));
    }
    above.extend(certificates(&folder().join("issuing-roots.pem")));
    for root in &above {
        assert_eq!(by_rules(root, &[], &LEAKED), Ok(()));
    }
}

#[test]
fn the_path_check_refuses_every_published_chain() {
    for (host, chain) in chains() {
        assert_distrusted(path(&chain[0], &chain[1..], Vec::new()), &host);
        let held = chain[1..].to_vec();
        let case = format!("{host}, its authorities only in the store");
        assert_distrusted(path(&chain[0], &[], held), &case);
    }
}

#[test]
fn the_path_check_refuses_a_rollover_with_certificates_left_out() {
    for mut chain in rollovers() {
        chain.remove(1);
        // The leaked authority has the same name, and its key gives it away.
        assert_distrusted(
            path(&chain[0], &chain[1..], Vec::new()),
            "without the fresh authority",
        );
        chain.remove(1);
        assert_eq!(
            path(&chain[0], &chain[1..], Vec::new()),
            Err(Refusal::NoCompletePath),
            "without either"
        );
    }
}

/// An installed root is accepted when a server shows that very certificate.
/// Not so for a leaked authority, even if someone installed it.
#[test]
fn an_installed_leaked_authority_is_refused_as_a_server() {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let direct = chains()
        .into_iter()
        .filter(|(host, _)| !host.contains("rollover"));
    let mut tried = 0;
    for (host, chain) in direct {
        let leaked = &chain[1];
        let stores = Stores {
            roots: vec![StoreRoot {
                der: leaked.clone(),
                purposes: None,
            }],
            helpers: Vec::new(),
        };
        let signatures = &provider.signature_verification_algorithms;
        assert_distrusted(by_path(leaked, &[], &stores, NOW, signatures), &host);
        tried += 1;
    }
    assert_eq!(tried, 14, "chains without a rollover");
}

/// The list against the published authorities the chains hold: six of the
/// eight. The other two sign code, so no server's chain has them.
#[test]
fn the_list_holds_the_published_names_and_keys() {
    assert_eq!(LEAKED.names.len(), 8, "names");
    assert_eq!(LEAKED.keys.len(), 8, "keys");
    let mut seen = BTreeMap::new();
    for (host, chain) in chains() {
        for der in &chain[1..] {
            let (_, certificate) = X509Certificate::from_der(der).expect("a certificate");
            let name = certificate
                .subject()
                .iter_common_name()
                .next()
                .and_then(|name| name.as_str().ok())
                .expect("a common name")
                .to_owned();
            // The rollover's fresh authority repeats a name but not a key, and
            // names itself as its issuer.
            let fresh = certificate.subject() == certificate.issuer();
            if name.starts_with("emSign") || fresh {
                continue;
            }
            assert!(LEAKED.names.contains(&name.as_str()), "{host}: {name}");
            let key = certificate.public_key().raw;
            assert!(LEAKED.keys.contains(&key), "{host}: the key of {name}");
            let limit = certificate
                .basic_constraints()
                .expect("readable")
                .and_then(|found| found.value.path_len_constraint);
            assert_eq!(limit, Some(0), "{host}: path length of {name}");
            seen.insert(name, key.to_vec());
        }
    }
    assert_eq!(seen.len(), 6, "authorities in the chains");
}

/// Where the operating system is not asked, nothing of ours is added: the
/// library alone must refuse. If a later version stops, this row says so.
#[test]
fn the_library_alone_refuses_every_published_chain() {
    let mut roots = RootCertStore::empty();
    for der in certificates(&folder().join("roots.pem")) {
        roots.add(der).expect("a usable root");
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let library = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
        .build()
        .expect("a verifier");
    for (host, chain) in chains() {
        let name = ServerName::try_from(host.clone()).expect("a host name");
        let refused = library
            .verify_server_cert(&chain[0], &chain[1..], &name, &[], NOW)
            .expect_err("a leaked authority was accepted");
        let why = format!("{refused:?}");
        assert!(why.contains("CertDistrusted"), "{host}: {why}");
    }
}
