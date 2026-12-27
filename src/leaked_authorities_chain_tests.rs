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

use super::*;

pub(crate) type Der = CertificateDer<'static>;

/// 2026-12-26 00:00 UTC: every certificate in the fixtures is valid then, the
/// good server's too, so no refusal here can be about a date.
pub(crate) const NOW: UnixTime = UnixTime::since_unix_epoch(Duration::from_secs(1_798_243_200));

pub(crate) fn folder() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/emudhra")
}

pub(crate) fn certificates(file: &Path) -> Vec<Der> {
    let pem = std::fs::read(file).expect("a fixture file");
    CertificateDer::pem_slice_iter(&pem)
        .collect::<Result<_, _>>()
        .expect("PEM certificates")
}

/// Host name to what that server sent, its own certificate first.
pub(crate) fn chains() -> BTreeMap<String, Vec<Der>> {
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
fn assert_distrusted(answer: &Result<(), Refusal>, case: &str) {
    assert_eq!(*answer, Err(Refusal::LeakedAuthority), "{case}");
}

/// `server` alone, installed as a root by the user.
fn installed_itself(server: &Der) -> Result<(), Refusal> {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let stores = Stores {
        roots: given(std::slice::from_ref(server)),
        helpers: Vec::new(),
    };
    let signatures = provider.signature_verification_algorithms;
    by_path(server, &[], &stores, NOW, &signatures)
}

/// eMudhra's own roots are not leaked, so the check may not refuse them.
#[test]
fn the_roots_above_the_leaked_authorities_pass() {
    let mut above = certificates(&folder().join("roots.pem"));
    above.extend(certificates(&folder().join("issuing-roots.pem")));
    for root in &above {
        assert_eq!(installed_itself(root), Ok(()));
    }
}

/// What cannot be read cannot be cleared of a leaked key.
#[test]
fn an_installed_server_that_cannot_be_read_is_refused() {
    let unreadable = Der::from(vec![0x30, 0x00]);
    let answer = installed_itself(&unreadable);
    assert!(matches!(answer, Err(Refusal::OwnCheck(_))), "{answer:?}");
}

/// A server that leaves out its authority: nothing it sent leads to a root.
#[test]
fn a_server_certificate_alone_is_refused() {
    for (host, chain) in chains() {
        let answer = path(&chain[0], &[], Vec::new());
        assert_eq!(answer, Err(Refusal::NoCompletePath), "{host}");
    }
}

/// A system that accepts every server, so that only our check can refuse.
#[derive(Debug)]
struct AcceptsAll(WebPkiSupportedAlgorithms);

impl ServerCertVerifier for AcceptsAll {
    fn verify_server_cert(
        &self,
        _server: &CertificateDer<'_>,
        _sent: &[CertificateDer<'_>],
        _name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _certificate: &CertificateDer<'_>,
        _signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("no handshake here".to_owned()))
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _certificate: &CertificateDer<'_>,
        _signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("no handshake here".to_owned()))
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_schemes()
    }
}

/// A server under a root made here, and that root twice: as it is, and with a
/// leaked key in place of its own. Nobody can sign with that one.
struct Made {
    server: Der,
    root: Der,
    leaked_root: Der,
}

#[allow(
    clippy::disallowed_methods,
    reason = "test code: throwaway keys, never shipped"
)]
fn made() -> Made {
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, SubjectPublicKeyInfo,
    };
    let mut authority = CertificateParams::new(Vec::new()).expect("a root");
    authority.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    authority
        .distinguished_name
        .push(DnType::CommonName, "made for this test");
    let key = KeyPair::generate().expect("a key");
    let root = authority.self_signed(&key).expect("a root");
    let issuer = Issuer::from_params(&authority, &key);
    let leaked = SubjectPublicKeyInfo::from_der(LEAKED_KEYS[0]).expect("a public key");
    let leaked_root = authority.signed_by(&leaked, &issuer).expect("a root");
    let host = CertificateParams::new(vec!["localhost".to_owned()]).expect("a server");
    let own = KeyPair::generate().expect("a key");
    let server = host.signed_by(&own, &issuer).expect("a server");
    Made {
        server: server.der().clone(),
        root: root.der().clone(),
        leaked_root: leaked_root.der().clone(),
    }
}

/// The whole wrapper on this machine, stores included, with one more `root`.
fn wrapped(server: &Der, root: &Der) -> Result<(), rustls::Error> {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let signatures = provider.signature_verification_algorithms;
    let guarded = Guarded {
        system: Arc::new(AcceptsAll(signatures)),
        extra: vec![root.clone()],
        signatures,
    };
    let name = ServerName::try_from("localhost").expect("a host name");
    guarded
        .verify_server_cert(server, &[], &name, &[], NOW)
        .map(|_| ())
}

/// Also the row for a root that holds a leaked key itself, right under which
/// the server is. The key has to be looked at before any signature is.
#[test]
fn the_wrapper_refuses_a_leaked_root_the_system_accepts() {
    let made = made();
    let refused = wrapped(&made.server, &made.leaked_root).expect_err("a leaked root");
    let rustls::Error::InvalidCertificate(CertificateError::Other(OtherError(why))) = &refused
    else {
        panic!("{refused:?}");
    };
    assert_eq!(
        why.downcast_ref::<Refusal>(),
        Some(&Refusal::LeakedAuthority)
    );
}

#[test]
fn the_wrapper_accepts_an_ordinary_root() {
    let made = made();
    assert_eq!(wrapped(&made.server, &made.root), Ok(()));
}

/// What Windows disallows is no root, no helper and not a certificate sent.
#[test]
fn a_disallowed_certificate_is_dropped_wherever_it_is() {
    let [bad, good] = [1_u8, 2].map(|number| Der::from(vec![number]));
    let both = [bad.clone(), good.clone()];
    let mut stores = Stores {
        roots: given(&both),
        helpers: both.to_vec(),
    };
    let sent = drop_disallowed(&[bad], &mut stores, &both);
    let left = std::slice::from_ref(&good);
    assert_eq!(sent, left, "sent");
    assert_eq!(stores.helpers, left, "helpers");
    let roots: Vec<_> = stores.roots.into_iter().map(|root| root.der).collect();
    assert_eq!(roots, left, "roots");
}

/// What a good public server, `letsencrypt.org`, sent.
pub(crate) fn good_server() -> Vec<Der> {
    let file = "tests/fixtures/public-chain/letsencrypt.org.pem";
    certificates(&Path::new(env!("CARGO_MANIFEST_DIR")).join(file))
}

/// Our own check with the roots this Mac really has, without asking macOS
/// about the server. A list of roots read wrongly would refuse both.
#[cfg(target_os = "macos")]
#[test]
fn the_roots_of_this_mac_vouch_for_a_good_server_that_sends_its_chain() {
    let sent = good_server();
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let signatures = provider.signature_verification_algorithms;
    let answer = |others: &[Der]| {
        let stores = installed(&sent[0], others, &[]).expect("readable trust settings");
        by_path(&sent[0], others, &stores, NOW, &signatures)
    };
    assert_eq!(answer(&sent[1..]), Ok(()));
    assert_eq!(answer(&[]), Err(Refusal::NoCompletePath), "alone");
}

/// The same server through macOS itself and then our check, as clients do it.
#[cfg(target_os = "macos")]
#[test]
fn a_good_server_passes_macos_and_the_check() {
    let sent = good_server();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let system = rustls_platform_verifier::Verifier::new(provider.clone()).expect("macOS");
    let guarded = guard(Arc::new(system), Vec::new(), &provider);
    let name = ServerName::try_from("letsencrypt.org").expect("a host name");
    guarded
        .verify_server_cert(&sent[0], &sent[1..], &name, &[], NOW)
        .expect("a good server is accepted");
}

/// One domain's list: each certificate by a number, and whether it is a root.
#[allow(
    clippy::unnecessary_wraps,
    reason = "the type `trusted` takes, where a domain can also fail"
)]
fn lists(entries: &[(u8, bool)]) -> Listed {
    Ok(entries
        .iter()
        .map(|&(number, root)| (Der::from(vec![number]), root))
        .collect())
}

fn unreadable() -> Listed {
    Err("no".to_owned())
}

#[test]
fn the_first_macos_domain_that_lists_a_certificate_decides() {
    let roots = |domains| {
        let ders = trusted(domains).expect("readable settings");
        ders.iter().map(|der| der[0]).collect::<Vec<_>>()
    };
    let system = || lists(&[(1, true), (2, true)]);
    assert_eq!(roots([lists(&[]), lists(&[]), system()]), [1, 2]);
    // "Never trust", set by the user or the administrator.
    assert_eq!(roots([lists(&[(1, false)]), lists(&[]), system()]), [2]);
    assert_eq!(roots([lists(&[]), lists(&[(2, false)]), system()]), [1]);
    // The user overrules the administrator, in both directions.
    let administrator = || lists(&[(3, false), (4, true)]);
    let user = lists(&[(3, true), (4, false)]);
    assert_eq!(roots([user, administrator(), system()]), [3, 1, 2]);
}

#[test]
fn only_the_macos_system_domain_has_to_be_readable() {
    let system = || lists(&[(1, true)]);
    let found = trusted([unreadable(), unreadable(), system()]);
    assert_eq!(found, Ok(vec![Der::from(vec![1])]));
    let refused = trusted([system(), system(), unreadable()]);
    let own_check = matches!(refused, Err(Refusal::OwnCheck(_)));
    assert!(own_check, "the system domain is unreadable");
}

/// Only roots named as an issuer are worth asking macOS about.
#[test]
fn a_root_matters_by_its_full_name_or_as_the_server_itself() {
    let roots = certificates(&folder().join("roots.pem"));
    let name_of = |der: &Der| {
        let (_, certificate) = X509Certificate::from_der(der).expect("a certificate");
        certificate.subject().as_raw().to_vec()
    };
    let first = [name_of(&roots[0])];
    assert!(may_end_a_path(&roots[0], &[], &first));
    assert!(!may_end_a_path(&roots[1], &[], &first), "another name");
    assert!(may_end_a_path(&roots[1], &roots[1], &first), "the server");
    let mut longer = first[0].clone();
    longer.push(0);
    assert!(!may_end_a_path(&roots[0], &[], &[longer]), "one byte more");
}

#[test]
fn the_path_check_refuses_every_published_chain() {
    for (host, chain) in chains() {
        assert_distrusted(&path(&chain[0], &chain[1..], Vec::new()), &host);
        let held = chain[1..].to_vec();
        let case = format!("{host}, its authorities only in the store");
        assert_distrusted(&path(&chain[0], &[], held), &case);
    }
}

#[test]
fn the_path_check_refuses_a_rollover_with_certificates_left_out() {
    for mut chain in rollovers() {
        chain.remove(1);
        // The leaked authority has the same name, and its key gives it away.
        assert_distrusted(
            &path(&chain[0], &chain[1..], Vec::new()),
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
    let direct = chains()
        .into_iter()
        .filter(|(host, _)| !host.contains("rollover"));
    let mut tried = 0;
    for (host, chain) in direct {
        assert_distrusted(&installed_itself(&chain[1]), &host);
        tried += 1;
    }
    assert_eq!(tried, 14, "chains without a rollover");
}

/// The list against the published authorities the chains hold: six of the
/// eight. The other two sign code, so no server's chain has them; the row below
/// checks them by their hashes.
#[test]
fn the_list_holds_the_published_names_and_keys() {
    const NAMES: [&str; 6] = [
        "EM DV TLS CA - G3B",
        "EM OV TLS CA - G3B",
        "EM EV TLS CA - G3B",
        "EM DV TLS CA - G3C",
        "EM OV TLS CA - G3C",
        "EM EV TLS CA - G3C",
    ];
    assert_eq!(LEAKED_KEYS.len(), 8, "keys");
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
            let place = NAMES.iter().position(|known| *known == name);
            let place = place.unwrap_or_else(|| panic!("{host}: {name}"));
            let key = certificate.public_key().raw;
            assert_eq!(LEAKED_KEYS[place], key, "{host}: the key of {name}");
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

/// All eight keys, the two for signing code too, by the SHA-256 the source
/// publishes for each (`spki_sha256`), in the order of our list:
/// <https://emudhra.we-have-a-problem.com/impacted-intermediates.json>
#[test]
fn each_key_has_the_published_hash() {
    const PUBLISHED: [&str; 8] = [
        "EBED6475C2C2D80FCB199F3FE8DD6E6B3CE60B77EB15D4E42C3DEC0C6F5B5105",
        "43BFFA19D6EF651451F6841E019931E96F6F2EAEFF28AB4B6F1CE4576DE2717B",
        "E0254C7FCDC265E2F0F8A428DABB75AB4AE039B4872D62F5EE57F0877D5A8A41",
        "49DD353DC2B919A3770645117D0E60C16115E7D1BC259EEFE734B00EA434FE5F",
        "63ECEFEE431D49523BC1136C4E72D0206A477086CAF606CD5CF025686C109CF8",
        "5C0660A2B164910D8FF589C18E14552E9E0EC237DCEFE2CB736D41A4811F81A0",
        "EC4FFA1AD0AC88081314B7AAFFEF6A91F97CD57291BB5BA686C5415F5EB4F6B6",
        "92C063D67E8F14DB71D288E11266FFDAF69CBF115F7BAB14F3BC2F68D25E0E30",
    ];
    let ours: Vec<_> = LEAKED_KEYS
        .iter()
        .map(|key| crate::hashing::sha256_hex(key).to_uppercase())
        .collect();
    assert_eq!(ours, PUBLISHED);
}

/// Where the operating system is not asked, nothing of ours is added: the
/// library alone must refuse. If a later version stops, this row says so. The
/// good server shows that it does not refuse everyone.
#[test]
fn the_library_alone_refuses_every_published_chain() {
    let mut roots = RootCertStore::empty();
    for der in certificates(&folder().join("roots.pem")) {
        roots.add(der).expect("a usable root");
    }
    let good = good_server();
    roots.add(good[3].clone()).expect("the good server's root");
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let library = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
        .build()
        .expect("a verifier");
    let name = ServerName::try_from("letsencrypt.org").expect("a host name");
    library
        .verify_server_cert(&good[0], &good[1..3], &name, &[], NOW)
        .expect("a good server is accepted");
    for (host, chain) in chains() {
        let name = ServerName::try_from(host.clone()).expect("a host name");
        let refused = library
            .verify_server_cert(&chain[0], &chain[1..], &name, &[], NOW)
            .expect_err("a leaked authority was accepted");
        let why = format!("{refused:?}");
        assert!(why.contains("CertDistrusted"), "{host}: {why}");
    }
}
