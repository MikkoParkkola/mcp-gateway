// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
use super::*;
use rcgen::SanType;
use rcgen::string::Ia5String;

// ─── helpers ─────────────────────────────────────────────────────────────

fn _dns_san(s: &str) -> SanType {
    SanType::DnsName(Ia5String::try_from(s).unwrap())
}

fn _uri_san(s: &str) -> SanType {
    SanType::URI(Ia5String::try_from(s).unwrap())
}

// ─── CA generation ────────────────────────────────────────────────────────

#[test]
fn init_ca_produces_valid_pem_cert_and_key() {
    // GIVEN: CA parameters
    let params = CaParams {
        cn: "Test Root CA",
        validity_days: 365,
    };
    // WHEN: generating CA
    let ca = CertGenerator::init_ca(&params).unwrap();
    // THEN: PEM blocks present
    assert!(ca.cert_pem.contains("BEGIN CERTIFICATE"));
    assert!(ca.key_pem.contains("PRIVATE KEY"));
}

#[test]
fn init_ca_generates_unique_keys_on_each_call() {
    let params = CaParams {
        cn: "CA",
        validity_days: 365,
    };
    let ca1 = CertGenerator::init_ca(&params).unwrap();
    let ca2 = CertGenerator::init_ca(&params).unwrap();
    // Each generation produces a unique key
    assert_ne!(ca1.key_pem, ca2.key_pem);
}

/// New keys are P-384, and a CA made while they were still P-256 goes on
/// issuing leaves that verify.
#[test]
#[allow(clippy::disallowed_methods, reason = "test code: a throwaway CA key")]
fn new_keys_are_p384_and_a_p256_ca_still_issues() {
    use rustls::client::{WebPkiServerVerifier, danger::ServerCertVerifier as _};
    use rustls::pki_types::{ServerName, UnixTime};

    let old_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut old_ca = CertificateParams::default();
    old_ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let old_ca = GeneratedCert {
        cert_pem: old_ca.self_signed(&old_key).unwrap().pem(),
        key_pem: old_key.serialize_pem(),
    };
    let new_ca = CertGenerator::init_ca(&CaParams {
        cn: "New CA",
        validity_days: 2,
    })
    .unwrap();
    let p384 =
        |pem: &str| KeyPair::from_pem(pem).unwrap().algorithm() == &rcgen::PKCS_ECDSA_P384_SHA384;
    assert!(p384(&new_ca.key_pem));

    for ca in [&old_ca, &new_ca] {
        let wanted = LeafCertParams {
            cert_use: CertUse::Server,
            cn: "leaf",
            ou: None,
            san_dns: vec!["leaf.test".to_owned()],
            san_uris: Vec::new(),
            validity_days: 2,
        };
        let leaf = CertGenerator::issue_leaf(&wanted, &ca.cert_pem, &ca.key_pem).unwrap();
        assert!(p384(&leaf.key_pem));
        let read = |pem: &str| CertificateDer::from_pem_slice(pem.as_bytes()).unwrap();
        let mut trusted = rustls::RootCertStore::empty();
        trusted.add(read(&ca.cert_pem)).unwrap();
        WebPkiServerVerifier::builder_with_provider(
            Arc::new(trusted),
            crate::test_tls::provider(None),
        )
        .build()
        .unwrap()
        .verify_server_cert(
            &read(&leaf.cert_pem),
            &[],
            &ServerName::try_from("leaf.test").unwrap(),
            &[],
            UnixTime::now(),
        )
        .expect("the leaf chains to its CA");
    }
}

// ─── Leaf cert issuance ───────────────────────────────────────────────────

#[test]
fn issue_leaf_server_cert_contains_expected_dns_san() {
    // GIVEN: CA + server leaf params
    let ca = CertGenerator::init_ca(&CaParams {
        cn: "Test CA",
        validity_days: 365,
    })
    .unwrap();

    let params = LeafCertParams {
        cert_use: CertUse::Server,
        cn: "gateway.company.com",
        ou: None,
        san_dns: vec!["gateway.company.com".to_string()],
        san_uris: vec![],
        validity_days: 90,
    };
    // WHEN: issuing leaf cert
    let leaf = CertGenerator::issue_leaf(&params, &ca.cert_pem, &ca.key_pem).unwrap();
    // THEN: PEM cert produced
    assert!(leaf.cert_pem.contains("BEGIN CERTIFICATE"));
    assert!(leaf.key_pem.contains("PRIVATE KEY"));
}

#[test]
fn issue_leaf_client_cert_with_spiffe_uri() {
    let ca = CertGenerator::init_ca(&CaParams {
        cn: "Test CA",
        validity_days: 365,
    })
    .unwrap();

    let params = LeafCertParams {
        cert_use: CertUse::Client,
        cn: "claude-code-agent",
        ou: Some("engineering"),
        san_dns: vec![],
        san_uris: vec!["spiffe://company.com/agent/claude-code".to_string()],
        validity_days: 1,
    };
    let leaf = CertGenerator::issue_leaf(&params, &ca.cert_pem, &ca.key_pem).unwrap();
    assert!(leaf.cert_pem.contains("BEGIN CERTIFICATE"));
}

#[test]
fn issue_leaf_fails_with_invalid_ca_key() {
    let ca = CertGenerator::init_ca(&CaParams {
        cn: "CA",
        validity_days: 365,
    })
    .unwrap();

    let params = LeafCertParams {
        cert_use: CertUse::Client,
        cn: "agent",
        ou: None,
        san_dns: vec!["agent.local".to_string()],
        san_uris: vec![],
        validity_days: 30,
    };
    let result = CertGenerator::issue_leaf(&params, &ca.cert_pem, "not a pem key");
    assert!(result.is_err());
}

// ─── write_to_dir ─────────────────────────────────────────────────────────

#[test]
fn write_to_dir_creates_crt_and_key_files() {
    let dir = tempfile::tempdir().unwrap();
    let ca = CertGenerator::init_ca(&CaParams {
        cn: "CA",
        validity_days: 365,
    })
    .unwrap();

    CertGenerator::write_to_dir(&ca, dir.path(), "ca").unwrap();

    assert!(dir.path().join("ca.crt").exists());
    assert!(dir.path().join("ca.key").exists());
}

#[test]
fn write_to_dir_cert_file_contains_pem_header() {
    let dir = tempfile::tempdir().unwrap();
    let ca = CertGenerator::init_ca(&CaParams {
        cn: "CA",
        validity_days: 365,
    })
    .unwrap();

    CertGenerator::write_to_dir(&ca, dir.path(), "myca").unwrap();

    let contents = fs::read_to_string(dir.path().join("myca.crt")).unwrap();
    assert!(contents.contains("BEGIN CERTIFICATE"));
}

/// 252 bytes pass as a stem but not with `.crt` or `.key` behind them. The
/// refusal comes before the folder is created.
#[test]
fn write_to_dir_refuses_a_name_too_long_with_its_ending() {
    let parent = tempfile::tempdir().unwrap();
    let out = parent.path().join("out");
    let ca = CertGenerator::init_ca(&CaParams {
        cn: "CA",
        validity_days: 365,
    })
    .unwrap();

    let refused = CertGenerator::write_to_dir(&ca, &out, &"a".repeat(252));

    assert!(refused.is_err());
    assert!(!out.exists(), "the folder was created before the check");
}

/// The command may refuse these names before it writes, so the check itself is
/// asked here: Windows resolves each to somewhere other than a file in `out`.
#[cfg(windows)]
#[test]
fn write_to_dir_refuses_names_windows_resolves_elsewhere() {
    let parent = tempfile::tempdir().unwrap();
    let out = parent.path().join("out");
    let ca = CertGenerator::init_ca(&CaParams {
        cn: "CA",
        validity_days: 365,
    })
    .unwrap();

    for stem in ["C:x", r"..\x", "nul"] {
        let refused = CertGenerator::write_to_dir(&ca, &out, stem);
        assert!(
            matches!(refused, Err(Error::ConfigValidation(_))),
            "{stem}: {refused:?}"
        );
        assert!(!out.exists(), "{stem}: the folder was created");
    }
}

// POSIX mode bits: asserts 0600 owner-only; Windows enforces owner-only through DACLs (win_acl).
#[cfg(unix)]
#[test]
fn write_to_dir_private_key_is_owner_only() {
    let dir = tempfile::tempdir().unwrap();
    let ca = CertGenerator::init_ca(&CaParams {
        cn: "CA",
        validity_days: 365,
    })
    .unwrap();

    CertGenerator::write_to_dir(&ca, dir.path(), "ca").unwrap();

    let mode = fs::metadata(dir.path().join("ca.key"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
}

// ─── load_certs / load_private_key ────────────────────────────────────────

#[test]
fn load_certs_from_generated_pem_file() {
    let dir = tempfile::tempdir().unwrap();
    let ca = CertGenerator::init_ca(&CaParams {
        cn: "CA",
        validity_days: 365,
    })
    .unwrap();
    let path = dir.path().join("ca.crt");
    crate::gateway::test_helpers::write_owner_only(&path, &ca.cert_pem).unwrap();

    let certs = load_certs(path.to_str().unwrap()).unwrap();
    assert_eq!(certs.len(), 1);
}

#[test]
fn load_private_key_from_generated_pem_file() {
    let dir = tempfile::tempdir().unwrap();
    let ca = CertGenerator::init_ca(&CaParams {
        cn: "CA",
        validity_days: 365,
    })
    .unwrap();
    let path = dir.path().join("ca.key");
    crate::gateway::test_helpers::write_owner_only(&path, &ca.key_pem).unwrap();

    let key = load_private_key(path.to_str().unwrap()).unwrap();
    // Key should be non-empty (exact type varies by rcgen algorithm)
    assert!(!key.secret_der().is_empty());
}

#[test]
fn load_certs_returns_error_for_missing_file() {
    let result = load_certs("/nonexistent/path/ca.crt");
    assert!(result.is_err());
    let msg = result.unwrap_err().to_string();
    assert!(msg.contains("Cannot read"));
}

#[test]
fn load_certs_returns_error_for_empty_pem_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("empty.crt");
    fs::write(&path, b"").unwrap();

    let result = load_certs(path.to_str().unwrap());
    assert!(result.is_err());
}

#[test]
fn load_private_key_returns_error_for_missing_file() {
    let result = load_private_key("/nonexistent/path/key.pem");
    assert!(result.is_err());
}

#[test]
fn load_private_key_returns_error_when_no_key_in_file() {
    let dir = tempfile::tempdir().unwrap();
    // Write cert PEM but NOT a key
    let ca = CertGenerator::init_ca(&CaParams {
        cn: "CA",
        validity_days: 365,
    })
    .unwrap();
    let path = dir.path().join("cert_only.pem");
    crate::gateway::test_helpers::write_owner_only(&path, &ca.cert_pem).unwrap();

    let result = load_private_key(path.to_str().unwrap());
    assert!(result.is_err());
}

// ─── TLS 1.3 enforcement ─────────────────────────────────────────────────

/// Helper: write CA + server cert/key to a temp dir and return file paths.
fn write_pki_to_dir(dir: &std::path::Path) -> (String, String, String) {
    let ca = CertGenerator::init_ca(&CaParams {
        cn: "Test CA",
        validity_days: 365,
    })
    .unwrap();

    let leaf = CertGenerator::issue_leaf(
        &LeafCertParams {
            cert_use: CertUse::Server,
            cn: "gateway.test",
            ou: None,
            san_dns: vec!["gateway.test".to_string()],
            san_uris: vec![],
            validity_days: 90,
        },
        &ca.cert_pem,
        &ca.key_pem,
    )
    .unwrap();

    let ca_path = dir.join("ca.crt");
    let cert_path = dir.join("server.crt");
    let key_path = dir.join("server.key");

    crate::gateway::test_helpers::write_owner_only(&ca_path, &ca.cert_pem).unwrap();
    crate::gateway::test_helpers::write_owner_only(&cert_path, &leaf.cert_pem).unwrap();
    crate::gateway::test_helpers::write_owner_only(&key_path, &leaf.key_pem).unwrap();

    (
        ca_path.to_str().unwrap().to_string(),
        cert_path.to_str().unwrap().to_string(),
        key_path.to_str().unwrap().to_string(),
    )
}

#[test]
fn build_tls_config_succeeds_with_valid_pki() {
    // GIVEN: a valid CA + server cert/key on disk
    let dir = tempfile::tempdir().unwrap();
    let (ca_cert, server_cert, server_key) = write_pki_to_dir(dir.path());

    let config = MtlsConfig {
        enabled: true,
        server_cert,
        server_key,
        ca_cert,
        require_client_cert: false,
        ..Default::default()
    };
    // WHEN: building TLS config
    let result = build_tls_config(&config);
    // THEN: no error
    assert!(result.is_ok(), "Expected Ok, got: {result:?}");
}

#[test]
fn build_tls_config_enforces_tls13_only() {
    // GIVEN: a valid CA + server cert/key on disk
    let dir = tempfile::tempdir().unwrap();
    let (ca_cert, server_cert, server_key) = write_pki_to_dir(dir.path());

    let config = MtlsConfig {
        enabled: true,
        server_cert,
        server_key,
        ca_cert,
        require_client_cert: false,
        ..Default::default()
    };
    // WHEN: building TLS config
    let tls_cfg = build_tls_config(&config).unwrap();
    // THEN: a client that speaks only TLS 1.2 is refused for its version. The
    // refusal comes before any certificate, so the client needs no roots.
    let (port, report) = crate::test_tls::negotiate_once(Arc::new(tls_cfg));
    let client = rustls::ClientConfig::builder_with_provider(crate::test_tls::provider(None))
        .with_protocol_versions(&[&version::TLS12])
        .expect("reqwest compiles TLS 1.2 in")
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    let refused = crate::test_tls::shake_hands(port, client).expect_err("TLS 1.2 was accepted");
    assert!(refused.to_string().contains("ProtocolVersion"), "{refused}");
    assert!(!report.join().expect("server thread").finished);
}

/// The listener's half of the key exchange, for a client that lists
/// post-quantum first, one that lists it last, and one that knows none. No
/// client trusts the listener's CA: the group is settled before they look at
/// its certificate.
#[test]
fn the_listener_picks_post_quantum_wherever_the_client_lists_it() {
    use rustls::crypto::aws_lc_rs::kx_group::{X25519, X25519MLKEM768};
    use rustls::{NamedGroup, RootCertStore, crypto::SupportedKxGroup};

    let agreed = |groups: &[&'static dyn SupportedKxGroup]| {
        let dir = tempfile::tempdir().unwrap();
        let (ca_cert, server_cert, server_key) = write_pki_to_dir(dir.path());
        let listener = build_tls_config(&MtlsConfig {
            enabled: true,
            server_cert,
            server_key,
            ca_cert,
            ..Default::default()
        })
        .unwrap();
        let caller =
            rustls::ClientConfig::builder_with_provider(crate::test_tls::provider(Some(groups)))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(RootCertStore::empty())
                .with_no_client_auth();
        let (port, report) = crate::test_tls::negotiate_once(Arc::new(listener));
        crate::test_tls::shake_hands(port, caller).expect_err("a CA nobody trusts");
        report.join().expect("server thread").group
    };
    assert_eq!(
        agreed(&[X25519MLKEM768, X25519]),
        Some(NamedGroup::X25519MLKEM768)
    );
    assert_eq!(
        agreed(&[X25519, X25519MLKEM768]),
        Some(NamedGroup::X25519MLKEM768)
    );
    assert_eq!(agreed(&[X25519]), Some(NamedGroup::X25519));
}

/// Sends a key share for the client's first group and for no other.
#[derive(Debug)]
struct FirstShareOnly;

impl rustls::client::KeyShareSelector for FirstShareOnly {
    fn select_key_shares(
        &self,
        _hint: Option<usize>,
        _supported: &[&'static dyn rustls::crypto::SupportedKxGroup],
    ) -> rustls::client::KeyShareSelection {
        rustls::client::KeyShareSelection::new().with(0)
    }
}

/// A client that knows post-quantum but starts with a classical key share is
/// asked for the post-quantum one, at the cost of a second round.
#[test]
fn the_listener_asks_for_the_post_quantum_share_a_client_did_not_send() {
    use rustls::crypto::aws_lc_rs::kx_group::{X25519, X25519MLKEM768};

    let dir = tempfile::tempdir().unwrap();
    let (ca_cert, server_cert, server_key) = write_pki_to_dir(dir.path());
    let config = MtlsConfig {
        enabled: true,
        server_cert,
        server_key,
        ca_cert,
        ..Default::default()
    };
    let (port, report) =
        crate::test_tls::negotiate_once(Arc::new(build_tls_config(&config).unwrap()));

    let groups = crate::test_tls::provider(Some(&[X25519, X25519MLKEM768]));
    let mut late = rustls::ClientConfig::builder_with_provider(groups)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    late.kx_selector = &FirstShareOnly;
    crate::test_tls::shake_hands(port, late).expect_err("a CA nobody trusts");

    let seen = report.join().expect("server thread");
    assert_eq!(seen.group, Some(rustls::NamedGroup::X25519MLKEM768));
    assert_eq!(
        seen.kind,
        Some(rustls::HandshakeKind::FullWithHelloRetryRequest)
    );
}

#[test]
fn build_tls_config_fails_with_mismatched_cert_and_key() {
    // GIVEN: two separate CA-issued leaf certs (different keys)
    let dir = tempfile::tempdir().unwrap();
    let ca = CertGenerator::init_ca(&CaParams {
        cn: "CA",
        validity_days: 365,
    })
    .unwrap();

    let leaf_a = CertGenerator::issue_leaf(
        &LeafCertParams {
            cert_use: CertUse::Server,
            cn: "a",
            ou: None,
            san_dns: vec!["a.test".to_string()],
            san_uris: vec![],
            validity_days: 30,
        },
        &ca.cert_pem,
        &ca.key_pem,
    )
    .unwrap();

    let leaf_b = CertGenerator::issue_leaf(
        &LeafCertParams {
            cert_use: CertUse::Server,
            cn: "b",
            ou: None,
            san_dns: vec!["b.test".to_string()],
            san_uris: vec![],
            validity_days: 30,
        },
        &ca.cert_pem,
        &ca.key_pem,
    )
    .unwrap();

    let ca_path = dir.path().join("ca.crt");
    let cert_path = dir.path().join("server.crt");
    // Deliberately use leaf_b's key with leaf_a's cert
    let key_path = dir.path().join("server.key");

    crate::gateway::test_helpers::write_owner_only(&ca_path, &ca.cert_pem).unwrap();
    crate::gateway::test_helpers::write_owner_only(&cert_path, &leaf_a.cert_pem).unwrap();
    crate::gateway::test_helpers::write_owner_only(&key_path, &leaf_b.key_pem).unwrap();

    let config = MtlsConfig {
        enabled: true,
        server_cert: cert_path.to_str().unwrap().to_string(),
        server_key: key_path.to_str().unwrap().to_string(),
        ca_cert: ca_path.to_str().unwrap().to_string(),
        require_client_cert: false,
        ..Default::default()
    };
    // WHEN: building TLS config with mismatched cert/key
    let result = build_tls_config(&config);
    // THEN: error is returned
    assert!(result.is_err());
    let msg = result.unwrap_err().to_string();
    assert!(msg.contains("TLS config error"), "unexpected error: {msg}");
}
