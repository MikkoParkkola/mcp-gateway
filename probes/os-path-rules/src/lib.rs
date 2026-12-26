// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! How the system's certificate check chains names, and when it downloads an
//! authority the server did not send.
//!
//! Every certificate and key is made here, per row, and thrown away. Rows whose
//! name starts with RECORD only log an answer; the others are controls.
#![cfg(all(test, any(target_os = "macos", windows)))]

use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use rcgen::string::PrintableString;
use rcgen::{
    BasicConstraints, CertificateParams, CustomExtension, DnType, DnValue, ExtendedKeyUsagePurpose,
    IsCa, Issuer, KeyPair, KeyUsagePurpose, date_time_ymd,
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

/// What a certificate says about its issuer.
struct Leaf<'a> {
    /// The issuer name, when not the signer's own.
    issuer: Option<DnValue>,
    /// Whether it carries the signer's key identifier.
    key_id: bool,
    /// Where the issuer's certificate can be downloaded.
    download: Option<&'a str>,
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

/// One DER element with a one-byte tag.
fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let length = u8::try_from(content.len()).expect("short element");
    assert!(length < 128, "short form only");
    let mut element = vec![tag, length];
    element.extend_from_slice(content);
    element
}

/// Authority information access with one "issuer certificate" address.
fn issuer_address(url: &str) -> CustomExtension {
    // id-ad-caIssuers, 1.3.6.1.5.5.7.48.2
    let method = der(6, &[0x2b, 6, 1, 5, 5, 7, 0x30, 2]);
    let location = der(0x86, url.as_bytes());
    let entry = der(0x30, &[method, location].concat());
    CustomExtension::from_oid_content(&[1, 3, 6, 1, 5, 5, 7, 1, 1], der(0x30, &entry))
}

impl Authority {
    fn sub(&self, name: &str, limit: Option<u8>) -> Authority {
        let params = authority_params(name, limit);
        let key = KeyPair::generate().expect("key");
        let issuer = Issuer::from_params(&self.params, &self.key);
        let der = params.signed_by(&key, &issuer).expect("sub").der().clone();
        Authority { params, key, der }
    }

    /// A server certificate signed with this authority's key.
    fn server(&self, leaf: Leaf<'_>) -> CertificateDer<'static> {
        let mut params = base(HOST);
        params.subject_alt_names = CertificateParams::new(vec![HOST.to_string()])
            .expect("host name")
            .subject_alt_names;
        params.is_ca = IsCa::ExplicitNoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        self.sign(params, leaf).der
    }

    /// Like [`Self::sub`] without a limit, saying `link` about its issuer.
    fn linked_sub(&self, name: &str, link: Leaf<'_>) -> Authority {
        self.sign(authority_params(name, None), link)
    }

    /// `params` signed with this authority's key, saying `link` about it.
    fn sign(&self, mut params: CertificateParams, link: Leaf<'_>) -> Authority {
        params.use_authority_key_identifier_extension = link.key_id;
        params
            .custom_extensions
            .extend(link.download.map(issuer_address));
        let mut named = self.params.clone();
        if let Some(name) = link.issuer {
            named.distinguished_name = rcgen::DistinguishedName::new();
            named.distinguished_name.push(DnType::CommonName, name);
        }
        let key = KeyPair::generate().expect("key");
        let issuer = Issuer::from_params(&named, &self.key);
        let der = params
            .signed_by(&key, &issuer)
            .expect("signed")
            .der()
            .clone();
        Authority { params, key, der }
    }
}

/// Serves `body` on a loopback port of its own; the address and the number of
/// requests so far. Each request's first line is logged.
fn serve(row: String, body: CertificateDer<'static>) -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("listener");
    let port = listener.local_addr().expect("address").port();
    let asked = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&asked);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let mut request = Vec::new();
            let mut part = [0; 1024];
            while !request.windows(4).any(|end| end == b"\r\n\r\n") {
                match stream.read(&mut part) {
                    Ok(0) | Err(_) => break,
                    Ok(read) => request.extend_from_slice(&part[..read]),
                }
            }
            counted.fetch_add(1, Ordering::SeqCst);
            let text = String::from_utf8_lossy(&request);
            println!("REQUEST {row}: {}", text.lines().next().unwrap_or("empty"));
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/pkix-cert\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(head.as_bytes());
            let _ = stream.write_all(&body);
        }
    });
    (format!("http://127.0.0.1:{port}/issuer.cer"), asked)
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

fn ids(key_id: bool) -> &'static str {
    if key_id { "key id" } else { "no key id" }
}

#[test]
fn issuer_names_without_a_key_identifier() {
    let anchor = root("Row A Root");
    let ca = anchor.sub("Row A Issuing", Some(0));
    let check = |row: &str, issuer| {
        let leaf = ca.server(Leaf {
            issuer,
            key_id: false,
            download: None,
        });
        verdict(row, &anchor, &[leaf, ca.der.clone()])
    };
    assert!(check("control, names chain", None), "control");
    let printable = PrintableString::try_from("Row A Issuing").expect("printable");
    let names: [(&str, DnValue); 7] = [
        ("unrelated", "Row Z Unrelated".into()),
        ("other case", "ROW a issuing".into()),
        ("double space", "Row  A Issuing".into()),
        ("outer spaces", " Row A Issuing ".into()),
        ("no-break space", "Row\u{a0}A Issuing".into()),
        ("full-width letter", "Row \u{ff21} Issuing".into()),
        ("other string type", DnValue::PrintableString(printable)),
    ];
    for (tag, name) in names {
        check(&format!("RECORD issuer name {tag}, no key id"), Some(name));
    }
}

/// The issuer is not sent. Without an address the chain must fail; with one it
/// shows whether the system fetches the issuer.
#[test]
fn a_missing_authority_is_downloaded_or_not() {
    for key_id in [true, false] {
        let tag = ids(key_id);
        let anchor = root(&format!("Row B Root {tag}"));
        let ca = anchor.sub(&format!("Row B Issuing {tag}"), None);
        let plain = ca.server(Leaf {
            issuer: None,
            key_id,
            download: None,
        });
        let row = format!("control, missing issuer, no address, {tag}");
        assert!(!verdict(&row, &anchor, &[plain]), "issuer already known");

        let row = format!("RECORD missing issuer, address given, {tag}");
        let (url, asked) = serve(row.clone(), ca.der.clone());
        let leaf = ca.server(Leaf {
            issuer: None,
            key_id,
            download: Some(&url),
        });
        verdict(&row, &anchor, &[leaf]);
        println!("ASKED {row}: {}", asked.load(Ordering::SeqCst));
    }
}

/// Top, then an authority that is not sent, then a sent one, then the server
/// certificate: the address is in the sent authority, not in the server's own.
#[test]
fn a_missing_authority_one_level_up() {
    // Tag, the top's limit, whether the missing one repeats the top's name,
    // whether the missing one gives an unrelated issuer name.
    let cases = [
        ("no limit", None, false, false),
        ("limit 0", Some(0), false, false),
        ("limit 0, unrelated issuer name", Some(0), false, true),
        ("limit 0, missing one has top's name", Some(0), true, false),
    ];
    for key_id in [true, false] {
        for (number, (tag, limit, same_name, unrelated)) in cases.into_iter().enumerate() {
            let link = |issuer, download| Leaf {
                issuer,
                key_id,
                download,
            };
            let id = format!("{number} {}", ids(key_id));
            let anchor = root(&format!("Row D Root {id}"));
            let top_name = format!("Row D Top {id}");
            let top = anchor.sub(&top_name, limit);
            let missing_name = if same_name {
                top_name
            } else {
                format!("Row D Missing {id}")
            };
            let issuer = unrelated.then(|| "Row Z Unrelated".into());
            let missing = top.linked_sub(&missing_name, link(issuer, None));

            let below = missing.linked_sub(&format!("Row D Unlinked {id}"), link(None, None));
            let leaf = below.server(link(None, None));
            let row = format!("control, one level up, no address, {tag}, {}", ids(key_id));
            let sent = [leaf, below.der.clone(), top.der.clone()];
            assert!(!verdict(&row, &anchor, &sent), "authority already known");

            let row = format!("RECORD one level up, {tag}, {}", ids(key_id));
            let (url, asked) = serve(row.clone(), missing.der.clone());
            let below = missing.linked_sub(&format!("Row D Below {id}"), link(None, Some(&url)));
            let leaf = below.server(link(None, None));
            verdict(&row, &anchor, &[leaf, below.der.clone(), top.der.clone()]);
            println!("ASKED {row}: {}", asked.load(Ordering::SeqCst));
        }
    }
}

/// A same-name authority below a limit of zero is the one that is not sent.
#[test]
fn a_missing_same_name_authority() {
    for key_id in [true, false] {
        for unrelated in [false, true] {
            let name = if unrelated { "unrelated" } else { "true" };
            let row = format!(
                "RECORD missing same-name issuer, {name} issuer name, {}",
                ids(key_id)
            );
            // Names stay under the 64 characters a common name may have.
            let anchor = root(&format!("Row C Root {name} {}", ids(key_id)));
            let issuing = format!("Row C Issuing {name} {}", ids(key_id));
            let ca = anchor.sub(&issuing, Some(0));
            let same = ca.sub(&issuing, None);
            let (url, asked) = serve(row.clone(), same.der.clone());
            let leaf = same.server(Leaf {
                issuer: unrelated.then(|| "Row Z Unrelated".into()),
                key_id,
                download: Some(&url),
            });
            let accepted = verdict(&row, &anchor, &[leaf, ca.der.clone()]);
            println!("ASKED {row}: {}", asked.load(Ordering::SeqCst));
            // On macOS the names are what gives a forged certificate away.
            if cfg!(target_os = "macos") && unrelated {
                assert!(!accepted, "{row}: a downloaded authority need not be named");
            }
        }
    }
}
