// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

use super::DestinationPolicy;
use crate::security::posture::SecurityPosture;

/// Every kind of address a document can come from, against every kind it can
/// name. Mapped spellings count as the IPv4 they embed; other encodings and
/// the metadata addresses are refused from everywhere.
#[test]
fn a_source_may_name_public_addresses_and_its_own_network() {
    let private = "10.0.0.5 172.16.0.5 192.168.1.5 ::ffff:10.0.0.5 fd12::5";
    let loopback = "127.0.0.1 ::1 ::ffff:127.0.0.1";
    let shared = "100.64.0.5 ::ffff:100.127.0.5";
    let stand_in = "198.18.0.5 198.19.0.5";
    let public = "8.8.8.8 2606:4700:4700::1111";
    let never = "169.254.169.254 ::ffff:169.254.169.254 100.100.100.200 fd00:ec2::254 fe80::1 \
                 0.0.0.0 :: 2002:0a00:0001:: 64:ff9b::10.0.0.5";
    let kinds = [private, loopback, shared, stand_in, public, never];
    for (source, reachable) in [
        ("127.0.0.1", vec![private, loopback, public]),
        ("::1", vec![private, loopback, public]),
        ("10.0.0.9", vec![private, public]),
        ("::ffff:10.0.0.9", vec![private, public]),
        ("fd12::9", vec![private, public]),
        ("100.64.0.9", vec![shared, public]),
        ("198.18.0.9", vec![stand_in, public]),
        ("8.8.4.4", vec![public]),
        ("169.254.169.254", vec![public]),
        ("100.100.100.200", vec![public]),
        ("fd00:ec2::254", vec![public]),
    ] {
        let policy = DestinationPolicy::of_source(Some(source.parse().unwrap()));
        for kind in kinds {
            for named in kind.split_whitespace() {
                let denied = policy.denies(named.parse().unwrap());
                assert_eq!(denied, !reachable.contains(&kind), "{source} names {named}");
            }
        }
    }
    let unknown = DestinationPolicy::of_source(None);
    assert_eq!(unknown, DestinationPolicy::Public);
}

/// A later hop never reaches more than an earlier one did.
#[test]
fn a_hop_only_narrows_what_may_be_reached() {
    let from = |source: &str| DestinationPolicy::of_source(Some(source.parse().unwrap()));
    let addresses = [
        "127.0.0.1",
        "10.0.0.5",
        "100.64.0.5",
        "198.18.0.5",
        "8.8.8.8",
        "169.254.169.254",
    ];
    for a in addresses {
        assert_eq!(DestinationPolicy::Configured.narrowed_to(from(a)), from(a));
        for b in addresses {
            let both = from(a).narrowed_to(from(b));
            for named in addresses.map(|named| named.parse().unwrap()) {
                let denied = from(a).denies(named) || from(b).denies(named);
                assert_eq!(both.denies(named), denied, "{a} then {b} names {named}");
            }
        }
    }
}

/// The shared range inside a NAT64 address, from every kind of source, and
/// every kind of NAT64 address from a source in the shared range. The other
/// pairs are in `oauth/client/judged_tests.rs`.
#[test]
fn a_sign_in_never_reaches_the_shared_range_through_nat64() {
    let shared = DestinationPolicy::of_source(Some([100, 64, 0, 1].into()));
    for policy in [
        DestinationPolicy::Configured,
        DestinationPolicy::Public,
        DestinationPolicy::Private,
        DestinationPolicy::of_source(Some([198, 18, 0, 1].into())),
        shared,
    ] {
        for named in ["64:ff9b::100.64.0.2", "64:ff9b::100.100.100.200"] {
            let denied = policy.denies_sign_in(named.parse().unwrap());
            assert!(denied, "{policy:?} {named}");
        }
    }
    for (named, denied) in [
        ("64:ff9b::8.8.8.8", false),
        ("64:ff9b::10.0.0.5", true),
        ("64:ff9b::127.0.0.1", true),
        ("64:ff9b::169.254.169.254", true),
        ("64:ff9b::168.63.129.16", true),
        ("64:ff9b::198.18.0.1", true),
        ("64:ff9b:1::1", true),
    ] {
        let judged = shared.denies_sign_in(named.parse().unwrap());
        assert_eq!(judged, denied, "{named}");
    }
}

fn url(text: &str) -> url::Url {
    url::Url::parse(text).unwrap()
}

#[test]
fn public_refuses_private_literals_in_every_spelling() {
    for literal in [
        "http://127.0.0.1:9/mcp",
        "ws://10.0.0.5/",
        "https://169.254.169.254/latest",
        "http://[::1]:9/mcp",
        "http://[::ffff:127.0.0.1]:9/mcp",
        "http://[::ffff:169.254.169.254]/",
        "http://[2002:7f00:1::]:9/mcp",
        "http://[fe80::1]/",
        "http://192.168.1.1/",
        "http://172.16.5.5/",
        "http://0.0.0.0/",
        // Parser-normalised spellings of 127.0.0.1: the host is checked after parsing.
        "http://2130706433/",
        "http://0x7f000001/",
        "http://127.1/",
        "http://0177.0.0.1/",
    ] {
        let error = DestinationPolicy::Public
            .check_literal(&url(literal))
            .expect_err(literal)
            .to_string();
        assert!(error.contains("SSRF blocked"), "{literal}: {error}");
    }
}

#[test]
fn public_passes_hostnames_and_public_literals() {
    for allowed in [
        "http://localhost:9/mcp",
        "https://mcp.example.com/",
        "http://8.8.8.8/",
    ] {
        DestinationPolicy::Public
            .check_literal(&url(allowed))
            .expect(allowed);
    }
}

#[test]
fn configured_checks_nothing() {
    DestinationPolicy::Configured
        .check_literal(&url("http://127.0.0.1:9/mcp"))
        .expect("standard keeps today's behaviour");
}

#[test]
fn posture_selects_the_policy() {
    assert_eq!(
        DestinationPolicy::for_posture(SecurityPosture::Hardened),
        DestinationPolicy::Public
    );
    assert_eq!(
        DestinationPolicy::for_posture(SecurityPosture::Standard),
        DestinationPolicy::Configured
    );
}

/// Row 13: what each policy denies. `Private` reaches exactly what `Public`
/// reaches plus loopback, RFC 1918 and unique-local; only an IPv4-mapped
/// address gets that allowance by its embedded IPv4.
#[test]
fn private_policy_denies() {
    use std::net::IpAddr;
    // (address, Public denies, Private denies)
    let table: &[(&str, bool, bool)] = &[
        ("8.8.8.8", false, false),
        ("127.0.0.1", true, false),
        ("10.0.0.1", true, false),
        ("172.16.0.1", true, false),
        ("172.31.255.255", true, false),
        ("172.32.0.1", false, false),
        ("192.168.1.1", true, false),
        ("169.254.169.254", true, true),
        ("169.254.0.1", true, true),
        ("100.64.0.1", true, true),
        ("0.0.0.0", true, true),
        ("::1", true, false),
        ("fd12:3456::1", true, false),
        ("fc00::1", true, false),
        ("fd00:ec2::254", true, true),
        ("fe80::1", true, true),
        ("::ffff:10.0.0.1", true, false),
        ("::ffff:169.254.169.254", true, true),
        ("::ffff:0:10.0.0.1", true, true),
        ("::ffff:0:8.8.8.8", true, true),
        ("::ffff:1:8.8.8.8", false, false),
        ("::10.0.0.1", true, true),
        ("::8.8.8.8", false, false),
        ("64:ff9b::a00:1", true, true),
        ("2002:a00:1::", true, true),
        ("2001:0:a00:1::", true, true),
        ("2606:4700::1111", false, false),
        ("168.63.129.16", true, true),
    ];
    for (text, public, private) in table {
        let addr: IpAddr = text.parse().unwrap();
        assert!(
            !DestinationPolicy::Configured.denies(addr),
            "Configured denies {text}"
        );
        assert_eq!(
            DestinationPolicy::Public.denies(addr),
            *public,
            "Public, {text}"
        );
        assert_eq!(
            DestinationPolicy::Private.denies(addr),
            *private,
            "Private, {text}"
        );
    }
    let literal = |text: &str| DestinationPolicy::Private.check_literal(&url(text));
    assert!(literal("http://10.0.0.1/").is_ok());
    assert!(literal("http://[fd00:ec2::254]/").is_err());
    assert!(literal("http://169.254.169.254/").is_err());
}

/// Row 13: the pinning resolver of a listed backend refuses a name that
/// resolves to the metadata address, and admits one that resolves to loopback.
#[tokio::test]
async fn private_pin_refuses_metadata_names() {
    use std::net::IpAddr;
    use std::pin::Pin;

    use reqwest::dns::Resolve as _;

    use crate::security::ssrf::{HostResolver, PinningResolver};

    struct Fixed(IpAddr);
    impl HostResolver for Fixed {
        fn lookup(
            &self,
            _host: &str,
        ) -> Pin<Box<dyn Future<Output = crate::Result<Vec<IpAddr>>> + Send + '_>> {
            let ip = self.0;
            Box::pin(async move { Ok(vec![ip]) })
        }
    }
    let resolve = |ip: &str| {
        let resolver = PinningResolver::new(Fixed(ip.parse().unwrap()))
            .with_policy(DestinationPolicy::Private);
        resolver.resolve("backend.internal".parse().unwrap())
    };
    let named = resolve("fd00:ec2::254")
        .await
        .err()
        .expect("metadata by name")
        .to_string();
    // A name's refusal never says what it resolved to: that would answer
    // internal DNS for the caller (MIK-7633 AC7 keeps it generic).
    assert!(
        !named.contains("metadata") && !named.contains("fd00"),
        "{named}"
    );
    assert!(
        resolve("169.254.169.254").await.is_err(),
        "link-local by name"
    );
    assert!(resolve("127.0.0.1").await.is_ok(), "loopback by name");

    // A sign-in's resolver reads the IPv4 address inside a NAT64 answer.
    let sign_in = |policy: DestinationPolicy, ip: &str| {
        let resolver = PinningResolver::new(Fixed(ip.parse().unwrap())).with_sign_in_policy(policy);
        resolver.resolve("login.example".parse().unwrap())
    };
    for policy in [
        DestinationPolicy::Configured,
        DestinationPolicy::Public,
        DestinationPolicy::Private,
    ] {
        let public = sign_in(policy, "64:ff9b::8.8.8.8").await;
        assert!(public.is_ok(), "{policy:?}");
        let private = sign_in(policy, "64:ff9b::10.0.0.5").await;
        assert!(private.is_err(), "{policy:?}");
    }
    // Every other caller keeps refusing the whole prefix.
    assert!(resolve("64:ff9b::8.8.8.8").await.is_err());
}

/// Row 13: at proxy time a listed backend's loopback URL passes and its
/// link-local one does not; every other backend keeps the full validation.
#[test]
fn listed_private_backend_tool_call_passes_proxy_check() {
    let check = |policy: DestinationPolicy, text: &str| policy.check_configured_url(text);
    assert!(check(DestinationPolicy::Private, "http://127.0.0.1:9/mcp").is_ok());
    assert!(check(DestinationPolicy::Private, "http://10.1.2.3/mcp").is_ok());
    assert!(check(DestinationPolicy::Private, "http://169.254.169.254/").is_err());
    assert!(check(DestinationPolicy::Private, "http://[fd00:ec2::254]/").is_err());
    assert!(check(DestinationPolicy::Public, "http://127.0.0.1:9/mcp").is_err());
    assert!(check(DestinationPolicy::Configured, "http://127.0.0.1:9/mcp").is_err());
    // A URL without a host is refused under `Private` too, as the full
    // validation refuses it.
    for hostless in ["file:///tmp/example", "localhost:8080/mcp"] {
        assert!(
            check(DestinationPolicy::Private, hostless).is_err(),
            "{hostless}"
        );
        assert!(
            check(DestinationPolicy::Public, hostless).is_err(),
            "{hostless}"
        );
    }
}

/// MIK-7633 AC7: a refused cloud metadata literal is named as one, under both
/// hardened policies, rather than as an ordinary private address. Another
/// private literal keeps the generic text.
#[test]
fn metadata_literal_refusal_names_the_metadata_service() {
    use DestinationPolicy::{Private, Public};
    for (policy, literal) in [
        (Public, "http://169.254.169.254/latest"),
        (Public, "http://[::ffff:169.254.169.254]/"),
        (Public, "http://[fd00:ec2::254]/"),
        (Private, "http://169.254.169.254/"),
        (Private, "http://[fd00:ec2::254]/"),
    ] {
        let error = policy
            .check_literal(&url(literal))
            .expect_err(literal)
            .to_string();
        assert!(
            error.contains("SSRF blocked") && error.contains("cloud metadata address"),
            "{policy:?} {literal}: {error}"
        );
    }
    let error = Public
        .check_literal(&url("http://10.0.0.5/"))
        .expect_err("a private literal")
        .to_string();
    assert!(
        error.contains("private/reserved address 10.0.0.5") && !error.contains("metadata"),
        "{error}"
    );
}
