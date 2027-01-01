// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
use std::net::IpAddr;

use super::Reach::{self, Configured, Inside, Public, StandIn};

fn ip(addr: &str) -> IpAddr {
    addr.parse().unwrap()
}

/// Per address, the lowest level that reaches it by https, and by http.
#[test]
fn each_address_needs_its_level() {
    let rows: [(&str, Option<Reach>, Option<Reach>); 22] = [
        ("8.8.8.8", Some(Public), None),
        ("2001:4860:4860::8888", Some(Public), None),
        ("::ffff:8.8.8.8", Some(Public), None),
        ("64:ff9b::8.8.8.8", Some(Public), None),
        ("198.18.0.1", Some(StandIn), None),
        ("127.0.0.1", Some(Inside), Some(Inside)),
        ("::1", Some(Inside), Some(Inside)),
        ("10.0.0.5", Some(Inside), Some(Inside)),
        ("::ffff:10.0.0.5", Some(Inside), Some(Inside)),
        ("100.64.0.1", Some(Inside), Some(Inside)),
        ("fd12::1", Some(Inside), Some(Inside)),
        ("100.100.100.200", Some(Configured), None),
        ("fd00:ec2::254", Some(Configured), None),
        ("169.254.169.254", Some(Configured), None),
        ("168.63.129.16", Some(Configured), None),
        ("::10.0.0.5", Some(Configured), None),
        ("64:ff9b:1::1", Some(Configured), None),
        ("64:ff9b::10.0.0.5", None, None),
        ("64:ff9b::127.0.0.1", None, None),
        ("64:ff9b::169.254.169.254", None, None),
        ("64:ff9b::100.100.100.200", None, None),
        ("64:ff9b::168.63.129.16", None, None),
    ];
    for (addr, https, http) in rows {
        for level in [Public, StandIn, Inside, Configured] {
            for (secure, needed) in [(true, https), (false, http)] {
                assert_eq!(
                    level.allows(ip(addr), secure),
                    needed.is_some_and(|needed| level >= needed),
                    "{addr} at {level:?}, https {secure}"
                );
            }
        }
    }
}

/// A document's rights follow from the connection it came over.
#[test]
fn a_source_gives_no_more_than_its_own_network() {
    for (peer, level) in [
        (None, Public),
        (Some("8.8.8.8"), Public),
        (Some("169.254.169.254"), Public),
        (Some("100.100.100.200"), Public),
        (Some("64:ff9b::10.0.0.5"), Public),
        (Some("198.18.0.1"), StandIn),
        (Some("127.0.0.1"), Inside),
        (Some("192.168.1.2"), Inside),
    ] {
        assert_eq!(Reach::of_source(peer.map(ip)), level, "{peer:?}");
    }
}

/// A name with a public and a private address: plain http uses the private one
/// alone, https refuses the name unless both are allowed.
#[test]
fn a_mixed_name_is_narrowed_only_for_http() {
    let mixed = vec![ip("8.8.8.8"), ip("10.0.0.5")];
    assert_eq!(Inside.narrow(mixed.clone(), false), [ip("10.0.0.5")]);
    assert_eq!(Inside.narrow(mixed.clone(), true), mixed);
    assert!(Public.narrow(mixed.clone(), true).is_empty());
    assert!(Public.narrow(mixed, false).is_empty());
    let hidden = vec![ip("64:ff9b::10.0.0.5")];
    assert!(Configured.narrow(hidden, true).is_empty());
}
