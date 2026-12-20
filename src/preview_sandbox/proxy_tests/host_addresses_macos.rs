// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The host's own addresses on macOS: the interface list's address and
//! netmask pairs become networks, an empty list is an error, and the live
//! source finds the loopback networks and a real interface.

use super::super::host_addresses_macos::owned;
use super::ip;

#[test]
fn a_netmask_becomes_the_prefix_length() {
    let got = owned([
        (ip("192.168.1.20"), Some(ip("255.255.255.0"))),
        (ip("fe80::1"), Some(ip("ffff:ffff:ffff:ffff::"))),
        (ip("127.0.0.1"), Some(ip("255.0.0.0"))),
    ])
    .expect("three addresses");
    assert_eq!(
        got,
        vec![
            (ip("192.168.1.20"), 24),
            (ip("fe80::1"), 64),
            (ip("127.0.0.1"), 8),
        ]
    );
}

#[test]
fn a_missing_or_foreign_netmask_means_the_one_address() {
    let got = owned([
        (ip("10.1.2.3"), None),
        (ip("2001:db8::5"), None),
        (ip("10.9.9.9"), Some(ip("ffff::"))),
        (ip("2001:db8::6"), Some(ip("255.255.0.0"))),
    ])
    .expect("four addresses");
    assert_eq!(
        got,
        vec![
            (ip("10.1.2.3"), 32),
            (ip("2001:db8::5"), 128),
            (ip("10.9.9.9"), 32),
            (ip("2001:db8::6"), 128),
        ]
    );
}

#[test]
fn an_interface_list_with_no_address_is_an_error() {
    assert!(
        owned(std::iter::empty()).is_err(),
        "an empty list would let the host's own public address through"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn the_live_source_finds_loopback_and_a_real_interface() {
    use super::super::Interfaces as _;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    let own = super::super::System
        .addresses()
        .expect("the interface list reads");
    assert!(
        own.contains(&(IpAddr::V4(Ipv4Addr::LOCALHOST), 8)),
        "no 127.0.0.1/8 in {own:?}"
    );
    // Each further check runs where the host has the thing it looks for,
    // found without the source under test.
    if std::net::TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).is_ok() {
        assert!(
            own.contains(&(IpAddr::V6(Ipv6Addr::LOCALHOST), 128)),
            "no ::1/128 in {own:?}"
        );
    }
    // A UDP connect sends nothing; it only picks the address the host would
    // send from toward a documentation address.
    let routed = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
        .and_then(|s| s.connect((Ipv4Addr::new(192, 0, 2, 1), 9)).map(|()| s))
        .and_then(|s| s.local_addr())
        .map(|a| a.ip());
    if let Some(addr) = routed
        .ok()
        .filter(|a| !a.is_unspecified() && !a.is_loopback())
    {
        assert!(
            own.iter().any(|(a, _)| *a == addr),
            "the host's outward address {addr} is missing from {own:?}"
        );
    }
    for (a, len) in &own {
        let width = if a.is_ipv4() { 32 } else { 128 };
        assert!(*len <= width, "{a}/{len} is past its family's width");
    }
}
