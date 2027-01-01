// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Which addresses a backend's sign-in may use.
//!
//! What a document may name depends on where the document itself came from, so
//! a public server cannot point the gateway at the operator's own network.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::ranges::{
    extract_ipv4_compatible, extract_ipv4_mapped, is_benchmarking, is_private_ipv4,
    is_private_ipv6, is_shared_address,
};

/// How far a sign-in request may reach. Each level contains the one before, so
/// the lower of two is what both allow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Reach {
    /// Public addresses.
    Public,
    /// And `198.18.0.0/15`, which some proxy tools answer for every name.
    StandIn,
    /// And this machine and the private networks, there also by plain http.
    Inside,
    /// The operator's own backend address: anything by https.
    Configured,
}

/// What kind of address one is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Public,
    StandIn,
    Inside,
    /// Link-local, cloud metadata and the other special ranges.
    Special,
    /// An IPv6 address that hides an IPv4 one that is not public.
    Hidden,
}

/// Metadata services inside ranges that otherwise count as inside.
pub(crate) const METADATA: [IpAddr; 2] = [
    IpAddr::V4(Ipv4Addr::new(100, 100, 100, 200)),
    IpAddr::V6(Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254)),
];

fn kind_v4(addr: Ipv4Addr) -> Kind {
    if METADATA.contains(&IpAddr::V4(addr)) {
        Kind::Special
    } else if addr.is_loopback() || addr.is_private() || is_shared_address(addr) {
        Kind::Inside
    } else if is_benchmarking(addr.octets()) {
        Kind::StandIn
    } else if is_private_ipv4(addr) {
        Kind::Special
    } else {
        Kind::Public
    }
}

fn kind_v6(addr: Ipv6Addr) -> Kind {
    if let Some(v4) = extract_ipv4_mapped(&addr) {
        return kind_v4(v4);
    }
    // The public NAT64 range: the translator connects to the address inside.
    if let [0x64, 0xff9b, 0, 0, 0, 0, high, low] = addr.segments() {
        let [a, b] = high.to_be_bytes();
        let [c, d] = low.to_be_bytes();
        return match kind_v4(Ipv4Addr::new(a, b, c, d)) {
            Kind::Public => Kind::Public,
            _ => Kind::Hidden,
        };
    }
    if let Some(v4) = extract_ipv4_compatible(&addr) {
        return match kind_v4(v4) {
            Kind::Public => Kind::Public,
            _ => Kind::Special,
        };
    }
    if METADATA.contains(&IpAddr::V6(addr)) {
        Kind::Special
    } else if addr.is_loopback() || addr.is_unique_local() {
        Kind::Inside
    } else if is_private_ipv6(addr) {
        Kind::Special
    } else {
        Kind::Public
    }
}

fn kind(addr: IpAddr) -> Kind {
    match addr {
        IpAddr::V4(v4) => kind_v4(v4),
        IpAddr::V6(v6) => kind_v6(v6),
    }
}

impl Reach {
    /// What a document may name that came over a connection to `peer`; an
    /// unknown peer counts as public.
    pub(crate) fn of_source(peer: Option<IpAddr>) -> Self {
        match peer.map(kind) {
            Some(Kind::Inside) => Self::Inside,
            Some(Kind::StandIn) => Self::StandIn,
            _ => Self::Public,
        }
    }

    /// Whether a request may go to `addr`, by https or by plain http.
    pub(crate) fn allows(self, addr: IpAddr, https: bool) -> bool {
        match kind(addr) {
            Kind::Inside => self >= Self::Inside,
            Kind::Public => https,
            Kind::StandIn => https && self >= Self::StandIn,
            Kind::Special => https && self == Self::Configured,
            Kind::Hidden => false,
        }
    }

    /// Those of a name's `addresses` a request may use, or none. By https one
    /// refused address refuses the name; plain http keeps the inside ones.
    pub(crate) fn narrow(self, addresses: Vec<IpAddr>, https: bool) -> Vec<IpAddr> {
        let allowed = |addr: &IpAddr| self.allows(*addr, https);
        if https && !addresses.iter().all(allowed) {
            return Vec::new();
        }
        addresses.into_iter().filter(allowed).collect()
    }
}

#[cfg(test)]
#[path = "destination_tests.rs"]
mod tests;
