// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The host's own addresses on macOS, read from the system's interface list
//! at each CONNECT, so the proxy can refuse a registry name that resolves to
//! one of them.

use std::io;
use std::net::IpAddr;

use super::Owned;

/// Each interface address with its prefix length, from the address and its
/// netmask as the interface list gives them. An empty list is an error: a
/// running host always has its loopback addresses, so an empty answer means
/// the read went wrong, and treating it as "no own addresses" would admit a
/// registry name that resolves to the host's own public address.
pub(super) fn owned(
    entries: impl IntoIterator<Item = (IpAddr, Option<IpAddr>)>,
) -> io::Result<Vec<Owned>> {
    let owned: Vec<Owned> = entries
        .into_iter()
        .map(|(addr, mask)| (addr, prefix(addr, mask)))
        .collect();
    if owned.is_empty() {
        return Err(io::Error::other("the interface list holds no address"));
    }
    Ok(owned)
}

/// The netmask's leading one bits. A missing netmask, or one of the other
/// family, means the one address. A netmask with holes counts only its
/// leading ones, which makes the network wider: an over-denial, never an
/// admission.
fn prefix(addr: IpAddr, mask: Option<IpAddr>) -> u8 {
    let ones = match (addr, mask) {
        (IpAddr::V4(_), Some(IpAddr::V4(m))) => u32::from(m).leading_ones(),
        (IpAddr::V6(_), Some(IpAddr::V6(m))) => u128::from(m).leading_ones(),
        (IpAddr::V4(_), _) => 32,
        (IpAddr::V6(_), _) => 128,
    };
    // At most 128, so it always fits.
    u8::try_from(ones).unwrap_or(u8::MAX)
}

/// The system's interface list, read at each call (never cached); a failed
/// read refuses the CONNECT. Entries of other families (link-layer) carry no
/// IP address and are skipped.
#[cfg(target_os = "macos")]
impl super::Interfaces for super::System {
    fn addresses(&self) -> io::Result<Vec<Owned>> {
        let list = nix::ifaddrs::getifaddrs().map_err(io::Error::from)?;
        owned(list.filter_map(|entry| {
            let addr = ip(entry.address.as_ref()?)?;
            Some((addr, entry.netmask.as_ref().and_then(ip)))
        }))
    }
}

/// An IPv4 or IPv6 socket address's IP; `None` for any other family.
#[cfg(target_os = "macos")]
fn ip(storage: &nix::sys::socket::SockaddrStorage) -> Option<IpAddr> {
    storage
        .as_sockaddr_in()
        .map(|a| IpAddr::V4(a.ip()))
        .or_else(|| storage.as_sockaddr_in6().map(|a| IpAddr::V6(a.ip())))
}
