// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The host's own addresses on macOS, read from the system's interface list
//! at each CONNECT, so the proxy can refuse a registry name that resolves to
//! one of them.

use std::io;
use std::net::IpAddr;

use super::Owned;

/// Each interface address with its prefix length, from the address and its
/// netmask as the interface list gives them.
pub(super) fn owned(
    entries: impl IntoIterator<Item = (IpAddr, Option<IpAddr>)>,
) -> io::Result<Vec<Owned>> {
    // Stub: the conversion is not written yet.
    Ok(entries
        .into_iter()
        .take(0)
        .map(|(addr, _)| (addr, 0))
        .collect())
}

#[cfg(target_os = "macos")]
impl super::Interfaces for super::System {
    fn addresses(&self) -> io::Result<Vec<Owned>> {
        // Stub: the interface list is not read yet.
        owned(std::iter::empty())
    }
}
