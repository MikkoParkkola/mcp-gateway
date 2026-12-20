// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The way a macOS fetch reaches the allowlist proxy. The fetch profile can
//! only name "localhost and one port", so the gateway keeps one listener
//! pair, IPv4 and IPv6 loopback on the same port, for its whole life, and
//! one fetch slot behind it. The fetch that holds the slot attaches its
//! preview's proxy, and every connection is handed to that proxy's own
//! service unchanged.

use std::io;
use std::net::SocketAddr;

use super::AllowlistProxy;
use crate::preview_sandbox::Refusal;

// Stub: the listener pair is not built yet.

/// The listener pair and the fetch slot.
pub(crate) struct Front {
    addrs: Vec<SocketAddr>,
}

/// A fetch's hold on the slot, with its proxy attached; dropping it detaches.
pub(crate) struct Attached;

impl Front {
    /// Bind the pair.
    pub(crate) fn bind() -> io::Result<Self> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }

    /// The one port both listeners hold.
    pub(crate) fn port(&self) -> u16 {
        self.addrs.first().map_or(0, SocketAddr::port)
    }

    /// Each listener's own address.
    pub(crate) fn local_addrs(&self) -> &[SocketAddr] {
        &self.addrs
    }

    /// Take the slot, waiting until `deadline`, and attach `proxy`.
    pub(crate) async fn attach(
        &self,
        proxy: &AllowlistProxy,
        deadline: tokio::time::Instant,
    ) -> Result<Attached, Refusal> {
        let _ = (proxy, deadline);
        std::future::ready(()).await;
        Ok(Attached)
    }
}
