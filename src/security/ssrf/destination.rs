// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Where a configured backend connection may go (`security.posture`).
//!
//! `Configured` is the `standard` behaviour: the operator's backend URLs are
//! trusted and connected as written. `Public` is `hardened`: every address a
//! backend connection reaches must clear the deny list, so hostnames are
//! resolved once and pinned (`pinned_client_builder`), and IP literals, which
//! never reach a resolver, are checked by [`DestinationPolicy::check_literal`]
//! wherever a URL is about to be used: transport start, and every URL an
//! OAuth authorization server advertises (its base, token and registration
//! endpoints, and every redirect hop). A new OAuth fetch joins that list.
//!
//! `Private` is `hardened` for a backend named in
//! `security.hardened.private_backends`: as `Public`, except that loopback,
//! RFC 1918 and unique-local addresses are reachable. Link-local, and
//! [`ALWAYS_DENIED`], never are. Every check asks [`DestinationPolicy::denies`].

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::SSRF_BLOCKED;
use crate::security::posture::SecurityPosture;
use crate::{Error, Result};

/// Never reachable, even inside a range `Private` allows: the AWS IPv6
/// instance-metadata service, inside `fc00::/7` (operator decision 8).
pub(crate) const ALWAYS_DENIED: [IpAddr; 1] = [IpAddr::V6(Ipv6Addr::new(
    0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254,
))];

/// Destination policy for one backend's outbound connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DestinationPolicy {
    /// Connect as configured; nothing pinned (`standard`).
    Configured,
    /// Only public addresses; names pinned, literals checked (`hardened`).
    Public,
    /// As `Public`, plus loopback, RFC 1918 and unique-local (`hardened`, a
    /// backend listed in `security.hardened.private_backends`).
    Private,
    /// As `Public`, plus one kind of internal network: what a document served
    /// from that network may name ([`Self::of_source`]).
    Near(Network),
}

/// A kind of internal network other than this machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Network {
    /// RFC 1918 and unique-local.
    Private,
    /// `100.64.0.0/10`, which overlay networks hand out.
    Shared,
    /// `198.18.0.0/15`, which some proxy tools answer for every name.
    StandIn,
}

impl DestinationPolicy {
    /// What a document served from `peer` may name: public addresses, and the
    /// kind of internal network it came from. This machine may also name the
    /// private network. An unknown peer counts as public.
    pub(crate) fn of_source(peer: Option<IpAddr>) -> Self {
        match peer.map(|addr| (addr, network_of(addr))) {
            Some((addr, _)) if ALWAYS_DENIED.contains(&addr) => Self::Public,
            Some((_, Some(network))) => Self::Near(network),
            Some((addr, None)) if private_reachable(addr) => Self::Private,
            _ => Self::Public,
        }
    }

    /// The addresses both policies reach. `Configured` is no judgement yet,
    /// so the other one stands.
    pub(crate) fn narrowed_to(self, other: Self) -> Self {
        match (self, other) {
            (Self::Configured, only) | (only, Self::Configured) => only,
            (a, b) if a == b => a,
            (Self::Private, near @ Self::Near(Network::Private))
            | (near @ Self::Near(Network::Private), Self::Private) => near,
            _ => Self::Public,
        }
    }

    /// The policy a posture puts on configured backends.
    pub(crate) fn for_posture(posture: SecurityPosture) -> Self {
        match posture {
            SecurityPosture::Hardened => Self::Public,
            _ => Self::Configured,
        }
    }

    /// The policy one backend runs under, given the posture's policy and
    /// whether the backend is listed in `security.hardened.private_backends`:
    /// a listed backend may reach private addresses under `Public`; under any
    /// other policy the listing changes nothing. The one place this is decided,
    /// for the registry's stamp and for `doctor`'s redirect verdict.
    pub(crate) fn for_backend(self, listed_private: bool) -> Self {
        if self == Self::Public && listed_private {
            Self::Private
        } else {
            self
        }
    }

    /// Whether a connection under this policy may not reach `addr`.
    pub(crate) fn denies(self, addr: IpAddr) -> bool {
        match self {
            Self::Configured => false,
            Self::Public => super::is_private_or_reserved(addr),
            Self::Private => {
                ALWAYS_DENIED.contains(&addr)
                    || (super::is_private_or_reserved(addr) && !private_reachable(addr))
            }
            Self::Near(network) => {
                ALWAYS_DENIED.contains(&addr)
                    || (super::is_private_or_reserved(addr) && network_of(addr) != Some(network))
            }
        }
    }

    /// [`Self::denies`] for the requests of a backend's sign-in, which also
    /// work on a network that reaches IPv4 only through NAT64. There every
    /// public IPv4 server has an address in `64:ff9b::/96`, so such an address
    /// is judged by the IPv4 address in it. The prefix may not carry a
    /// non-public one, so that is refused under every policy.
    pub(crate) fn denies_sign_in(self, addr: IpAddr) -> bool {
        match nat64_embedded(addr) {
            Some(v4) => super::is_private_or_reserved(IpAddr::V4(v4)),
            None => self.denies(addr),
        }
    }

    /// Refuse `url` when its host is an IP literal this policy denies.
    /// A hostname passes: the pinning resolver checks what it resolves to.
    ///
    /// # Errors
    ///
    /// `Error::Protocol("{SSRF_BLOCKED}: ...")` (-32600).
    pub(crate) fn check_literal(self, url: &url::Url) -> Result<()> {
        self.literal_refusal(url)
            .map_or(Ok(()), |refused| Err(Error::Protocol(refused)))
    }

    /// The bare `"{SSRF_BLOCKED}: ..."` refusal for `url`, or `None` when
    /// [`Self::check_literal`] lets it pass. A caller that needs the message
    /// without the error's `Display` prefix reads it here, so no other error
    /// kind has to be handled.
    pub(crate) fn literal_refusal(self, url: &url::Url) -> Option<String> {
        let host = url.host_str()?;
        match host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<IpAddr>()
        {
            Ok(addr) if self.denies(addr) => Some(format!(
                "{SSRF_BLOCKED}: host targets {}",
                super::denied_address(addr)
            )),
            _ => None,
        }
    }
}

impl DestinationPolicy {
    /// The proxy-time check of a configured backend URL (with
    /// `trust_configured_backends` off). A backend listed in
    /// `security.hardened.private_backends` is held to its own policy, or it
    /// would connect and then have every call refused; every other backend
    /// keeps the full URL validation.
    ///
    /// # Errors
    ///
    /// `Error::Protocol("{SSRF_BLOCKED}: ...")` (-32600), or an invalid URL.
    pub(crate) fn check_configured_url(self, url: &str) -> Result<()> {
        match self {
            Self::Private => {
                let parsed = url::Url::parse(url)
                    .map_err(|e| Error::Protocol(format!("SSRF check: invalid URL: {e}")))?;
                if parsed.host_str().is_none() {
                    return Err(Error::Protocol("SSRF check: URL has no host".to_string()));
                }
                self.check_literal(&parsed)
            }
            Self::Configured | Self::Public | Self::Near(_) => super::validate_url_not_ssrf(url),
        }
    }
}

/// The IPv4 address inside `addr` when it is in NAT64's well-known prefix
/// `64:ff9b::/96`; the local-use prefix `64:ff9b:1::/48` is not.
fn nat64_embedded(addr: IpAddr) -> Option<Ipv4Addr> {
    match addr {
        IpAddr::V6(v6) => match v6.octets() {
            [0, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0, a, b, c, d] => {
                Some(Ipv4Addr::new(a, b, c, d))
            }
            _ => None,
        },
        IpAddr::V4(_) => None,
    }
}

/// The internal network `addr` is on; `None` for this machine and for every
/// address no document may name. Only an IPv4-mapped address is judged by the
/// IPv4 it embeds, as in [`private_reachable`].
fn network_of(addr: IpAddr) -> Option<Network> {
    let v4 = match addr {
        IpAddr::V4(v4) => Some(v4),
        IpAddr::V6(v6) => v6.to_ipv4_mapped(),
    };
    if private_reachable(addr) {
        let loopback = v4.map_or_else(|| addr.is_loopback(), |v4| v4.is_loopback());
        return (!loopback).then_some(Network::Private);
    }
    match v4?.octets() {
        // A cloud's metadata service, inside the shared range.
        [100, 100, 100, 200] => None,
        [100, second, ..] if second & 0xC0 == 64 => Some(Network::Shared),
        [198, 18 | 19, ..] => Some(Network::StandIn),
        _ => None,
    }
}

/// What `Private` reaches beyond `Public`: loopback, RFC 1918 and unique-local.
/// Only an IPv4-mapped address is judged by the IPv4 it embeds; every other
/// encoding (compatible, NAT64, 6to4, Teredo) stays denied.
pub(super) fn private_reachable(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private(),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => v4.is_loopback() || v4.is_private(),
            None => v6.is_loopback() || v6.segments()[0] & 0xFE00 == 0xFC00,
        },
    }
}

#[cfg(tp4)]
#[cfg(test)]
#[path = "destination_tests.rs"]
mod tests;
