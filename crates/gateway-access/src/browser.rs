// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Which browser requests the gateway answers. A web page can reach a
//! loopback port by pointing a name it owns at 127.0.0.1 (DNS rebinding) or by
//! posting across origins; both show in the headers a browser always sends.

#[cfg(verus_only)]
use vstd::prelude::*;

/// What a request's `Origin` header names. Absent means no browser script
/// sent it, which is a separate case for the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_only, verus_verify)]
pub struct OriginFacts {
    /// One of the gateway's own loopback origins.
    pub own_loopback: bool,
    /// The configured public address.
    pub public: bool,
    /// The hosted sign-in origin, on a path it is admitted for.
    pub hosted: bool,
    /// The gateway listens on loopback only.
    pub bind_is_loopback: bool,
    /// A numeric address on the listener's own scheme that is exactly the
    /// address this request was sent to.
    pub same_numeric_address: bool,
}

/// What a request's `Host` names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_only, verus_verify)]
pub struct HostFacts {
    /// An IP address rather than a name.
    pub numeric: bool,
    /// `localhost` or a loopback address.
    pub loopback: bool,
    /// Whether it is the configured public host; `None` when none is set.
    pub public: Option<bool>,
    /// The hosted sign-in host, on a path it is admitted for.
    pub hosted: bool,
    /// The gateway listens on loopback only.
    pub bind_is_loopback: bool,
}

/// A browser's `Sec-Fetch-Site` value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_only, verus_verify)]
pub enum FetchSite {
    /// `same-origin`: the gateway's own page.
    SameOrigin,
    /// `none`: the person navigated there.
    Navigation,
    /// Anything else, unreadable values included.
    Other,
}

#[cfg(verus_only)]
verus! {

pub open spec fn origin_known(facts: OriginFacts) -> bool {
    facts.own_loopback || facts.public || facts.hosted || (!facts.bind_is_loopback
        && facts.same_numeric_address)
}

pub open spec fn host_known(facts: HostFacts) -> bool {
    if facts.hosted {
        true
    } else if facts.bind_is_loopback {
        facts.loopback || facts.public == Some(true)
    } else {
        facts.numeric || (facts.public.is_some() && (facts.loopback || facts.public == Some(true)))
    }
}

}

/// Whether the gateway answers a request whose `Origin` names this.
#[must_use]
#[cfg_attr(verus_only, verus_spec(yes =>
    ensures yes == origin_known(facts),
))]
pub fn origin_admitted(facts: OriginFacts) -> bool {
    if facts.own_loopback || facts.public || facts.hosted {
        return true;
    }
    !facts.bind_is_loopback && facts.same_numeric_address
}

/// Whether the gateway answers a request addressed to this host. On a bind
/// that is not loopback and with no public address set, only a numeric
/// address: rebinding needs a name.
#[must_use]
#[cfg_attr(verus_only, verus_spec(yes =>
    ensures yes == host_known(facts),
))]
pub fn host_admitted(facts: HostFacts) -> bool {
    if facts.hosted {
        return true;
    }
    if !facts.bind_is_loopback && facts.numeric {
        return true;
    }
    match facts.public {
        None => facts.bind_is_loopback && facts.loopback,
        Some(names_it) => facts.loopback || names_it,
    }
}

/// Whether the gateway answers a request the browser describes this way.
/// `hosted_return` is the sign-in provider's redirect back to the hosted page.
#[must_use]
#[cfg_attr(verus_only, verus_spec(yes =>
    ensures yes == (site != FetchSite::Other || hosted_return),
))]
pub fn fetch_site_admitted(site: FetchSite, hosted_return: bool) -> bool {
    match site {
        FetchSite::SameOrigin | FetchSite::Navigation => true,
        FetchSite::Other => hosted_return,
    }
}
