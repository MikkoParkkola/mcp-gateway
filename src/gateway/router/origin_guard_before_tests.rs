// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The origin and host decisions as they were before `gateway_access` took
//! them over, kept to be compared with (ADR-036, `crate::access_oracle`).

use super::{
    OriginPolicy, canonical_authority, is_loopback_host, is_numeric_host, same_origin,
    strip_brackets, strip_port,
};

impl OriginPolicy {
    /// `true` when a browser-supplied `Origin` value is one this gateway answers to.
    #[must_use]
    pub(super) fn origin_allowed_before(
        &self,
        origin: &str,
        public: Option<&(String, String)>,
        request_authority: Option<&str>,
    ) -> bool {
        let candidate = origin.trim_end_matches('/').to_ascii_lowercase();
        // Canonical, not string equality: a browser omits the port when it is
        // the scheme default, so a gateway on port 80 or 443 would refuse its
        // own page against an allow-list entry that spells the port out. Used
        // for BOTH allow-list paths — the configured origins and `public_url` —
        // because one decision reached by two comparison rules is a decision
        // that can come out two ways.
        if self
            .allowed_origins
            .iter()
            .any(|allowed| same_origin(allowed, &candidate))
        {
            return true;
        }
        if public.is_some_and(|(_, public_origin)| same_origin(public_origin, &candidate)) {
            return true;
        }

        // A page served by this gateway on a non-loopback bind carries an Origin
        // naming the address it was fetched from, which no startup list can
        // enumerate. Admit a numeric one ONLY when it names the gateway this
        // request is addressed to.
        //
        // Admitting any numeric Origin does not work: an attacker can serve the
        // page from a public IP address, and the browser then sends that address
        // as the Origin. Matching it against the request's own authority is what
        // makes "the page this gateway served" checkable.
        if self.bind_is_loopback {
            return false;
        }
        let Some(authority) = request_authority else {
            return false;
        };
        let Ok(parsed) = url::Url::parse(&candidate) else {
            return false;
        };
        // Scheme must be the one this listener speaks. Same-socket cross-scheme
        // cannot really occur, but comparing it costs nothing and keeps the
        // check a full origin comparison rather than an authority one.
        if parsed.scheme() != self.listener_scheme {
            return false;
        }
        // An http(s) URL always has a host; `filter` folds that into the one
        // numeric-host refusal, so no separate hostless branch exists.
        let Some(origin_host) = parsed
            .host_str()
            .filter(|host| is_numeric_host(strip_brackets(host)))
        else {
            return false;
        };
        let default_port = if parsed.scheme() == "https" { 443 } else { 80 };
        let origin = canonical_authority(
            &format!("{}:{}", origin_host, parsed.port().unwrap_or(default_port)),
            default_port,
        );
        canonical_authority(authority, default_port) == origin
    }

    /// `true` when a `Host` value names this gateway.
    ///
    /// A rebound name arrives here as the attacker's hostname, which is neither
    /// loopback nor the configured public host.
    #[must_use]
    pub(super) fn host_allowed_before(
        &self,
        host: &str,
        public: Option<&(String, String)>,
    ) -> bool {
        let bare = strip_port(host);

        // A numeric host always reaches a non-loopback bind, whether or not a
        // public name is declared. An orchestrator probes a pod by address, and
        // a pod it cannot probe gets drained. Rebinding needs a NAME, so
        // admitting addresses costs nothing the gate was built to stop.
        if !self.bind_is_loopback && is_numeric_host(bare) {
            return true;
        }

        // Derived per request, never snapshotted: a public_url added by a
        // reload turns full gating on, and one removed returns to the numeric
        // rule rather than refusing everything.
        if !self.bind_is_loopback && public.is_none() {
            // A non-loopback bind answers to an address this process cannot
            // predict, so the name itself cannot be checked. The numeric form
            // still can be, and that is enough: DNS rebinding requires a
            // hostname to rebind, while a client reaching a bare gateway over
            // the network dials an address. Refusing names therefore closes the
            // rebinding path without refusing legitimate callers, and rebinding
            // is not a loopback-only threat — it reaches any address the
            // victim's browser can.
            return is_numeric_host(bare);
        }

        if is_loopback_host(bare) {
            return true;
        }
        public.is_some_and(|(public_host, _)| public_host.eq_ignore_ascii_case(bare))
    }
}
