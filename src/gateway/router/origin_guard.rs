// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Origin and Host validation for the gateway's HTTP surface (CWE-346).
//!
//! The gateway binds loopback, which stops remote callers and nothing else. A
//! web page reaches a loopback port two ways: by rebinding a hostname to
//! 127.0.0.1, or by a cross-origin POST that skips preflight because the MCP
//! handler reads its body without requiring a JSON content type.
//!
//! The asymmetry this gate rests on: a browser always attaches `Origin` to a
//! scripted request, and a non-browser MCP client never does. So an absent
//! `Origin` is allowed and a present one must be known. `Host` is checked the
//! same way, which is what refuses a rebound name when the browser suppresses
//! `Origin`.
//!
//! This gate stops browsers. It does nothing about a process running as the
//! same user, which needs a credential to stop; see [`super::super::auth::anonymous_client`].

use crate::error::rpc_codes::INVALID_REQUEST;
use std::sync::Arc;

use tracing::warn;

use axum::{
    body::Body,
    extract::State,
    http::{Request, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};

use gateway_access::browser::{
    FetchSite, HostFacts, OriginFacts, fetch_site_admitted, host_admitted, origin_admitted,
};

use super::well_known::is_loopback_host;

/// Origins and hosts this gateway answers to, snapshotted at startup.
///
/// `server.host`/`port` are restart-required, so a snapshot cannot drift from
/// the live listener.
///
/// There is deliberately no operator allow-list of extra browser origins, and
/// not for the reason it first appears. Saying such a list would be inert
/// because this gate serves no CORS preflight is WRONG: a form POST is a
/// simple request and skips the preflight entirely, which is the very shape
/// this gate exists to refuse. An allow-list would therefore be a real grant —
/// every page on that origin could drive the gateway with whatever credentials
/// it holds. Serve the page from the gateway's own origin, or use a
/// non-browser client.
#[derive(Clone)]
pub struct OriginPolicy {
    allowed_origins: Vec<String>,
    /// Live config, read per request for `server.public_url`.
    ///
    /// `public_url` is hot-reloadable and the RFC 9728 metadata handler already
    /// reads it live, so snapshotting it here would refuse the very origin the
    /// gateway advertises after an operator reloads a changed value.
    live_config: Arc<crate::config_reload::LiveConfig>,
    /// Whether the bind address is loopback. Restart-required, so a snapshot
    /// cannot drift from the listener.
    ///
    /// Whether `Host` can be judged at all is derived from this AND the current
    /// `public_url`, per request, never snapshotted. A gateway that started with
    /// a `public_url` and had it removed by a reload would otherwise keep gating
    /// with nothing left to gate against, and refuse every request.
    bind_is_loopback: bool,
    /// Scheme this listener speaks, so an Origin is compared as a full origin
    /// rather than only an authority.
    listener_scheme: &'static str,
    /// `accounts.hosted`, admitted only under `/accounts/v1/` (see `hosted`).
    hosted: Option<hosted::HostedOrigin>,
}

/// Every spelling a browser could legitimately use to reach this listener on
/// loopback, including the configured address itself when it is a loopback
/// one: a bind on 127.0.0.2 is served at 127.0.0.2, and its own page is
/// same-origin only there. One scheme: the one this listener actually speaks.
/// Listing both would admit an origin nothing can serve.
fn loopback_origins(tls: bool, port: u16, host: &str) -> Vec<String> {
    let scheme = if tls { "https" } else { "http" };
    let mut origins = vec![
        format!("{scheme}://127.0.0.1:{port}"),
        format!("{scheme}://localhost:{port}"),
        format!("{scheme}://[::1]:{port}"),
    ];
    if is_loopback_host(host) {
        let bracketed = if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]")
        } else {
            host.to_string()
        };
        let configured = format!("{scheme}://{bracketed}:{port}").to_ascii_lowercase();
        if !origins.contains(&configured) {
            origins.push(configured);
        }
    }
    origins
}

/// The sign-in form's own origin.
///
/// When `public_url` is set, only that origin: a loopback address the guard
/// still admits is not the page a browser signed in from. An unparseable
/// `public_url` admits nothing. `public_url` is read live, as the guard reads
/// it. Otherwise a loopback origin of the running listener, on a loopback bind
/// or on a wildcard one (which serves loopback too); on any other bind, none.
/// Host, port and TLS come from the running config, not a reloaded file's:
/// they are restart-only, and the listener still serves the old values until
/// a restart. Compared by [`same_origin`], so a default port written out and
/// one a browser omits are the same origin.
#[cfg(feature = "webui")]
pub(crate) fn admits_signin(live_config: &crate::config_reload::LiveConfig, origin: &str) -> bool {
    let candidate = origin.trim_end_matches('/').to_ascii_lowercase();
    if let Some(url) = live_config.get().server.public_url.as_deref() {
        let Ok(parsed) = url::Url::parse(url) else {
            return false;
        };
        let public_origin = parsed.origin().ascii_serialization().to_ascii_lowercase();
        return same_origin(&public_origin, &candidate);
    }
    let running = live_config.running();
    let host = running.server.host.as_str();
    if !is_loopback_host(host) && !super::is_wildcard_bind(host) {
        return false;
    }
    loopback_origins(running.mtls.enabled, running.server.port, host)
        .iter()
        .any(|allowed| same_origin(allowed, &candidate))
}

impl OriginPolicy {
    /// Build the policy from the live config.
    ///
    /// The only constructor, deliberately. Bind host and port are snapshotted
    /// because they are restart-required; `public_url` is read per request
    /// because it is not. A second constructor taking a bare `ServerConfig`
    /// would have to drop the live view, and silently lose `public_url` with it.
    #[must_use]
    pub fn from_live(live_config: &Arc<crate::config_reload::LiveConfig>) -> Self {
        let full = live_config.get();
        let tls = full.mtls.enabled;
        let config = &full.server;
        let port = config.port;
        // Every spelling of the loopback bind a browser could legitimately use.
        let allowed_origins: Vec<String> = if is_loopback_host(&config.host) {
            loopback_origins(tls, port, &config.host)
        } else {
            Vec::new()
        };

        Self {
            allowed_origins,
            live_config: Arc::clone(live_config),
            bind_is_loopback: is_loopback_host(&config.host),
            listener_scheme: if tls { "https" } else { "http" },
            hosted: hosted::HostedOrigin::from_config(&full),
        }
    }

    /// Host and origin of `server.public_url` in one live snapshot.
    ///
    /// Taken ONCE per request and handed to both checks. Reading it separately
    /// per check lets a reload land between them, so `Origin` would be judged
    /// against the old value and `Host` against the new — a window in which
    /// neither answer describes a configuration that ever existed.
    fn public_url_parts(&self) -> Option<(String, String)> {
        let config = self.live_config.get();
        let url = config.server.public_url.as_deref()?;
        let parsed = url::Url::parse(url).ok()?;
        let host = parsed.host_str()?.to_ascii_lowercase();
        Some((
            host,
            parsed.origin().ascii_serialization().to_ascii_lowercase(),
        ))
    }

    /// What a browser-supplied `Origin` value names. `hosted` is whether it is
    /// the hosted sign-in origin on a path that may use it.
    ///
    /// Which of these are let in is `gateway_access`'s decision (ADR-036).
    fn origin_facts(
        &self,
        origin: &str,
        public: Option<&(String, String)>,
        request_authority: Option<&str>,
        hosted: bool,
    ) -> OriginFacts {
        let candidate = origin.trim_end_matches('/').to_ascii_lowercase();
        OriginFacts {
            // Canonical, not string equality: a browser omits the port when it
            // is the scheme default, so a gateway on port 80 or 443 would
            // refuse its own page against an allow-list entry that spells the
            // port out. Used for BOTH allow-list paths, because one decision
            // reached by two comparison rules can come out two ways.
            own_loopback: self
                .allowed_origins
                .iter()
                .any(|allowed| same_origin(allowed, &candidate)),
            public: public.is_some_and(|(_, public_origin)| same_origin(public_origin, &candidate)),
            hosted,
            bind_is_loopback: self.bind_is_loopback,
            same_numeric_address: request_authority
                .is_some_and(|authority| self.is_numeric_address(&candidate, authority)),
        }
    }

    /// Whether `origin` is a numeric address on this listener's scheme, and
    /// exactly the `authority` the request is addressed to.
    ///
    /// A page served by this gateway on a non-loopback bind carries an Origin
    /// naming the address it was fetched from, which no startup list can
    /// enumerate. Admitting any numeric Origin does not work: an attacker can
    /// serve the page from a public IP address, and the browser then sends
    /// that address as the Origin. Matching it against the request's own
    /// authority is what makes "the page this gateway served" checkable.
    fn is_numeric_address(&self, origin: &str, authority: &str) -> bool {
        let Ok(parsed) = url::Url::parse(origin) else {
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

    /// `true` when a browser-supplied `Origin` value is one this gateway answers to.
    #[must_use]
    fn origin_allowed(
        &self,
        origin: &str,
        public: Option<&(String, String)>,
        request_authority: Option<&str>,
        hosted: bool,
    ) -> bool {
        let admitted =
            origin_admitted(self.origin_facts(origin, public, request_authority, hosted));
        #[cfg(test)]
        crate::access_oracle::same(
            "browser_origin",
            &admitted,
            &(self.origin_allowed_before(origin, public, request_authority) || hosted),
        );
        admitted
    }

    /// `true` when a `Host` value names this gateway. `hosted` is whether it is
    /// the hosted sign-in host on a path that may use it.
    ///
    /// A rebound name arrives here as the attacker's hostname, which is neither
    /// loopback nor the configured public host. On a non-loopback bind with no
    /// public name, the name itself cannot be checked, but rebinding requires
    /// one, so only a numeric address is let in; and a numeric address always
    /// is there, because an orchestrator probes a pod by address. Whether a
    /// public name is set is read per request, never snapshotted.
    #[must_use]
    fn host_allowed(&self, host: &str, public: Option<&(String, String)>, hosted: bool) -> bool {
        let bare = strip_port(host);
        let admitted = host_admitted(HostFacts {
            numeric: is_numeric_host(bare),
            loopback: is_loopback_host(bare),
            public: public.map(|(public_host, _)| public_host.eq_ignore_ascii_case(bare)),
            hosted,
            bind_is_loopback: self.bind_is_loopback,
        });
        #[cfg(test)]
        crate::access_oracle::same(
            "browser_host",
            &admitted,
            &(self.host_allowed_before(host, public) || hosted),
        );
        admitted
    }

    /// `true` when a browser's `Sec-Fetch-Site` value describes a request this
    /// gateway should answer. `hosted_return` is the sign-in provider's
    /// redirect back to the hosted page.
    ///
    /// Browsers attach Fetch Metadata to every request, including the no-CORS
    /// GET that the Fetch standard omits `Origin` from. That GET is how a
    /// hostile page would otherwise slip through the absent-Origin allowance
    /// and open an SSE session on `/mcp`.
    ///
    /// `none` is a user-initiated navigation, which cannot carry a payload
    /// from another site. `same-origin` is the gateway's own page.
    #[must_use]
    fn fetch_site_allowed(site: &str, hosted_return: bool) -> bool {
        let admitted = fetch_site_admitted(
            match site {
                "same-origin" => FetchSite::SameOrigin,
                "none" => FetchSite::Navigation,
                _ => FetchSite::Other,
            },
            hosted_return,
        );
        #[cfg(test)]
        crate::access_oracle::same(
            "browser_fetch_site",
            &admitted,
            &(matches!(site, "same-origin" | "none") || hosted_return),
        );
        admitted
    }
}

/// `true` when two origin strings name the same origin.
///
/// Compares scheme, host and effective port after parsing, so an omitted
/// default port and an explicit one are equal and IPv6 spellings agree.
fn same_origin(a: &str, b: &str) -> bool {
    let parts = |o: &str| {
        let u = url::Url::parse(o).ok()?;
        let host = u.host_str()?.to_string();
        let default = if u.scheme() == "https" { 443 } else { 80 };
        let host = strip_brackets(&host)
            .parse::<std::net::IpAddr>()
            .map_or_else(|_| host.to_ascii_lowercase(), |ip| ip.to_string());
        Some((u.scheme().to_string(), host, u.port().unwrap_or(default)))
    };
    match (parts(a), parts(b)) {
        (Some(x), Some(y)) => x == y,
        _ => false,
    }
}

/// Canonical (host, port) of an authority, for comparison.
///
/// The host is normalised through `IpAddr` when it parses as one, so bracketed
/// and unbracketed IPv6, and long-hand and compressed forms of the same
/// address, compare equal. A hand-rolled string comparison got all three wrong.
fn canonical_authority(authority: &str, default_port: u16) -> (String, u16) {
    let bare = strip_brackets(strip_port(authority));
    let host = bare
        .parse::<std::net::IpAddr>()
        .map_or_else(|_| bare.to_ascii_lowercase(), |ip| ip.to_string());
    let port = authority
        .rsplit_once(':')
        .filter(|(head, _)| !head.ends_with(':') && !authority.ends_with(']'))
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .unwrap_or(default_port);
    (host, port)
}

/// Strip the brackets from an IPv6 literal, leaving anything else alone.
pub(crate) fn strip_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host)
}

/// `true` when `host` is a bare IP address rather than a name.
///
/// An IPv6 literal arrives bracketed and parses only once the brackets are off.
fn is_numeric_host(host: &str) -> bool {
    strip_brackets(host).parse::<std::net::IpAddr>().is_ok()
}

/// Strip a `:port` suffix, leaving an IPv6 literal's brackets intact.
fn strip_port(host: &str) -> &str {
    if host.starts_with('[') {
        // `[::1]:39400` -> `[::1]`
        return host.find(']').map_or(host, |i| &host[..=i]);
    }
    host.rsplit_once(':').map_or(host, |(h, _)| h)
}

/// Refuse a request whose `Origin` or `Host` does not name this gateway.
pub async fn origin_guard_middleware(
    State(policy): State<Arc<OriginPolicy>>,
    request: Request<Body>,
    next: Next,
) -> Response {
    let headers = request.headers();

    // A header that is not valid UTF-8 cannot be compared, so it is refused
    // rather than skipped: an unreadable value must not read as absent.
    let path = request.uri().path().to_string();
    // One snapshot for the whole request. See `public_url_parts`.
    let public = policy.public_url_parts();
    let hosted = hosted::scope(policy.hosted.as_ref(), request.method(), &path, headers);

    // The authority this request is addressed to: HTTP/2 carries it on the URI,
    // HTTP/1.1 in `Host`. Needed by the Origin check, so it is resolved first.
    let request_authority: Option<String> = request
        .uri()
        .authority()
        .map(|a| a.as_str().to_string())
        .or_else(|| {
            headers
                .get(axum::http::header::HOST)
                .and_then(|h| h.to_str().ok())
                .map(ToString::to_string)
        });

    if let Some(origin) = headers.get(axum::http::header::ORIGIN) {
        match origin.to_str() {
            Ok(value)
                if policy.origin_allowed(
                    value,
                    public.as_ref(),
                    request_authority.as_deref(),
                    hosted.admits_origin(value),
                ) => {}
            other => {
                // Logged because a silent refusal is indistinguishable from a
                // broken client: an operator seeing 403 needs the reason, and a
                // real cross-site attempt should leave a trace. Header values
                // are attacker-supplied but carry no secret. Computed before
                // the macro so its line is graded (MIK-7725).
                let origin = other.unwrap_or("<invalid utf-8>");
                warn!(
                    path = %path,
                    origin,
                    "Request blocked: Origin does not name this gateway"
                );
                return forbidden("Origin not allowed").into_response();
            }
        }
    }

    if let Some(site) = headers.get("sec-fetch-site") {
        match site.to_str() {
            Ok(value)
                if OriginPolicy::fetch_site_allowed(
                    value,
                    hosted.exempts_fetch_site(request_authority.as_deref()),
                ) => {}
            other => {
                let sec_fetch_site = other.unwrap_or("<invalid utf-8>");
                warn!(
                    path = %path,
                    sec_fetch_site,
                    "Request blocked: browser reports a cross-site request"
                );
                return forbidden("Cross-site request not allowed").into_response();
            }
        }
    }

    // HTTP/2 carries the target in the `:authority` pseudo-header, which hyper
    // surfaces on the URI; HTTP/1.1 carries it in `Host`. Reading only `Host`
    // would leave the gate inert over HTTP/2, which is the protocol a browser
    // prefers. Both are absent only in synthetic requests: hyper rejects an
    // HTTP/1.1 request with no `Host` and an HTTP/2 one with no `:authority`.
    let target = request
        .uri()
        .authority()
        .map(|a| Ok(a.as_str().to_string()))
        .or_else(|| {
            headers
                .get(axum::http::header::HOST)
                .map(|h| h.to_str().map(ToString::to_string).map_err(|_| ()))
        });

    match target {
        None => {}
        Some(Ok(value))
            if policy.host_allowed(&value, public.as_ref(), hosted.admits_host(&value)) => {}
        other => {
            let host = other
                .and_then(Result::ok)
                .unwrap_or_else(|| "<invalid utf-8>".to_string());
            warn!(
                path = %path,
                host,
                "Request blocked: Host does not name this gateway"
            );
            return forbidden("Host not allowed").into_response();
        }
    }

    next.run(request).await
}

/// JSON-RPC shaped refusal, so an MCP client sees a protocol error not HTML.
fn forbidden(message: &str) -> impl IntoResponse + use<> {
    (
        StatusCode::FORBIDDEN,
        axum::Json(serde_json::json!({
            "jsonrpc": "2.0",
            "error": { "code": INVALID_REQUEST, "message": message },
            "id": serde_json::Value::Null,
        })),
    )
}

#[path = "origin_guard_hosted.rs"]
mod hosted;

#[cfg(test)]
#[path = "origin_guard_before_tests.rs"]
mod before;

#[cfg(tp1)]
#[cfg(test)]
#[path = "origin_guard_tests.rs"]
mod tests;
