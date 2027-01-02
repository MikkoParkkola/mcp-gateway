// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! DNS-pinning resolver (MIK-4019: anti-rebinding).
//!
//! Abstracts DNS lookups behind [`HostResolver`] so [`PinningResolver`] can
//! resolve a domain **once**, validate every returned IP, and hand reqwest
//! the already-checked addresses — closing the resolve/connect TOCTOU
//! window described in the `ssrf` module docs.

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;

use super::SSRF_BLOCKED;
use crate::{Error, Result};

/// Trait for DNS name resolution used by [`PinningResolver`].
///
/// Abstracting this enables deterministic unit tests without touching the
/// real OS resolver — use [`SystemResolver`] in production or a mock in tests.
pub trait HostResolver: Send + Sync {
    /// Resolve `host` to a list of IP addresses.
    ///
    /// Implementations MUST NOT perform a second lookup after this call
    /// returns; the addresses returned here are what [`PinningResolver`]
    /// checks and what reqwest will connect to.
    fn lookup(&self, host: &str) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>>> + Send + '_>>;
}

/// Production resolver: delegates to `tokio::net::lookup_host`.
///
/// Uses the OS/libc resolver. A port of `0` is appended so `lookup_host`
/// accepts a bare hostname.
#[derive(Debug, Clone, Default)]
pub struct SystemResolver;

impl HostResolver for SystemResolver {
    fn lookup(&self, host: &str) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>>> + Send + '_>> {
        let host_owned = host.to_owned();
        Box::pin(async move {
            let with_port = format!("{host_owned}:0");
            let addrs = tokio::net::lookup_host(with_port).await.map_err(|e| {
                Error::Protocol(format!("DNS resolution failed for '{host_owned}': {e}"))
            })?;
            let ips: Vec<IpAddr> = addrs.map(|sa| sa.ip()).collect();
            if ips.is_empty() {
                return Err(Error::Protocol(format!(
                    "DNS resolution returned no addresses for '{host_owned}'"
                )));
            }
            Ok(ips)
        })
    }
}

/// A reqwest-compatible DNS resolver that pins resolution to validated IPs.
///
/// On every new connection reqwest calls [`reqwest::dns::Resolve::resolve`].
/// This implementation:
/// 1. Resolves the name **once** via the inner [`HostResolver`].
/// 2. Validates **every** returned IP against the full deny list.
/// 3. Returns validated [`SocketAddr`]s to reqwest — no second lookup occurs.
///
/// This eliminates the DNS-rebinding TOCTOU window (MIK-4019, closes MIK-3621
/// gap; mirrors Microsoft `AntiSSRF` pattern).
///
/// # Trusted configured-backend exception
///
/// URLs from **operator-authored config** (servers.yaml) are trusted at
/// deployment time. When `trust_configured_backends = true` (default), the
/// proxy-time SSRF check in `gateway/router/authorization.rs` is skipped
/// for those backends (MIK-3529). **Tool-argument URLs** (capability endpoints,
/// GraphQL/JSON-RPC, UI import) are always pinned and never receive the
/// configured-backend exemption.
pub struct PinningResolver<R = SystemResolver> {
    inner: std::sync::Arc<R>,
    /// What a resolved address is checked against: `Public` unless a listed
    /// private backend's client asks for `Private`.
    policy: super::DestinationPolicy,
    /// How `policy` judges an address: [`super::DestinationPolicy::denies`],
    /// except for a sign-in's own requests.
    denies: fn(super::DestinationPolicy, IpAddr) -> bool,
    /// Operator CIDRs reachable although the policy denies them (the events
    /// client's `callback_allow_private`). Empty for every other caller.
    allowed: std::sync::Arc<[(IpAddr, u8)]>,
    /// Host names of the environment's proxies: the operator's own choice, so
    /// not judged. Empty for every client that ignores the environment.
    proxies: std::sync::Arc<[String]>,
}

impl<R: HostResolver> PinningResolver<R> {
    /// Wrap `inner` in a pinning resolver.
    pub fn new(inner: R) -> Self {
        Self {
            inner: std::sync::Arc::new(inner),
            policy: super::DestinationPolicy::Public,
            denies: super::DestinationPolicy::denies,
            allowed: std::sync::Arc::new([]),
            proxies: std::sync::Arc::new([]),
        }
    }

    /// Reach the environment's `proxies` by name wherever they are.
    pub(crate) fn with_proxies(mut self, proxies: Vec<String>) -> Self {
        self.proxies = proxies.into();
        self
    }

    /// Exempt exactly `allowed` from the policy. [`super::destination::ALWAYS_DENIED`]
    /// stays denied even inside an allowed range.
    pub(crate) fn with_allowed(mut self, allowed: Vec<(IpAddr, u8)>) -> Self {
        self.allowed = allowed.into();
        self
    }

    /// Check resolved addresses against `policy` instead of `Public`.
    pub(crate) fn with_policy(mut self, policy: super::DestinationPolicy) -> Self {
        self.policy = policy;
        self
    }

    /// As [`Self::with_policy`], judging as a sign-in's requests are judged
    /// ([`super::DestinationPolicy::denies_sign_in`]).
    pub(crate) fn with_sign_in_policy(mut self, policy: super::DestinationPolicy) -> Self {
        self.denies = super::DestinationPolicy::denies_sign_in;
        self.with_policy(policy)
    }
}

impl<R: HostResolver + 'static> reqwest::dns::Resolve for PinningResolver<R> {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_owned();
        // Clone the Arc so the future is 'static (no borrow of self).
        let inner = std::sync::Arc::clone(&self.inner);
        let (policy, denies) = (self.policy, self.denies);
        let allowed = std::sync::Arc::clone(&self.allowed);
        let is_proxy = self.proxies.iter().any(|p| p.eq_ignore_ascii_case(&host));
        Box::pin(async move {
            type BoxErr = Box<dyn std::error::Error + Send + Sync>;
            let ips = inner
                .lookup(&host)
                .await
                .map_err(|e| Box::new(std::io::Error::other(e.to_string())) as BoxErr)?;

            for ip in &ips {
                if !is_proxy && denies(policy, *ip) && !in_allowed(&allowed, *ip) {
                    // The address stays in the log: the refusal reaches callers,
                    // and naming it would answer internal DNS for them.
                    tracing::warn!(host = %host, address = %ip, "SSRF pin refused a resolved address");
                    let msg =
                        format!("{SSRF_BLOCKED}: '{host}' resolves to a private/reserved address");
                    return Err(Box::new(SsrfDenied(msg)) as BoxErr);
                }
            }

            // Port 0 is replaced by reqwest with the scheme-default port.
            let addrs: reqwest::dns::Addrs =
                Box::new(ips.into_iter().map(|ip| SocketAddr::new(ip, 0)));
            Ok(addrs)
        })
    }
}

/// Whether `ip` falls inside one of `allowed`; never for an always-denied address.
pub(crate) fn in_allowed(allowed: &[(IpAddr, u8)], ip: IpAddr) -> bool {
    // Only what `DestinationPolicy::Private` reaches can be exempted:
    // loopback, RFC 1918 and unique-local, judged through any IPv4-mapped
    // form. Link-local (cloud metadata), translation encodings and the
    // always-denied address stay denied whatever the operator lists.
    if !super::destination::private_reachable(ip) || super::destination::ALWAYS_DENIED.contains(&ip)
    {
        return false;
    }
    allowed.iter().any(|&(net, len)| match (net, ip) {
        (IpAddr::V4(n), IpAddr::V4(a)) => {
            let mask = u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0);
            u32::from(n) & mask == u32::from(a) & mask
        }
        (IpAddr::V6(n), IpAddr::V6(a)) => {
            let mask = u128::MAX.checked_shl(128 - u32::from(len)).unwrap_or(0);
            u128::from(n) & mask == u128::from(a) & mask
        }
        _ => false,
    })
}

/// The pinning resolver refused an address: a policy answer, not a network
/// fault, so it is never retried and answers `-32600` (see [`ssrf_denial`]).
#[derive(Debug)]
pub(crate) struct SsrfDenied(String);

impl std::fmt::Display for SsrfDenied {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SsrfDenied {}

impl SsrfDenied {
    /// A refusal raised outside the resolver, such as a redirect hop the
    /// destination policy refuses, so it is typed the same way (MIK-7701).
    pub(crate) fn new(reason: String) -> Self {
        Self(reason)
    }
}

/// The [`PinningResolver`] refusal somewhere in `error`'s source chain.
pub(crate) fn ssrf_denial<'a>(
    error: &'a (dyn std::error::Error + 'static),
) -> Option<&'a SsrfDenied> {
    source_of::<SsrfDenied>(error)
}

/// The first `T` somewhere in `error`'s source chain: how a typed refusal is
/// found inside the transport error that carries it.
///
/// Also looks inside an `io::Error`, whose `source()` skips the error it wraps.
pub(crate) fn source_of<'a, T: std::error::Error + 'static>(
    error: &'a (dyn std::error::Error + 'static),
) -> Option<&'a T> {
    let mut next = Some(error);
    while let Some(current) = next {
        let wrapped = current
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::get_ref)
            .and_then(|inner| inner.downcast_ref::<T>());
        if let Some(found) = current.downcast_ref::<T>().or(wrapped) {
            return Some(found);
        }
        next = current.source();
    }
    None
}
