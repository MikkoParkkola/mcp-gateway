// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The proxies `HTTP_PROXY`, `HTTPS_PROXY` and `ALL_PROXY` name.
//!
//! The client decides per request whether one is used (`NO_PROXY` included).
//! This only answers which hosts and connections are a proxy's: a proxy is
//! reached wherever it is, and an answer that came through one does not say
//! where it was served.

use std::net::{IpAddr, SocketAddr};

const VARIABLES: [&str; 6] = [
    "HTTP_PROXY",
    "http_proxy",
    "HTTPS_PROXY",
    "https_proxy",
    "ALL_PROXY",
    "all_proxy",
];

/// Host and port of each proxy.
#[derive(Debug, Default)]
pub(crate) struct EnvProxies(Vec<(String, u16)>);

impl EnvProxies {
    /// The proxies of this process's environment.
    pub(crate) fn from_env() -> Self {
        Self::from_values(VARIABLES.iter().filter_map(|name| std::env::var(name).ok()))
    }

    /// The proxies `values` name, each a URL or a bare `host:port`.
    pub(crate) fn from_values(values: impl Iterator<Item = String>) -> Self {
        Self(values.filter_map(|value| host_and_port(&value)).collect())
    }

    /// The proxies given by name: what a resolver is asked for.
    pub(crate) fn names(&self) -> Vec<String> {
        self.0
            .iter()
            .filter(|(host, _)| host.parse::<IpAddr>().is_err())
            .map(|(host, _)| host.clone())
            .collect()
    }

    /// Whether `host` is one of [`Self::names`], which a resolver does not
    /// judge. A proxy given by address gets no such exemption.
    pub(crate) fn names_host(&self, host: &str) -> bool {
        self.names().iter().any(|p| p.eq_ignore_ascii_case(host))
    }

    /// Whether a connection to `peer` may be one to a proxy. A proxy given by
    /// name is recognised by its port alone: its address may have changed.
    pub(crate) fn may_be(&self, peer: SocketAddr) -> bool {
        self.0.iter().any(|(host, port)| {
            *port == peer.port()
                && host
                    .parse::<IpAddr>()
                    .map_or(true, |proxy| proxy == peer.ip())
        })
    }
}

fn host_and_port(value: &str) -> Option<(String, u16)> {
    let value = value.trim();
    let url = if value.contains("://") {
        url::Url::parse(value)
    } else {
        url::Url::parse(&format!("http://{value}"))
    }
    .ok()?;
    let host = url.host_str()?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    // The url crate knows no default port for the socks schemes.
    let port = url.port_or_known_default().unwrap_or(1080);
    Some((host.to_owned(), port))
}

#[cfg(tp4)]
#[cfg(test)]
#[path = "env_proxy_tests.rs"]
mod tests;
