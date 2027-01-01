// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Requests to addresses the backend or its authorization server named, under
//! the default posture.
//!
//! Such an address may be internal only when the document naming it was itself
//! served from that kind of internal network. Where an answer came from is read
//! from its connection, never from a name: the owner of a server decides what
//! its name resolves to. Nothing here follows a redirect by itself; discovery
//! follows them one by one, and each hop can only narrow what the next may
//! reach. A backend listed in `security.hardened.private_backends` may name
//! this machine and private addresses from anywhere.

use std::net::{IpAddr, SocketAddr};

use reqwest::{Client, Response, header::LOCATION};

use super::OAuthClient;
use super::destination::{MAX_HOPS, TIMEOUT, is_loopback_cleartext};
use crate::outgoing_tls::{OutgoingTls, client_builder};
use crate::security::http_diagnostics::oauth_request_error;
use crate::security::ssrf::env_proxy::EnvProxies;
use crate::security::ssrf::{
    DestinationPolicy, PinningResolver, SSRF_BLOCKED, SystemResolver, is_ssrf_refusal,
};
use crate::{Error, Result};

/// The clients built so far, by what they may reach and whether they skip the
/// environment's proxy.
pub(super) type Clients = parking_lot::Mutex<Vec<((DestinationPolicy, bool), Client)>>;

/// Stands in for the peer a connection reports.
#[cfg(test)]
pub(super) type PeerSeam = fn(Option<SocketAddr>) -> Option<SocketAddr>;

/// A client under `policy` that follows no redirect. A name is resolved once
/// and checked; a request a proxy carries is resolved by the proxy.
fn build(policy: DestinationPolicy, direct: bool) -> Result<Client> {
    let mut builder = client_builder(OutgoingTls::system()).map_err(|e| not_built(&e))?;
    let resolver = PinningResolver::new(SystemResolver)
        .with_sign_in_policy(policy)
        .with_proxies(EnvProxies::from_env().names());
    builder = builder.dns_resolver(resolver);
    if direct {
        builder = builder.no_proxy();
    }
    finish(builder)
}

/// The client `builder` describes, with the limits every sign-in request has.
fn finish(builder: reqwest::ClientBuilder) -> Result<Client> {
    builder
        .timeout(TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| not_built(&e))
}

fn not_built(why: &dyn std::fmt::Display) -> Error {
    Error::OAuth(format!("Failed to create OAuth HTTP client: {why}"))
}

impl OAuthClient {
    /// Whether this client judges addresses by where they were named, as under
    /// the default posture. `hardened` has its own fixed policy.
    pub(super) fn judges_sources(&self) -> bool {
        self.destination == DestinationPolicy::Configured
    }

    /// What a document at `url`, served over a connection to `peer`, may name.
    /// No proxy carries cleartext to this machine, whatever port it is on.
    pub(super) fn named_from(&self, peer: Option<SocketAddr>, url: &str) -> DestinationPolicy {
        if !self.judges_sources() {
            return self.destination;
        }
        if self.listed_private {
            return DestinationPolicy::Private;
        }
        #[cfg(test)]
        let peer = self.peer_seam.map_or(peer, |seen| seen(peer));
        let direct =
            peer.filter(|peer| is_loopback_cleartext(url) || !EnvProxies::from_env().may_be(*peer));
        DestinationPolicy::of_source(direct.map(|peer| peer.ip()))
    }

    /// The client for the first request, to the configured server itself.
    pub(super) fn probe_client(&self, url: &str) -> Result<Client> {
        if self.judges_sources() {
            return self.judged_client(self.destination, url);
        }
        self.refresh_client_for(url)
    }

    /// The client for a request to `url` under `policy`.
    pub(super) fn judged_client(&self, policy: DestinationPolicy, url: &str) -> Result<Client> {
        let key = (policy, is_loopback_cleartext(url));
        let mut clients = self.clients.lock();
        if let Some((_, client)) = clients.iter().find(|(built, _)| *built == key) {
            return Ok(client.clone());
        }
        let client = build(key.0, key.1)?;
        clients.push((key, client.clone()));
        Ok(client)
    }

    /// Refuse `url`, the `what` a document named, unless `policy` lets that
    /// document name it. A name is judged again when it is resolved.
    pub(super) fn check_named(
        &self,
        policy: DestinationPolicy,
        url: &str,
        what: &str,
    ) -> Result<()> {
        self.check_beside(&EnvProxies::from_env(), policy, url, what)
    }

    /// [`Self::check_named`], given the environment's proxies.
    fn check_beside(
        &self,
        proxies: &EnvProxies,
        policy: DestinationPolicy,
        url: &str,
        what: &str,
    ) -> Result<()> {
        let parsed = super::destination::check_transport(url, what)?;
        if !self.judges_sources() {
            return policy.check_literal(&parsed);
        }
        // The resolver lets a proxy's own name pass wherever it leads, so it is
        // refused here, also for a listed backend.
        if policy != DestinationPolicy::Configured
            && parsed.host_str().is_some_and(|h| proxies.names_host(h))
        {
            return Err(Error::Protocol(self.proxy_refusal(what)));
        }
        let literal: Option<IpAddr> = match parsed.host() {
            Some(url::Host::Ipv4(v4)) => Some(v4.into()),
            Some(url::Host::Ipv6(v6)) => Some(v6.into()),
            _ => None,
        };
        if literal.is_some_and(|addr| policy.denies_sign_in(addr)) {
            return Err(Error::Protocol(self.internal_refusal(what)));
        }
        Ok(())
    }

    fn proxy_refusal(&self, what: &str) -> String {
        let name = &self.backend_name;
        format!(
            "{SSRF_BLOCKED}: the sign-in information of backend '{name}' names an address as its \
             {what} that has the same host name as the proxy in HTTP_PROXY, HTTPS_PROXY or \
             ALL_PROXY. The gateway did not contact it. If this address is right, write the \
             proxy in that variable by its IP address or by another host name, then restart the \
             gateway"
        )
    }

    fn internal_refusal(&self, what: &str) -> String {
        let name = &self.backend_name;
        format!(
            "{SSRF_BLOCKED}: the sign-in information of backend '{name}' names an internal \
             address as its {what}, but did not come from that network. The gateway did not \
             contact it. If this address is right, configure the backend by its internal \
             address, or list '{name}' in security.hardened.private_backends"
        )
    }

    /// GET `url`, a discovery document `policy` allows, following redirects one
    /// by one. Returns the answer and what the document in it may name.
    pub(super) async fn fetch_document(
        &self,
        mut policy: DestinationPolicy,
        url: &str,
        (what, failed): (&str, &str),
    ) -> Result<(Response, DestinationPolicy)> {
        if !self.judges_sources() {
            self.check_named(self.destination, url, what)?;
            let sent = self.client_for(url)?.get(url).send().await;
            let response = sent.map_err(|e| oauth_request_error(failed, &e))?;
            return Ok((response, self.destination));
        }
        let mut url = url.to_owned();
        for _ in 0..=MAX_HOPS {
            self.check_named(policy, &url, what)?;
            let sent = self.judged_client(policy, &url)?.get(&url).send().await;
            let response = sent.map_err(|e| match oauth_request_error(failed, &e) {
                refused if is_ssrf_refusal(&refused) => {
                    Error::Protocol(self.internal_refusal(what))
                }
                other => other,
            })?;
            policy = policy.narrowed_to(self.named_from(response.remote_addr(), &url));
            let target = response
                .headers()
                .get(LOCATION)
                .filter(|_| response.status().is_redirection())
                .and_then(|target| target.to_str().ok())
                .and_then(|target| response.url().join(target).ok());
            match target {
                Some(next) => url = next.into(),
                None => return Ok((response, policy)),
            }
        }
        Err(Error::OAuth(format!("{failed}: too many redirects")))
    }
}

#[cfg(tp3)]
#[cfg(test)]
#[path = "judged_tests.rs"]
pub(super) mod tests;
