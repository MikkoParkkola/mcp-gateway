// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Requests to the addresses a backend or its sign-in server named.
//!
//! Such an address may be internal only when the document naming it came from
//! inside too. Where an answer came from is read from its connection, never
//! from a name: the owner of a server decides what its name resolves to. No
//! client here follows a redirect; discovery follows them one by one, and each
//! hop can only narrow what the next may reach.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use reqwest::{Client, RequestBuilder, Response, header::LOCATION};
use tracing::warn;
use url::{Host, Url};

use super::OAuthClient;
use crate::oauth::metadata::AuthorizationServerMetadata;
use crate::security::request_error_category;
use crate::security::ssrf::env_proxy::EnvProxies;
use crate::security::ssrf::{HostResolver, Reach, SystemResolver};
use crate::{Error, Result};

const TIMEOUT: Duration = Duration::from_secs(30);

/// As many redirects as the client followed by itself before.
const MAX_HOPS: usize = 10;

/// What the resolver answers for a name it refuses.
const REFUSED: &str = "sign-in address refused";

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Looks a name up once and hands on only addresses `reach` allows.
struct JudgedResolver {
    reach: Reach,
    https: bool,
    proxies: EnvProxies,
}

impl reqwest::dns::Resolve for JudgedResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_owned();
        let (reach, https) = (self.reach, self.https);
        // Only https goes through a proxy, which is reached wherever it is.
        let proxy = https && self.proxies.names_host(&host);
        Box::pin(async move {
            let failed = |text: String| Box::new(std::io::Error::other(text)) as BoxError;
            let found = SystemResolver.lookup(&host).await;
            let found = found.map_err(|e| failed(e.to_string()))?;
            let usable = if proxy {
                found
            } else {
                reach.narrow(found, https)
            };
            if usable.is_empty() {
                return Err(failed(REFUSED.to_string()));
            }
            let addresses: reqwest::dns::Addrs =
                Box::new(usable.into_iter().map(|ip| SocketAddr::new(ip, 0)));
            Ok(addresses)
        })
    }
}

/// A client that reaches what `reach` allows and follows no redirect. Plain
/// http skips the environment's proxy, so its peer is the server itself.
fn client(reach: Reach, https: bool) -> Result<Client> {
    let mut builder = Client::builder()
        .referer(false)
        .timeout(TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .dns_resolver(JudgedResolver {
            reach,
            https,
            proxies: EnvProxies::from_env(),
        });
    if !https {
        builder = builder.no_proxy();
    }
    builder
        .build()
        .map_err(|e| Error::OAuth(format!("Failed to create OAuth HTTP client: {e}")))
}

fn literal(url: &Url) -> Option<IpAddr> {
    match url.host()? {
        Host::Ipv4(v4) => Some(v4.into()),
        Host::Ipv6(v6) => Some(v6.into()),
        Host::Domain(_) => None,
    }
}

/// Whether the resolver refused the name, rather than the request failing.
fn refused_name(error: &reqwest::Error) -> bool {
    let mut cause = std::error::Error::source(error);
    while let Some(e) = cause {
        if e.to_string().contains(REFUSED) {
            return true;
        }
        cause = e.source();
    }
    false
}

/// Whether `error` refused an address, as opposed to a request that failed.
pub(super) fn is_refusal(error: &Error) -> bool {
    matches!(error, Error::Protocol(_))
}

/// The addresses of `auth` the gateway uses itself or sends the user to.
fn endpoints(auth: &AuthorizationServerMetadata) -> Vec<(&'static str, &str)> {
    let mut named = vec![
        (
            "authorization endpoint",
            auth.authorization_endpoint.as_str(),
        ),
        ("token endpoint", auth.token_endpoint.as_str()),
    ];
    if let Some(url) = &auth.registration_endpoint {
        named.push(("registration endpoint", url.as_str()));
    }
    named
}

impl OAuthClient {
    fn internal_refusal(&self, what: &str) -> Error {
        Error::Protocol(format!(
            "backend '{}' cannot sign in: its {what} is an internal or reserved address, and the \
             sign-in information that names it did not come from that network. The gateway did \
             not contact it. If the address is right, configure the backend by its internal \
             address; if the backend is reached through a proxy, also add it to NO_PROXY. \
             Gateway 4.0 has a setting for this",
            self.backend_name
        ))
    }

    fn cleartext_refusal(&self, what: &str) -> Error {
        Error::Protocol(format!(
            "backend '{}' cannot sign in: its {what} uses plain http outside your own network, \
             where others can read the token. The gateway did not contact it. Use the https \
             address of the server",
            self.backend_name
        ))
    }

    fn proxy_refusal(&self, what: &str) -> Error {
        Error::Protocol(format!(
            "backend '{}' cannot sign in: its {what} has the same host name as the proxy in \
             HTTP_PROXY, HTTPS_PROXY or ALL_PROXY. The gateway did not contact it. If the \
             address is right, write the proxy in that variable by its IP address, then restart \
             the gateway",
            self.backend_name
        ))
    }

    /// The refusal for an address `reach` does not cover.
    fn refusal(&self, reach: Reach, https: bool, what: &str) -> Error {
        if https || reach < Reach::Inside {
            self.internal_refusal(what)
        } else {
            self.cleartext_refusal(what)
        }
    }

    /// Refuse `url`, the `what` a document named, unless `reach` covers it. A
    /// name is judged when it is resolved. Returns whether it is https.
    fn check_named(&self, reach: Reach, url: &str, what: &str) -> Result<bool> {
        let parsed = Url::parse(url).map_err(|_| {
            Error::OAuth(format!(
                "backend '{}' names an invalid address as its {what}",
                self.backend_name
            ))
        })?;
        let https = parsed.scheme() == "https";
        if !https && (parsed.scheme() != "http" || reach < Reach::Inside) {
            return Err(self.cleartext_refusal(what));
        }
        // The resolver lets a proxy's own name pass wherever it leads.
        if https
            && reach != Reach::Configured
            && parsed
                .host_str()
                .is_some_and(|host| EnvProxies::from_env().names_host(host))
        {
            return Err(self.proxy_refusal(what));
        }
        if literal(&parsed).is_some_and(|addr| !reach.allows(addr, https)) {
            return Err(self.refusal(reach, https, what));
        }
        Ok(https)
    }

    /// Judge every address in `auth`, a document that may name what `reach`
    /// covers, before anything of it is kept.
    pub(super) fn check_endpoints(
        &self,
        reach: Reach,
        auth: &AuthorizationServerMetadata,
    ) -> Result<()> {
        for (what, url) in endpoints(auth) {
            self.check_named(reach, url, what)?;
        }
        Ok(())
    }

    /// Say once that the sign-in crosses the network unencrypted, if it does.
    pub(super) fn warn_of_cleartext(&self, server: &str, auth: &AuthorizationServerMetadata) {
        let mut used = vec![
            ("backend", self.resource_url.as_str()),
            ("sign-in server", server),
        ];
        used.extend(endpoints(auth));
        let exposed = used.into_iter().find(|(_, url)| {
            Url::parse(url).is_ok_and(|url| {
                let here = literal(&url).is_some_and(|ip| ip.is_loopback())
                    || url.host_str() == Some("localhost");
                url.scheme() == "http" && !here
            })
        });
        if let Some((what, _)) = exposed {
            warn!(
                backend = %self.backend_name,
                address = what,
                "The sign-in of this backend is not encrypted on your network: this address \
                 uses plain http. Gateway 4.0 needs https there"
            );
        }
    }

    /// GET `url`, a discovery document, following redirects one by one.
    /// Returns the answer and what the document in it may name.
    pub(super) async fn fetch_document(
        &self,
        mut reach: Reach,
        url: &str,
        (what, failed): (&str, &str),
    ) -> Result<(Response, Reach)> {
        let mut url = url.to_owned();
        for _ in 0..=MAX_HOPS {
            let https = self.check_named(reach, &url, what)?;
            let sent = client(reach, https)?.get(&url).send().await;
            let response = sent.map_err(|e| {
                if refused_name(&e) {
                    self.refusal(reach, https, what)
                } else {
                    Error::OAuth(format!("{failed}: {}", request_error_category(&e)))
                }
            })?;
            let peer = response.remote_addr();
            let direct = peer.filter(|peer| !https || !EnvProxies::from_env().may_be(*peer));
            reach = reach.min(Reach::of_source(direct.map(|peer| peer.ip())));
            let next = response
                .headers()
                .get(LOCATION)
                .filter(|_| response.status().is_redirection())
                .and_then(|target| target.to_str().ok())
                .and_then(|target| response.url().join(target).ok());
            match next {
                Some(next) => url = next.into(),
                None => return Ok((response, reach)),
            }
        }
        Err(Error::OAuth(format!("{failed}: too many redirects")))
    }

    /// A POST to `url`, the `what` its sign-in server named.
    pub(super) fn judged_post(&self, url: &str, what: &str) -> Result<RequestBuilder> {
        let https = self.check_named(self.reach, url, what)?;
        Ok(client(self.reach, https)?.post(url))
    }

    /// Send a request that carries a credential. A redirect ends it: following
    /// one would hand the credential to an address nobody checked.
    pub(super) async fn send_judged(
        &self,
        request: RequestBuilder,
        (what, failed): (&str, &str),
    ) -> Result<Response> {
        let response = request.send().await.map_err(|e| {
            if refused_name(&e) {
                let https = e.url().is_none_or(|url| url.scheme() != "http");
                return self.refusal(self.reach, https, what);
            }
            Error::OAuth(format!("{failed}: {}", request_error_category(&e)))
        })?;
        if response.status().is_redirection() {
            return Err(Error::OAuth(format!(
                "{failed}: the {what} of backend '{}' answered with a redirect ({}), which the \
                 gateway does not follow because the request carries sign-in data. Ask the \
                 backend's provider to name the final address in its sign-in information",
                self.backend_name,
                response.status()
            )));
        }
        Ok(response)
    }

    /// Before the browser opens `url`: a plain-http sign-in page must be on
    /// the operator's own network. `names` looks its name up here; the browser
    /// does so again itself.
    pub(super) async fn check_sign_in_page(
        &self,
        url: &str,
        names: &impl HostResolver,
    ) -> Result<()> {
        let what = "authorization endpoint";
        if self.check_named(self.reach, url, what)? {
            return Ok(());
        }
        let parsed = Url::parse(url).map_err(|_| self.cleartext_refusal(what))?;
        let Some(Host::Domain(name)) = parsed.host() else {
            return Ok(());
        };
        let found = names.lookup(name).await?;
        if self.reach.narrow(found, false).is_empty() {
            return Err(self.cleartext_refusal(what));
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "judged_tests.rs"]
mod tests;
