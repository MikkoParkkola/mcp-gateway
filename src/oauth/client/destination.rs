// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The backend's destination policy on the OAuth side.
//!
//! Every URL this client requests comes from the backend or its authorization
//! server: the advertised authorization-server base, then its token and
//! registration endpoints, plus any redirect. Under
//! [`DestinationPolicy::Public`] names are pinned by the client and literals are
//! checked here, each before its first use. A new OAuth fetch joins this list.

use std::time::Duration;

use reqwest::Client;

use super::OAuthClient;
use crate::oauth::{AuthorizationServerMetadata, OAuthClientConfig, TokenStorage};
use crate::outgoing_tls::{OutgoingTls, client_builder};
use crate::security::ssrf::DestinationPolicy;
use crate::{Error, Result};

/// Redirects followed per OAuth request (reqwest's own default).
pub(super) const MAX_HOPS: usize = 10;

/// How long one OAuth request may take.
pub(super) const TIMEOUT: Duration = Duration::from_secs(30);

/// The HTTP client an OAuth client under `destination` uses.
///
/// # Errors
///
/// `Error::OAuth` if the client cannot be built.
pub(crate) fn http_client(destination: DestinationPolicy) -> Result<Client> {
    let (builder, route) = match destination {
        DestinationPolicy::Configured => (
            client_builder(OutgoingTls::system()),
            Route::EnvironmentProxy,
        ),
        policy => (
            crate::security::ssrf::pinned_client_builder_for(policy),
            Route::Direct,
        ),
    };
    finish(builder, destination, route)
}

/// Whether a client may send through the environment's proxy.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Route {
    /// `HTTP(S)_PROXY` applies: a hop to `http://` loopback would be carried
    /// to the proxy in cleartext, so it is refused.
    EnvironmentProxy,
    /// No environment proxy: the pinned clients.
    Direct,
}

/// `builder` with the OAuth timeout and the redirect policy for `destination`
/// and `route`.
fn finish(
    builder: std::result::Result<reqwest::ClientBuilder, rustls::Error>,
    destination: DestinationPolicy,
    route: Route,
) -> Result<Client> {
    builder
        .map_err(|e| Error::OAuth(format!("Failed to create OAuth HTTP client: {e}")))?
        .timeout(TIMEOUT)
        .redirect(reqwest::redirect::Policy::custom(move |attempt| match hop(
            destination,
            attempt.previous().len(),
            attempt.url(),
        ) {
            // `hop` let only loopback through as `http://`; through a proxy it
            // would leave the machine after all.
            Hop::Follow if route == Route::EnvironmentProxy && attempt.url().scheme() == "http" => {
                crate::security::ssrf::refuse_hop(
                    attempt,
                    format!(
                        "{}: an OAuth redirect to http:// loopback would go through the \
                         environment proxy, off this machine",
                        crate::security::ssrf::SSRF_BLOCKED
                    ),
                )
            }
            // As reqwest's default policy: too many redirects is an error.
            Hop::Stop => attempt.error("too many redirects"),
            // Typed as the resolver's refusal, so every send site maps it to
            // `-32600 SSRF blocked` rather than a generic OAuth failure.
            Hop::Refuse(reason) => crate::security::ssrf::refuse_hop(attempt, reason),
            Hop::Follow => attempt.follow(),
        }))
        .build()
        .map_err(|e| Error::OAuth(format!("Failed to create OAuth HTTP client: {e}")))
}

/// What to do with one redirect hop.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Hop {
    /// Past the hop budget: refuse, as reqwest's default policy does.
    Stop,
    /// The target is a literal the policy refuses.
    Refuse(String),
    /// Follow it (a name is still checked by the pinning resolver).
    Follow,
}

/// Decide one redirect hop to `target` after `previous` hops.
pub(super) fn hop(destination: DestinationPolicy, previous: usize, target: &url::Url) -> Hop {
    if previous >= MAX_HOPS {
        return Hop::Stop;
    }
    // Under every policy: a 307/308 re-POSTs the client secret or refresh
    // token, so a hop is held to the rule its first request was.
    if !crate::gateway::is_tls_or_loopback(target) {
        return Hop::Refuse(cleartext_refusal("redirect target"));
    }
    // The bare "SSRF blocked: ..." message, not the error's Display, which
    // adds a "Protocol error: " prefix the refusal would then carry twice.
    destination
        .literal_refusal(target)
        .map_or(Hop::Follow, Hop::Refuse)
}

impl OAuthClient {
    /// [`OAuthClient::new`] under a backend destination policy.
    pub(crate) fn with_destination(
        destination: DestinationPolicy,
        http_client: Client,
        backend_name: String,
        resource_url: String,
        scopes: Vec<String>,
        storage: std::sync::Arc<TokenStorage>,
        cfg: OAuthClientConfig,
    ) -> Self {
        let mut client = Self::new(
            http_client,
            backend_name,
            resource_url,
            scopes,
            storage,
            cfg,
        );
        client.destination = destination;
        client.named = destination;
        client
    }

    /// The client for a request to `url`: under `Configured` a judged one, which
    /// skips the environment's proxy for `http://` on a loopback host. The other
    /// policies' pinned client ignores that proxy already.
    ///
    /// A backstop as well: a cleartext URL off this machine is refused here,
    /// at send time, whatever checked it before.
    pub(super) fn client_for(&self, url: &str) -> Result<Client> {
        check_transport(url, "endpoint")?;
        if self.judges_sources() {
            return self.judged_client(self.named, url);
        }
        Ok(self.http_client.clone())
    }

    /// As [`Self::client_for`], for every token request (code, client
    /// credentials, refresh): the same route, with redirects off.
    /// A followed redirect would re-send the code or refresh token and the
    /// client secret to the target, and on a refresh a connect error after a
    /// followed hop cannot be told from one before anything was sent.
    pub(super) fn refresh_client_for(&self, url: &str) -> Result<Client> {
        // A judged client is built and cached per policy and route, so one
        // built for an internal source never serves a public one.
        if self.judges_sources() {
            return self.client_for(url);
        }
        check_transport(url, "endpoint")?;
        if let Some(client) = self.refresh_client.get() {
            return Ok(client.clone());
        }
        let built = crate::security::ssrf::pinned_client_builder_for(self.destination)
            .map_err(|e| Error::OAuth(format!("Failed to create OAuth HTTP client: {e}")))?
            .timeout(TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| Error::OAuth(format!("Failed to create OAuth HTTP client: {e}")))?;
        Ok(self.refresh_client.get_or_init(|| built).clone())
    }

    /// The body of a grant's error answer. A redirect is an error of its own:
    /// it was not followed ([`Self::refresh_client_for`]), and its body is not
    /// read, so it rejects no registration. One to an address the policy
    /// refuses stays an SSRF refusal, as on a refresh, so no caller walks past
    /// it into a login.
    pub(super) async fn refusal(
        &self,
        context: &'static str,
        response: reqwest::Response,
    ) -> Result<String> {
        let status = response.status();
        if !status.is_redirection() {
            return crate::oauth::answer::error_text(context, response).await;
        }
        let target = response
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|location| location.to_str().ok())
            .and_then(|location| response.url().join(location).ok());
        if let Some(target) = target
            && let Some(reason) = super::refresh_flight::refused_target(self.named, &target).await
        {
            return Err(Error::Protocol(reason));
        }
        Err(Error::OAuth(format!(
            "{context}: the token endpoint answered HTTP {}; redirects are not followed",
            status.as_u16()
        )))
    }

    /// Refuse `url`, the authorization server's `what`, when it is cleartext
    /// off this machine (under every policy: it carries the client secret, a
    /// code or a refresh token, or decides where they go), or when the policy
    /// denies its literal host.
    ///
    /// The refusal is the destination-policy one, so no fallback walks past it
    /// (MIK-7701): not the resource-metadata fallback, not re-authorization,
    /// not background renewal.
    pub(super) fn check_destination(&self, url: &str, what: &str) -> Result<()> {
        self.check_named(self.named, url, what)
    }

    /// Refuse a discovered document whose token or registration endpoint the
    /// policy denies, before it is kept.
    pub(super) fn check_advertised_endpoints(
        &self,
        meta: &AuthorizationServerMetadata,
        policy: DestinationPolicy,
    ) -> Result<()> {
        let check = |url: &str, what: &str| self.check_named(policy, url, what);
        // The authorization endpoint is where the user signs in: their own
        // password goes there, through the browser.
        check(&meta.authorization_endpoint, "authorization_endpoint")?;
        check(&meta.token_endpoint, "token_endpoint")?;
        match &meta.registration_endpoint {
            Some(registration) => check(registration, "registration_endpoint"),
            None => Ok(()),
        }
    }
}

/// Refuse `url`, the `what` of a sign-in, when it is cleartext off this
/// machine. Holds under every policy.
pub(super) fn check_transport(url: &str, what: &str) -> Result<url::Url> {
    let parsed =
        url::Url::parse(url).map_err(|e| Error::OAuth(format!("Invalid OAuth URL: {e}")))?;
    if !crate::gateway::is_tls_or_loopback(&parsed) {
        return Err(Error::Protocol(cleartext_refusal(what)));
    }
    Ok(parsed)
}

/// Whether `url` is `http://` on a loopback host: never proxied.
pub(super) fn is_loopback_cleartext(url: &str) -> bool {
    url::Url::parse(url).is_ok_and(|u| {
        u.scheme() == "http" && crate::gateway::is_loopback_host(u.host_str().unwrap_or_default())
    })
}

/// Whether the gateway refused a sign-in: it would go to an address it may not
/// use, to a server or token host other than the recorded one, or to one whose
/// record cannot be used; or there is no key to save it with.
pub(crate) fn is_sign_in_refusal(error: &Error) -> bool {
    matches!(error, Error::SignInMoved(_) | Error::SignInKeyNeeded(_))
        || crate::security::ssrf::is_ssrf_refusal(error)
}

/// The refusal for a cleartext OAuth URL off this machine. It names the
/// endpoint, never the URL: the URL came from a document the backend served.
fn cleartext_refusal(what: &str) -> String {
    format!(
        "{}: OAuth {what} is cleartext http:// to a host off this machine; the \
         authorization server must use https:// (or http:// on a loopback host)",
        crate::security::ssrf::SSRF_BLOCKED
    )
}

#[cfg(test)]
#[path = "destination_tests.rs"]
pub(super) mod tests;

/// Test builds only: the HTTP transport's token-step test
/// (`transport/http/token_refusal_tests.rs`) drives its detached refresh
/// with a client whose refresh the destination policy refuses.
#[cfg(test)]
pub(crate) use tests::client_with_refused_refresh;

#[cfg(tp3)]
#[cfg(test)]
#[path = "cleartext_tests.rs"]
mod cleartext_tests;

#[cfg(tp3)]
#[cfg(test)]
#[path = "detached_refusal_tests.rs"]
mod detached_refusal_tests;

#[cfg(tp3)]
#[cfg(test)]
#[path = "grants_redirect_tests.rs"]
mod grants_redirect_tests;
