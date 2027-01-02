// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The executor's HTTP client: direct and pinned, or through the operator's
//! `capabilities.egress_proxy` (#1881).

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use reqwest::Client;

use crate::counters::End;
use crate::gateway::SendTimer;
use crate::outgoing_tls::{OutgoingTls, client_builder};
use crate::security::RedirectEvidence;
use crate::security::ssrf::{RedirectDecision, redirect_decision};
use crate::transport::ByteBudget;
use crate::{Error, Result};

/// Build a pooled HTTP client suitable for capability execution.
///
/// Matches the pooling parameters used by `HttpTransport` so all outbound HTTP
/// shares the same connection-management strategy and avoids per-request FD
/// creation.
///
/// With no `proxy`, every name is resolved once and pinned (MIK-4019) and
/// `HTTP(S)_PROXY` from the environment is ignored, since a proxy would
/// resolve the name instead of the pin. With a `proxy`, every call goes to it
/// and the proxy resolves destinations: the pin is not installed, because it
/// would refuse the proxy itself on the private address a proxy normally has.
/// Each redirect hop is literal-checked either way.
///
/// # Panics
///
/// Panics if the reqwest client cannot be created (invalid TLS config, etc.).
pub(super) fn build(proxy: Option<&url::Url>) -> CapabilityClient {
    CapabilityClient {
        direct: proxy.is_none(),
        ..over(|| route(proxy))
    }
}

/// [`build`] over `route`, for a test that supplies its own resolver: the
/// same construction, settings, redirect policies and redirect count, for
/// both the normal and the paced client.
#[cfg(test)]
pub(super) fn build_over(route: impl Fn() -> reqwest::ClientBuilder) -> CapabilityClient {
    over(route)
}

/// A [`CapabilityClient`] over `route`, counting its redirects. `route` is
/// called once per client: a builder is not `Clone`.
fn over(route: impl Fn() -> reqwest::ClientBuilder) -> CapabilityClient {
    let redirects = Arc::new(AtomicU64::new(0));
    let http = configured(route(), Arc::clone(&redirects));
    let paced = settings(route())
        // The pacer admits single requests, so redirects are off. What the
        // shared builder repeats is a TLS attempt that carried none.
        // invariant: `http` was built from this route and these settings.
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("Failed to create HTTP client");
    CapabilityClient {
        http,
        paced,
        direct: true,
        redirects,
    }
}

/// The settings both clients share.
fn settings(builder: reqwest::ClientBuilder) -> reqwest::ClientBuilder {
    builder
        .timeout(Duration::from_secs(60))
        .pool_max_idle_per_host(10)
        .pool_idle_timeout(Duration::from_secs(90))
        .tcp_keepalive(Duration::from_secs(30))
}

/// [`build`]'s settings and redirect policy, over `builder`'s route, the
/// policy counting each redirect response into `seen`.
fn configured(builder: reqwest::ClientBuilder, seen: Arc<AtomicU64>) -> Client {
    settings(builder)
        .redirect(reqwest::redirect::Policy::custom(move |attempt| {
            // A response came back, whether this hop is followed or refused.
            seen.fetch_add(1, Ordering::SeqCst);
            // A 307/308 re-sends the body and every header but `Authorization`,
            // so a request that started on TLS or loopback (where a credential
            // may go) never continues in cleartext off this machine (#3013).
            let started_secure = attempt
                .previous()
                .first()
                .is_some_and(crate::gateway::is_tls_or_loopback);
            // A hop naming loopback is refused by the target's own check:
            // with a proxy set it would otherwise go direct, unpinned.
            if let Err(Error::Protocol(reason)) =
                crate::security::ssrf::refuse_loopback_name(attempt.url().as_str())
            {
                return crate::security::ssrf::refuse_hop(attempt, reason);
            }
            // No unpaced entry into a paced host: a hop there would be a
            // request its pacer never admitted.
            if crate::capability::pacing::is_paced(attempt.url().as_str()) {
                return attempt.error(RedirectRefused(
                    "refusing a capability redirect into a paced host",
                ));
            }
            match redirect_decision(attempt.previous().len(), attempt.url().as_str()) {
                RedirectDecision::Stop => attempt.stop(),
                RedirectDecision::Reject(msg) => crate::security::ssrf::refuse_hop(attempt, msg),
                RedirectDecision::Follow
                    if !(attempt.previous().first()).is_some_and(|first| {
                        crate::transport::same_origin(first, attempt.url())
                    }) =>
                {
                    let refusal = other_origin_refusal(attempt.url());
                    crate::security::ssrf::refuse_hop(attempt, refusal)
                }
                // Second lock: the origin rule above comes first and already
                // refuses this hop.
                RedirectDecision::Follow
                    if started_secure && !crate::gateway::is_tls_or_loopback(attempt.url()) =>
                {
                    attempt.error(RedirectRefused(
                        "refusing a capability redirect to cleartext http:// off this machine",
                    ))
                }
                RedirectDecision::Follow => attempt.follow(),
            }
        }))
        .build()
        .expect("Failed to create HTTP client")
}

/// The refusal of a redirect off the first origin. Judged by the origin
/// alone: a header under any name and a 307/308 body go with a hop, and a key
/// typed into a tool file is not marked as one. Names the new origin, never
/// its path or query, as a word of its own: [`names_a_sent_value`] finds it so.
fn other_origin_refusal(to: &url::Url) -> String {
    let origin = to.origin().ascii_serialization();
    format!(
        "refusing a redirect to another origin, {origin}: it would receive what this tool \
         sends. If the service has moved, put its final address in the tool file"
    )
}

/// A capability HTTP client and the redirect responses it has received, so a
/// send can tell whether its own request may have followed one. The count is
/// per client, shared by concurrent calls: a refusal is discarded only when
/// the count did not move across its attempt, so a concurrent call's redirect
/// can at worst add a Failed sample, never drop a real one. (The MCP HTTP
/// transport keeps the same kind of counter for its retry evidence.)
#[derive(Debug, Clone)]
pub(crate) struct CapabilityClient {
    pub(super) http: Client,
    /// For a call to a paced host, and for one whose redirects the send
    /// decides on: no redirects, no protocol retries. Built with `http`'s
    /// route and settings.
    pub(super) paced: Client,
    /// Both clients reach a server themselves, not through a proxy.
    direct: bool,
    pub(super) redirects: Arc<AtomicU64>,
}

impl CapabilityClient {
    /// The client of a call, and who decides on its redirects: nobody for a
    /// `paced` one, whose redirect is the answer; the send itself if `here`,
    /// unless a proxy would choose the address of the next server.
    pub(super) fn way(&self, paced: bool, here: bool) -> (&Client, Hops<'_>) {
        if !paced && here && self.direct {
            return (&self.paced, Hops::Here);
        }
        let client = if paced { &self.paced } else { &self.http };
        (client, Hops::ByClient(&self.redirects))
    }

    /// `http`, counting nothing: a test client with its own redirect policy,
    /// serving paced calls too.
    #[cfg(test)]
    pub(super) fn uncounted(http: Client) -> Self {
        Self {
            paced: http.clone(),
            http,
            direct: false,
            redirects: Arc::default(),
        }
    }
}

/// A test's own reqwest client, counting nothing (its redirect policy is the
/// test's).
#[cfg(test)]
impl From<Client> for CapabilityClient {
    fn from(http: Client) -> Self {
        Self::uncounted(http)
    }
}

impl std::ops::Deref for CapabilityClient {
    type Target = Client;

    fn deref(&self) -> &Client {
        &self.http
    }
}

/// A redirect hop the policy refused: typed, so the send can tell the
/// gateway's refusal from a backend's transport failure.
#[derive(Debug)]
struct RedirectRefused(&'static str);

impl std::fmt::Display for RedirectRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for RedirectRefused {}

/// Records a hop refused as `RedirectRefused` (into a paced host, or by the
/// second lock on cleartext) on the call's delivery; the caller still receives
/// it as a transport error. Every other refused hop (a rejected address, a name
/// for loopback, another origin) is recorded by `refuse_hop` itself, and again by
/// the send's `ssrf_refusal` arm, which also covers a refusal by the address
/// pin: the effect only rises, so the second raise changes nothing.
fn note_redirect_refusal(error: &reqwest::Error) {
    if error.is_redirect() && crate::security::ssrf::source_of::<RedirectRefused>(error).is_some() {
        // Raised only while the cell vouches for the delivery: a composite's
        // own cell does not, so a refusal there is not the plan's; each step
        // runs in a vouched cell of its own.
        crate::gateway::delivery_facts::refused_while_vouched();
    }
}

/// The route of every capability call: pinned and direct, or through
/// `proxy`.
fn route(proxy: Option<&url::Url>) -> reqwest::ClientBuilder {
    match proxy {
        // invariant: no certificate or identity input, so only TLS backend initialisation can fail this
        None => crate::security::ssrf::pinned_client_builder().expect("Failed to set up TLS"),
        // Loopback goes direct: cleartext to it is allowed only because it
        // stays on the machine, and the proxy would carry it off (#3013).
        // Only the literals: a loopback name is refused before any send,
        // and one a check missed reaches the proxy, never this unpinned
        // direct path.
        Some(url) => client_builder(OutgoingTls::system())
            // invariant: as above
            .expect("Failed to set up TLS")
            .no_proxy()
            .proxy(
                reqwest::Proxy::all(url.as_str())
                    .expect("capabilities.egress_proxy validated at load")
                    .no_proxy(reqwest::NoProxy::from_string("127.0.0.0/8,::1")),
            ),
    }
}

/// The client a provider's OAuth refresh goes through (MIK-8020): the route
/// of [`build`], with redirects off, so a refresh token is never re-sent to a
/// redirect target and a connect error proves nothing was sent.
#[derive(Clone)]
pub(super) struct RefreshClient {
    pub(super) http: Client,
    /// The policy the route enforces, for typing a refused redirect target.
    pub(super) destination: crate::security::ssrf::DestinationPolicy,
}

/// [`RefreshClient`] for `proxy`. Its 30 s request timeout stays under the
/// refresh exchange's own bound.
///
/// # Panics
///
/// Panics if the reqwest client cannot be created, as [`build`] does.
pub(super) fn build_refresh(proxy: Option<&url::Url>) -> RefreshClient {
    use crate::security::ssrf::DestinationPolicy;
    RefreshClient {
        http: route(proxy)
            .timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("Failed to create HTTP client"),
        destination: if proxy.is_some() {
            DestinationPolicy::Configured
        } else {
            DestinationPolicy::Public
        },
    }
}

/// Maximum number of send attempts (1 initial + 2 retries) for transient
/// outbound transport failures.
pub(super) const MAX_SEND_ATTEMPTS: u32 = 3;

/// Send an outbound HTTP request, retrying transient transport failures with
/// exponential backoff, and recording the transport outcome on `health`.
///
/// Capability calls run inside the gateway's own tokio runtime, so a transient
/// connect failure reaching an upstream (e.g. a momentary blip reaching
/// `api.linear.app` under host load) otherwise surfaces directly as a
/// `BACKEND_ERROR` to the caller (MIK-5081).
///
/// Retry policy:
/// - **Connection** failures are always retried — no request bytes were sent,
///   so a retry is side-effect-free.
/// - **Timeout** failures are retried only when `retry_timeouts` is true (i.e.
///   the request is idempotent). A timeout on a non-idempotent POST may mean
///   the upstream already processed it, so blindly replaying it could duplicate
///   a side effect.
/// - HTTP error *statuses* (4xx/5xx) are returned unchanged (never retried) and
///   count as a live backend for health purposes.
///
/// Health: a transport success (any HTTP status) records success; exhausting
/// retries records a failure. The request is cloned per attempt; a
/// non-cloneable body is sent once.
/// Render an outbound transport error without the URL it was built from.
///
/// `reqwest::Error`'s `Display` appends `" for url (...)"` verbatim
/// (`reqwest-0.13.4/src/error.rs:279-280`), and reqwest's own docs on
/// [`reqwest::Error::without_url`] warn that the URL may carry a credential.
/// Backend URLs here are operator-configured and a query-string API key is a
/// common shape, so the raw error must never reach a log sink or a client.
pub(super) fn redact_url(e: reqwest::Error) -> reqwest::Error {
    e.without_url()
}

pub(super) async fn send_with_retry(
    request: reqwest::RequestBuilder,
    redirects: &AtomicU64,
    label: &str,
    retry_timeouts: bool,
    health: &crate::failsafe::HealthTracker,
) -> Result<reqwest::Response> {
    send_attempts(
        request,
        Hops::ByClient(redirects),
        label,
        retry_timeouts,
        health,
        MAX_SEND_ATTEMPTS,
        MAX_ANSWER_BYTES,
        None,
    )
    .await
}

/// The most one answer may carry, as for an HTTP or stdio backend. A call that
/// saves a file adds the file's own declared size (`save_file::answer_limit`).
pub(super) const MAX_ANSWER_BYTES: usize = crate::transport::DEFAULT_MAX_FRAME_BYTES;

/// Who decides on a call's redirects.
#[derive(Clone, Copy)]
pub(super) enum Hops<'a> {
    /// The client's own policy, which counts them here.
    ByClient(&'a AtomicU64),
    /// The send itself.
    Here,
}

/// [`send_with_retry`] with at most `max_attempts` attempts: a call to a
/// paced host makes one, since a second attempt is a request its pacer never
/// admitted. An answer over `max_answer` bytes is refused while it is read.
/// `signer` signs each attempt anew: Amazon refuses an old time.
#[allow(clippy::too_many_arguments)]
pub(super) async fn send_attempts(
    request: reqwest::RequestBuilder,
    hops: Hops<'_>,
    label: &str,
    retry_timeouts: bool,
    health: &crate::failsafe::HealthTracker,
    max_attempts: u32,
    max_answer: usize,
    signer: Option<&super::sigv4::Signer>,
) -> Result<reqwest::Response> {
    let started = std::time::Instant::now();
    let mut backoff_ms: u64 = 100;
    let mut request = Some(request);
    for attempt in 1..=max_attempts {
        // A non-cloneable body gets a single attempt: the best we can do.
        let (this, last) = match request
            .as_ref()
            .and_then(reqwest::RequestBuilder::try_clone)
        {
            Some(clone) => (clone, attempt == max_attempts),
            None => match request.take() {
                Some(only) => (only, true),
                // Taken only for a final attempt, which always returns.
                None => return Err(Error::Internal(format!("{label}: request already sent"))),
            },
        };
        let this = match signer {
            Some(signer) => signer.signed(this)?,
            None => this,
        };
        let e = match timed_attempt(this, hops, label, max_answer).await {
            Ok(resp) => {
                health.record_success(started.elapsed());
                return Ok(resp);
            }
            // The backend answered, only too much: no sign of bad health, and
            // asking again gets the same answer.
            Err(Failed::Body(e @ Error::ResponseTooLarge { .. })) => {
                health.record_success(started.elapsed());
                return Err(e);
            }
            Err(Failed::Body(e)) => {
                health.record_failure();
                return Err(e);
            }
            Err(Failed::Final(e)) => return Err(e),
            Err(Failed::Send(e)) => e,
        };
        // A refused destination is refused again: one attempt, no health mark.
        if let Some(refused) = crate::security::http_diagnostics::ssrf_refusal(&e) {
            crate::gateway::delivery_facts::refused_while_vouched();
            return Err(refused);
        }
        note_redirect_refusal(&e);
        let transient = e.is_connect() || (retry_timeouts && e.is_timeout());
        let e = redact_url(e);
        if transient && !last {
            tracing::warn!(
                label = label,
                attempt = attempt,
                backoff_ms = backoff_ms,
                error = %e,
                "transient outbound transport error; retrying"
            );
            tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
            backoff_ms *= 2;
            continue;
        }
        health.record_failure();
        return Err(Error::Transport(format!("{label} failed: {e}")));
    }
    // The final attempt always returns above; the loop cannot fall through.
    unreachable!("send_with_retry exhausted attempts without returning")
}

/// How one attempt failed: before an answer arrived, or reading its body.
enum Failed {
    Send(reqwest::Error),
    /// Already the caller's error: it broke on the way, or was too large.
    Body(Error),
    /// The caller's error, which tells nothing about the service the tool
    /// names: no retry and no health mark.
    Final(Error),
}

/// Where a call stands whose redirects the send decides on.
struct Hop {
    /// The address asked last.
    at: url::Url,
    /// How many redirects came so far.
    made: usize,
    /// The call has left its first origin: nothing of the tool's goes along
    /// any more, not even back to that origin.
    bare: bool,
}

impl Hop {
    /// Goes on to `to`, if the rules for a redirect allow it. `false` means
    /// that there were too many, so that the redirect is the answer.
    fn go_on(
        &mut self,
        first: &reqwest::Request,
        to: url::Url,
        label: &str,
    ) -> std::result::Result<bool, Failed> {
        self.made += 1;
        if let Err(Error::Protocol(reason)) =
            crate::security::ssrf::refuse_loopback_name(to.as_str())
        {
            return Err(refused_hop(reason));
        }
        if crate::capability::pacing::is_paced(to.as_str()) {
            crate::gateway::delivery_facts::refused_while_vouched();
            let text = Error::Transport(format!("{label} failed: error following redirect"));
            return Err(if self.away(first) {
                Failed::Final(text)
            } else {
                Failed::Body(text)
            });
        }
        match redirect_decision(self.made, to.as_str()) {
            RedirectDecision::Stop => return Ok(false),
            RedirectDecision::Reject(reason) => return Err(refused_hop(reason)),
            RedirectDecision::Follow => {}
        }
        if self.bare || !crate::transport::same_origin(first.url(), &to) {
            if holds_a_sent_value(first.headers(), to.as_str()) {
                return Err(refused_hop(UNNAMED.to_owned()));
            }
            let protected = crate::gateway::is_tls_or_loopback;
            if protected(&self.at) && !protected(&to) {
                return Err(refused_hop(other_origin_refusal(&to)));
            }
            let origin = to.origin().ascii_serialization();
            tracing::info!(%origin, "redirected: asking there without this tool's headers");
            self.bare = true;
        }
        self.at = to;
        Ok(true)
    }

    /// Whether the address asked last is another server's: its faults do not
    /// speak against the service the tool names. A call that came back is bare
    /// and no longer away.
    fn away(&self, first: &reqwest::Request) -> bool {
        !crate::transport::same_origin(first.url(), &self.at)
    }

    /// The request for the address this hop stands at.
    fn request(&self, first: &reqwest::Request) -> reqwest::Request {
        if self.bare {
            return reqwest::Request::new(first.method().clone(), self.at.clone());
        }
        // invariant: only a request without a body comes here (`decides_here`).
        let mut copy = first.try_clone().expect("no body to copy");
        *copy.url_mut() = self.at.clone();
        copy
    }

    /// The error for a status of 400 or more from a server asked bare.
    fn turned_away(&self, status: reqwest::StatusCode) -> Failed {
        let code = status.as_u16();
        if status.is_client_error() {
            let reason = other_origin_refusal(&self.at);
            return refused_hop(format!(
                "{reason}. Asked without this tool's headers, it answered {code}"
            ));
        }
        let origin = self.at.origin().ascii_serialization();
        Failed::Final(Error::Protocol(format!(
            "{origin}, where this service redirects, answered {code}"
        )))
    }
}

/// The refusal of a redirect whose address repeats a header value the tool
/// sends.
const UNNAMED: &str = "refusing a redirect to another origin: its address holds a value this \
                       tool sends, so it is not shown. If the service has moved, put its final \
                       address in the tool file";

/// A redirect refused here, recorded on the call's delivery.
fn refused_hop(reason: String) -> Failed {
    crate::gateway::delivery_facts::refused_while_vouched();
    Failed::Final(Error::Protocol(reason))
}

/// Where `sent` redirects, seen from `at`; `None` if it is an answer. The user
/// name, the password and the fragment are no part of the next request.
fn redirect_target(sent: &reqwest::Response, at: &url::Url) -> Option<url::Url> {
    if !matches!(sent.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
        return None;
    }
    let location = sent.headers().get(reqwest::header::LOCATION)?;
    let mut to = at.join(location.to_str().ok()?).ok()?;
    if !matches!(to.scheme(), "http" | "https") {
        return None;
    }
    to.set_username("").ok()?;
    to.set_password(None).ok()?;
    to.set_fragment(None);
    Some(to)
}

/// Whether the address `to` repeats a value of `headers`: a server can copy
/// what it was sent. Compared whole, word by word and, for cookies, value by
/// value, without regard to case, as a host name loses its capitals. What is
/// shorter than a stored header value, `Accept` and `Content-Type` are no
/// secrets. A plus counts as itself and as a space. An address that cannot be
/// decoded counts as one that does.
/// A copy in another form (split, hashed or encoded twice) is not seen.
fn holds_a_sent_value(headers: &reqwest::header::HeaderMap, to: &str) -> bool {
    use reqwest::header::{ACCEPT, CONTENT_TYPE, COOKIE};
    let read = |to: &str| Some(crate::security::agent_identity::percent_decode(to)?.to_lowercase());
    let (Some(plain), Some(spaced)) = (read(to), read(&to.replace('+', " "))) else {
        return true;
    };
    headers.iter().any(|(name, value)| {
        if name == ACCEPT || name == CONTENT_TYPE {
            return false;
        }
        let value = String::from_utf8_lossy(value.as_bytes()).to_lowercase();
        let cookies = value.split(';').filter(|_| name == COOKIE);
        let cookies = cookies.filter_map(|pair| Some(pair.split_once('=')?.1.trim()));
        std::iter::once(value.trim())
            .chain(value.split_whitespace())
            .chain(cookies)
            .any(|piece| {
                crate::config::secret_values::stores_header_value(piece)
                    && (plain.contains(piece) || spaced.contains(piece))
            })
    })
}

/// Whether the other host that a refusal of `sent` would name repeats a value
/// that went to `at`, in a header or in the query.
fn names_a_sent_value(
    at: &url::Url,
    headers: &reqwest::header::HeaderMap,
    sent: &reqwest::Result<reqwest::Response>,
) -> bool {
    let named = match sent {
        Ok(sent) => redirect_target(sent, at),
        // The client tells the new address only in the text of its refusal.
        Err(e) => crate::security::http_diagnostics::ssrf_refusal(e).and_then(|refusal| {
            let text = refusal.to_string();
            let mut words = text.split(' ').map(|word| word.trim_end_matches(':'));
            words.find_map(|word| url::Url::parse(word).ok())
        }),
    };
    let named = named.filter(|to| !crate::transport::same_origin(at, to));
    named
        .as_ref()
        .and_then(url::Url::host_str)
        .is_some_and(|host| {
            let stored = crate::config::secret_values::stores_header_value;
            holds_a_sent_value(headers, host)
                || (at.query_pairs()).any(|(_, v)| stored(&v) && host.contains(&v.to_lowercase()))
        })
}

/// Sends `first` and follows its redirects within its time limit: as it is
/// inside its origin, bare from the first hop that leaves it. Gives back the
/// answer, unread, and whether it is another server's.
async fn follow(
    client: &Client,
    first: reqwest::Request,
    timer: SendTimer,
    label: &str,
) -> std::result::Result<(reqwest::Response, SendTimer, bool), Failed> {
    let end = (first.timeout()).map(|limit| std::time::Instant::now() + *limit);
    let mut hop = Hop {
        at: first.url().clone(),
        made: 0,
        bare: false,
    };
    loop {
        let mut request = hop.request(&first);
        *request.timeout_mut() =
            end.map(|end| end.saturating_duration_since(std::time::Instant::now()));
        let sent = match client.execute(request).await {
            Ok(sent) => sent,
            Err(e) => {
                let evidence = if hop.made == 0 {
                    RedirectEvidence::NoRedirectFollowed
                } else {
                    RedirectEvidence::MayHaveRedirected
                };
                end_send(timer, &e, evidence);
                if !hop.away(&first)
                    || crate::security::http_diagnostics::ssrf_refusal(&e).is_some()
                {
                    return Err(Failed::Send(e));
                }
                let origin = hop.at.origin().ascii_serialization();
                return Err(Failed::Final(Error::Transport(format!(
                    "{label} failed: {origin}, where this service redirects, did not answer: {}",
                    redact_url(e)
                ))));
            }
        };
        let status = sent.status();
        // Back at the first origin without its key, a 4xx is still a refusal: no
        // sign-in is to be renewed for it.
        if (hop.bare && status.is_client_error()) || (hop.away(&first) && status.is_server_error())
        {
            timer.finish(End::Answered);
            return Err(hop.turned_away(status));
        }
        let Some(to) = redirect_target(&sent, &hop.at) else {
            return Ok((sent, timer, hop.away(&first)));
        };
        match hop.go_on(&first, to, label) {
            Ok(true) => {}
            Ok(false) => return Ok((sent, timer, hop.away(&first))),
            Err(refused) => {
                timer.finish(End::Failed);
                return Err(refused);
            }
        }
    }
}

/// One attempt, timed from the send through the body read, so a slow or
/// stalled body counts and the backoff between attempts does not. The body
/// is read here (every caller reads it whole), at most `max_answer` bytes of
/// it, and handed back in a rebuilt response, which callers read as they did
/// the original. The bytes are counted as decoded, so a small compressed
/// answer cannot unpack past the limit.
async fn timed_attempt(
    request: reqwest::RequestBuilder,
    hops: Hops<'_>,
    label: &str,
    max_answer: usize,
) -> std::result::Result<reqwest::Response, Failed> {
    let (client, built) = request.build_split();
    let request = built.map_err(Failed::Send)?;
    let timer = SendTimer::start();
    let (sent, timer, away) = match hops {
        Hops::Here => follow(&client, request, timer, label).await?,
        Hops::ByClient(redirects) => {
            let before = redirects.load(Ordering::SeqCst);
            let (at, headers) = (request.url().clone(), request.headers().clone());
            let sent = client.execute(request).await;
            if names_a_sent_value(&at, &headers, &sent) {
                timer.finish(End::Failed);
                return Err(refused_hop(UNNAMED.to_owned()));
            }
            match sent {
                Ok(sent) => (sent, timer, false),
                Err(e) => {
                    let evidence = if redirects.load(Ordering::SeqCst) == before {
                        RedirectEvidence::NoRedirectFollowed
                    } else {
                        RedirectEvidence::MayHaveRedirected
                    };
                    end_send(timer, &e, evidence);
                    return Err(Failed::Send(e));
                }
            }
        }
    };
    let (status, version, headers) = (sent.status(), sent.version(), sent.headers().clone());
    let mut timed_out = false;
    let read = Arc::new(ByteBudget::for_answer(max_answer))
        .read_or(sent, |e| {
            timed_out = e.is_timeout();
            Error::Protocol(format!(
                "{label}: failed to read the response body: {}",
                redact_url(e)
            ))
        })
        .await;
    match read {
        Ok(body) => {
            timer.finish(End::Answered);
            // The rebuilt response carries no request URL: no capability
            // caller reads one, and `status_error` strips it anyway.
            let mut rebuilt = axum::http::Response::new(body);
            *rebuilt.status_mut() = status;
            *rebuilt.version_mut() = version;
            *rebuilt.headers_mut() = headers;
            Ok(reqwest::Response::from(rebuilt))
        }
        Err(e) => {
            timer.finish(if matches!(e, Error::ResponseTooLarge { .. }) {
                End::Answered
            } else if timed_out {
                End::TimedOut
            } else {
                End::Failed
            });
            // A refusal (a 401, a 429) keeps its status even when its body
            // never arrives or is over the limit: callers classify by status
            // (credential refresh, rate limits), so it goes back with an empty body. A success
            // whose body failed is an error, never an empty success.
            if status.is_success() {
                // Another server's broken answer is not held against this one.
                let broke = away && !matches!(e, Error::ResponseTooLarge { .. });
                Err(if broke {
                    Failed::Final(e)
                } else {
                    Failed::Body(e)
                })
            } else {
                // Its headers too (a 429's Retry-After), less a length the
                // empty body no longer has.
                let mut empty = axum::http::Response::new(axum::body::Bytes::new());
                *empty.status_mut() = status;
                *empty.version_mut() = version;
                *empty.headers_mut() = headers;
                empty.headers_mut().remove(reqwest::header::CONTENT_LENGTH);
                Ok(reqwest::Response::from(empty))
            }
        }
    }
}

/// How a send that failed before any answer ended. An SSRF refusal with no
/// redirect response across the attempt refused the first hop, which was
/// never sent to: nothing is noted. After a redirect response a server
/// answered first, so the send failed (a concurrent call's redirect can only
/// add such a sample: see [`CapabilityClient`]). A timeout is reqwest's own
/// flag, read before the error is wrapped as `Transport`.
fn end_send(timer: SendTimer, e: &reqwest::Error, evidence: RedirectEvidence) {
    if crate::security::http_diagnostics::ssrf_refusal(e).is_some()
        && evidence == RedirectEvidence::NoRedirectFollowed
    {
        timer.discard();
    } else if e.is_timeout() {
        timer.finish(End::TimedOut);
    } else {
        timer.finish(End::Failed);
    }
}
