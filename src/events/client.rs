// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The one outbound client for callbacks (design §3.5): every name resolved
//! once and pinned against the deny list, IP literals checked before use, no
//! environment proxy, no redirects, bounded time and bounded reads. The
//! verification POST and every delivery go through it.

use std::net::IpAddr;
use std::time::Duration;

use base64::Engine as _;
use hmac::{KeyInit, Mac};
use rustls::pki_types::CertificateDer;
use subtle::ConstantTimeEq;

use super::types::CallbackFailure;
use crate::hashing::HmacSha256;
use crate::outgoing_tls::{OutgoingTls, Roots, client_builder};
use crate::security::http_diagnostics::is_tls_failure;
use crate::security::ssrf::{PinningResolver, SystemResolver, in_allowed, ssrf_denial};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
pub(super) const TOTAL_TIMEOUT: Duration = Duration::from_secs(10);
/// The verification echo is the only body the gateway reads.
const MAX_READ: usize = 4096;

/// Whether a POST reads the answer's body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReadBody {
    /// Read a 2xx body up to `MAX_READ` (the verification echo).
    Echo,
    /// Read nothing: a delivery needs only the status.
    Discard,
}

/// What the endpoint answered. Only the status and `Retry-After` are kept;
/// headers and the body of a delivery answer are never read.
#[derive(Debug)]
pub(crate) struct Answer {
    pub status: u16,
    pub retry_after: Option<Duration>,
    pub body: Vec<u8>,
}

/// The hardened callback client.
pub(crate) struct CallbackClient {
    http: reqwest::Client,
    allowed: Vec<(IpAddr, u8)>,
}

impl CallbackClient {
    /// Build the client; `allowed` is `events.callback_allow_private`.
    ///
    /// # Errors
    /// The TLS backend failed to initialise.
    pub(crate) fn new(allowed: Vec<(IpAddr, u8)>) -> crate::Result<Self> {
        Self::build(allowed, crate::debug_trust_roots::extra_roots())
    }

    /// As [`Self::new`], also trusting `root`: a test receiver's own CA, so a
    /// row can deliver over TLS without a process-wide trust file.
    #[cfg(test)]
    pub(crate) fn trusting(
        allowed: Vec<(IpAddr, u8)>,
        root: CertificateDer<'static>,
    ) -> crate::Result<Self> {
        let mut roots = crate::debug_trust_roots::extra_roots();
        roots.push(root);
        Self::build(allowed, roots)
    }

    fn build(
        allowed: Vec<(IpAddr, u8)>,
        extra_roots: Vec<CertificateDer<'static>>,
    ) -> crate::Result<Self> {
        let tls = OutgoingTls {
            roots: Roots::SystemPlus(extra_roots),
            client_identity: None,
        };
        let http = client_builder(tls)
            .map_err(|e| crate::Error::Config(format!("events callback client: {e}")))?
            .no_proxy()
            .dns_resolver(PinningResolver::new(SystemResolver).with_allowed(allowed.clone()))
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(TOTAL_TIMEOUT)
            .build()
            .map_err(|e| crate::Error::Config(format!("events callback client: {e}")))?;
        Ok(Self { http, allowed })
    }

    /// Refuse an IP-literal host the deny list covers: a literal never
    /// reaches the pinning resolver, so it is checked here, before each use.
    pub(crate) fn check_literal(&self, url: &url::Url) -> Result<(), CallbackFailure> {
        let literal = match url.host() {
            Some(url::Host::Ipv4(v4)) => IpAddr::V4(v4),
            Some(url::Host::Ipv6(v6)) => IpAddr::V6(v6),
            _ => return Ok(()),
        };
        if crate::security::ssrf::is_private_or_reserved(literal)
            && !in_allowed(&self.allowed, literal)
        {
            return Err(CallbackFailure::ConnectionRefused);
        }
        Ok(())
    }

    /// POST the verification envelope and require the challenge echoed back.
    pub(crate) async fn verify(
        &self,
        url: &url::Url,
        handle: &str,
        key: &[u8],
    ) -> Result<(), CallbackFailure> {
        #[allow(
            clippy::disallowed_methods,
            reason = "nonce: a verification challenge the subscriber echoes, never a credential"
        )]
        let challenge =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>());
        let body = serde_json::to_vec(&serde_json::json!({
            "type": "verification",
            "challenge": challenge,
        }))
        .unwrap_or_default();
        #[allow(clippy::disallowed_methods, reason = "id: the verification message id")]
        let id_bytes = rand::random::<[u8; 16]>();
        let id = format!("msg_verification_{}", hex::encode(id_bytes));
        let answer = self
            .post(url, handle, &id, &[key], body, ReadBody::Echo)
            .await?;
        match answer.status {
            400..=499 => return Err(CallbackFailure::Http4xx),
            500..=599 => return Err(CallbackFailure::Http5xx),
            200..=299 => {}
            _ => return Err(CallbackFailure::ChallengeFailed),
        }
        let answer: serde_json::Value =
            serde_json::from_slice(&answer.body).map_err(|_| CallbackFailure::ChallengeFailed)?;
        let got = answer
            .get("challenge")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default();
        if bool::from(got.as_bytes().ct_eq(challenge.as_bytes())) {
            Ok(())
        } else {
            Err(CallbackFailure::ChallengeFailed)
        }
    }

    /// One signed POST, signed with a fresh timestamp: the only function
    /// that puts callback bytes on the wire. A transport failure is its
    /// category; any HTTP answer is returned for the caller to judge.
    pub(crate) async fn post(
        &self,
        url: &url::Url,
        handle: &str,
        webhook_id: &str,
        keys: &[&[u8]],
        body: Vec<u8>,
        read: ReadBody,
    ) -> Result<Answer, CallbackFailure> {
        // The challenge POST's own reading dates its signature (MIK-8202).
        let now = crate::clock::utc_now();
        self.post_tracked(url, handle, webhook_id, Signing { keys, now }, body, read)
            .await
            .map_err(|(failure, _)| failure)
    }

    /// [`Self::post`], and with a failure whether it came before any byte of
    /// the request could be written (a refused literal, DNS, connect or TLS
    /// failure), so a caller can tell a body that never left the process.
    pub(crate) async fn post_tracked(
        &self,
        url: &url::Url,
        handle: &str,
        webhook_id: &str,
        signing: Signing<'_>,
        body: Vec<u8>,
        read: ReadBody,
    ) -> Result<Answer, (CallbackFailure, bool)> {
        let Signing { keys, now } = signing;
        self.check_literal(url).map_err(|failure| (failure, true))?;
        // The sender's reading dates the signature. A signer refuses on a
        // clock that cannot be read (before 1970): nothing is sent (MIK-8202).
        let timestamp = now
            .map_err(|_| (CallbackFailure::ClockUnreadable, true))?
            .timestamp()
            .to_string();
        let signature = sign(keys, webhook_id, &timestamp, &body);
        let mut response = self
            .http
            .post(url.clone())
            .header("content-type", "application/json")
            .header("webhook-id", webhook_id)
            .header("webhook-timestamp", &timestamp)
            .header("webhook-signature", signature)
            .header("x-mcp-subscription-id", handle)
            .body(body)
            .send()
            .await
            .map_err(|e| (classify(&e), e.is_connect()))?;
        let status = response.status();
        let retry_after = response
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| retry_after(v, crate::clock::utc_now().ok()));
        let mut answer = Answer {
            status: status.as_u16(),
            retry_after,
            body: Vec::new(),
        };
        if read == ReadBody::Discard || !status.is_success() {
            return Ok(answer);
        }
        while let Some(chunk) = response.chunk().await.map_err(|e| (classify(&e), false))? {
            if answer.body.len() + chunk.len() > MAX_READ {
                return Err((CallbackFailure::ChallengeFailed, false));
            }
            answer.body.extend_from_slice(&chunk);
        }
        Ok(answer)
    }
}

/// The failure category of a transport error. Only the category leaves.
fn classify(error: &reqwest::Error) -> CallbackFailure {
    if error.is_timeout() {
        return CallbackFailure::Timeout;
    }
    if ssrf_denial(error).is_some() {
        return CallbackFailure::ConnectionRefused;
    }
    if is_tls_failure(error) {
        return CallbackFailure::TlsError;
    }
    CallbackFailure::ConnectionRefused
}

/// Standard Webhooks `webhook-signature`: one `v1,<base64 HMAC-SHA256>` per
/// key over `id.timestamp.body`, space-separated, newest key first.
/// What signs one POST: the keys, and the sender's one reading of the clock,
/// which dates the signature (MIK-8202).
pub(crate) struct Signing<'a> {
    pub keys: &'a [&'a [u8]],
    pub now: Result<chrono::DateTime<chrono::Utc>, crate::clock::ClockBeforeEpoch>,
}

pub(crate) fn sign(keys: &[&[u8]], id: &str, timestamp: &str, body: &[u8]) -> String {
    keys.iter()
        .map(|key| {
            // invariant: HMAC-SHA256 accepts a key of any length.
            let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
            mac.update(id.as_bytes());
            mac.update(b".");
            mac.update(timestamp.as_bytes());
            mac.update(b".");
            mac.update(body);
            format!(
                "v1,{}",
                base64::engine::general_purpose::STANDARD.encode(mac.finalize().into_bytes())
            )
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// The key bytes of a `whsec_` secret of 24..=64 decoded bytes, else `None`.
pub(crate) fn decode_whsec(secret: &str) -> Option<Vec<u8>> {
    let raw = base64::engine::general_purpose::STANDARD
        .decode(secret.strip_prefix("whsec_")?)
        .ok()?;
    (24..=64).contains(&raw.len()).then_some(raw)
}

/// A `Retry-After` value: delta-seconds, or an HTTP-date (RFC 9110
/// section 10.2.3), as the wait from `now`. A date in the past waits zero.
/// `now` is `None` on a clock that cannot be read: a delay in seconds still
/// stands, and only an HTTP date, which needs the clock, is ignored
/// (MIK-8202).
fn retry_after(value: &str, now: Option<chrono::DateTime<chrono::Utc>>) -> Option<Duration> {
    let value = value.trim();
    if let Ok(seconds) = value.parse::<u64>() {
        return Some(Duration::from_secs(seconds));
    }
    let now = now?;
    let at = chrono::DateTime::parse_from_rfc2822(value).ok()?;
    Some(
        (at.with_timezone(&chrono::Utc) - now)
            .to_std()
            .unwrap_or_default(),
    )
}

#[cfg(tp5)]
#[cfg(test)]
#[path = "client_tests.rs"]
mod tests;
