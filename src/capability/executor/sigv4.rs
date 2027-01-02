// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Signs a request the way Amazon asks for (Signature Version 4).
//!
//! The secret key goes into the calculation and never into the request.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use hmac::{KeyInit as _, Mac as _};
use reqwest::header::{AUTHORIZATION, HeaderValue};

use super::CapabilityExecutor;
use super::request::encoded;
use crate::capability::execution_context::{RefusalTest, record_refusal};
use crate::capability::{AuthConfig, CapabilityExecutionContext, amazon};
use crate::hashing::{HmacSha256, sha256_hex};
use crate::{Error, Result};

/// The keys of one sign-in. Only the secret stays here; it is never sent.
pub(super) struct Keys {
    pub(super) id: String,
    pub(super) secret: String,
    pub(super) token: Option<String>,
}

impl Keys {
    /// All of them, for the text of an answer that repeats the request.
    pub(super) fn all(&self) -> impl Iterator<Item = String> {
        let token = self.token.as_ref();
        [&self.id, &self.secret].into_iter().chain(token).cloned()
    }
}

/// What every attempt of one call is signed with.
pub(super) struct Signer {
    pub(super) keys: Keys,
    pub(super) scope: String,
}

impl Signer {
    /// `request`, signed for this moment.
    pub(super) fn signed(
        &self,
        request: reqwest::RequestBuilder,
    ) -> Result<reqwest::RequestBuilder> {
        let (client, request) = request.build_split();
        let mut request = request.map_err(|e| {
            let e = super::client::redact_url(e);
            Error::Protocol(format!("Request: could not be built: {e}"))
        })?;
        let now = crate::clock::utc_now().map_err(|_| {
            let why = "the call was not sent: this machine's clock could not be read, and a \
                       signature needs the time";
            Error::Config(why.to_string())
        })?;
        sign(&mut request, &self.keys, &self.scope, now)?;
        Ok(reqwest::RequestBuilder::from_parts(client, request))
    }
}

/// Refuses a signature for a server that is not Amazon's: the session token goes
/// with it, as it is.
pub(super) fn require_amazon(url: &str, auth: &AuthConfig) -> Result<()> {
    if !amazon::signs(auth) || url::Url::parse(url).is_ok_and(|url| amazon::may_sign(&url)) {
        return Ok(());
    }
    let refused = Error::Config("only Amazon's own servers get a signature".to_string());
    record_refusal(&refused, RefusalTest::AnotherHost);
    Err(refused)
}

impl CapabilityExecutor {
    /// What the calls of a tool with this `auth` are signed with; `None` when
    /// they are not signed. A missing key is named, the id first.
    pub(super) async fn signer(
        &self,
        auth: &AuthConfig,
        context: &CapabilityExecutionContext,
    ) -> Result<Option<Signer>> {
        if !amazon::signs(auth) {
            return Ok(None);
        }
        let parts = auth.key.strip_prefix("env:").zip(amazon::scope(auth));
        let (name, (scope, _)) = parts.ok_or_else(|| {
            let why = "a call signed for Amazon needs `key: env:NAME` and one entry in `scopes`";
            Error::Config(why.to_string())
        })?;
        let [id, secret, token] = amazon::variables(name);
        let one = |variable: String| AuthConfig {
            auth_type: "api_key".to_string(),
            key: format!("env:{variable}"),
            ..auth.clone()
        };
        let id = self.fetch_credential(&one(id), context).await?;
        let secret = self.fetch_credential(&one(secret), context).await?;
        let token = self.env.get().resolve(&token);
        Ok(Some(Signer {
            keys: Keys {
                id,
                secret,
                token: token.filter(|token| !token.is_empty()),
            },
            scope: scope.to_string(),
        }))
    }
}

fn mac(key: &[u8], text: &str) -> Vec<u8> {
    // invariant: HMAC accepts any key length, so this cannot panic.
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(text.as_bytes());
    mac.finalize().into_bytes().to_vec()
}

/// The query as Amazon reads it, a blank as `%20` and `=` also without a value:
/// in the order it has, and sorted.
fn queries(url: &url::Url) -> [String; 2] {
    let mut pairs: Vec<_> = url
        .query_pairs()
        .map(|(name, value)| (encoded(&name, b""), encoded(&value, b"")))
        .collect();
    let text = |pairs: &[(String, String)]| {
        let pairs: Vec<_> = pairs.iter().map(|(n, v)| format!("{n}={v}")).collect();
        pairs.join("&")
    };
    let sent = text(&pairs);
    pairs.sort();
    [sent, text(&pairs)]
}

/// The headers that are signed, by name: `host`, `content-type` and every
/// `x-amz-`, their values without outer and double blanks.
fn signed_headers(request: &reqwest::Request) -> Result<BTreeMap<String, String>> {
    let host = request.url().host_str().unwrap_or_default();
    let host = match request.url().port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    };
    let mut signed = BTreeMap::from([("host".to_string(), host)]);
    for name in request.headers().keys() {
        let text = name.as_str();
        if text != "content-type" && !text.starts_with("x-amz-") {
            continue;
        }
        let mut values = Vec::new();
        for value in request.headers().get_all(name) {
            let value = value.to_str().map_err(|_| {
                Error::Config(format!("a signed header cannot hold this text: {text}"))
            })?;
            values.push(value.split_whitespace().collect::<Vec<_>>().join(" "));
        }
        signed.insert(text.to_string(), values.join(","));
    }
    Ok(signed)
}

fn header(text: &str, secret: bool) -> Result<HeaderValue> {
    // The text can be a key, so it is not repeated.
    let mut value = HeaderValue::from_str(text)
        .map_err(|_| Error::Config("an Amazon key holds a character no header can".to_string()))?;
    value.set_sensitive(secret);
    Ok(value)
}

/// Signs `request` for `scope`, a region and a service such as `us-east-1/ses`.
pub(super) fn sign(
    request: &mut reqwest::Request,
    keys: &Keys,
    scope: &str,
    at: DateTime<Utc>,
) -> Result<()> {
    let body = match request.body() {
        None => sha256_hex(b""),
        // Every body is complete here. One made while it is sent would have no
        // bytes yet, and a signature over none would not be over what is sent.
        Some(body) => sha256_hex(body.as_bytes().ok_or_else(|| {
            Error::Config("a body without its bytes cannot be signed".to_string())
        })?),
    };
    // Amazon reads a `+` as a plus, not as a blank, so that is not sent. The
    // order is the caller's, as a service can go by it; Amazon sorts its copy.
    let [query, sorted] = queries(request.url());
    if request.url().query().is_some() {
        request.url_mut().set_query(Some(&query));
    }
    let stamp = at.format("%Y%m%dT%H%M%SZ").to_string();
    let day = &stamp[..8];
    let headers = request.headers_mut();
    headers.insert("x-amz-date", header(&stamp, false)?);
    headers.remove("x-amz-security-token");
    if let Some(token) = &keys.token {
        headers.insert("x-amz-security-token", header(token, true)?);
    }

    let signed = signed_headers(request)?;
    let names = signed.keys().cloned().collect::<Vec<_>>().join(";");
    let lines: String = signed
        .iter()
        .flat_map(|(name, value)| [name.as_str(), ":", value, "\n"])
        .collect();
    let canonical = format!(
        "{}\n{}\n{sorted}\n{lines}\n{names}\n{body}",
        request.method(),
        encoded(request.url().path(), b"/"),
    );
    let within = format!("{day}/{scope}/aws4_request");
    let hash = sha256_hex(canonical.as_bytes());
    let text = format!("AWS4-HMAC-SHA256\n{stamp}\n{within}\n{hash}");
    let mut key = mac(format!("AWS4{}", keys.secret).as_bytes(), day);
    for part in scope.split('/').chain(["aws4_request"]) {
        key = mac(&key, part);
    }
    let signature = hex::encode(mac(&key, &text));
    let id = &keys.id;
    let value = format!(
        "AWS4-HMAC-SHA256 Credential={id}/{within}, SignedHeaders={names}, Signature={signature}"
    );
    request
        .headers_mut()
        .insert(AUTHORIZATION, header(&value, true)?);
    Ok(())
}

#[cfg(tp4)]
#[cfg(test)]
#[path = "sigv4_tests.rs"]
mod tests;
