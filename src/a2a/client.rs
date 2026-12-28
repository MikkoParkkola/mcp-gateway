// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A2A 1.0 JSON-RPC client over the backend's guarded HTTP client.
//!
//! The `reqwest::Client` is built by the caller from
//! `transport::http::guarded_client`, so pinned resolution and the redirect
//! policy (same origin, SSRF-clean) apply to every request made here. This
//! module adds the one rule the HTTP transport never needed: the endpoint an
//! Agent Card advertises is agent-supplied and must share the configured
//! origin, so configured credentials never leave it.

use crate::error::rpc_codes::INTERNAL_ERROR;
use serde_json::{Value, json};
use std::sync::Arc;

use url::Url;

use super::types::{
    AgentCard, DEFAULT_CARD_PATH, Message, PROTOCOL_VERSION, SendMessageResponse, Task,
};
use crate::security::{diagnostic_url, safe_request_error, safe_reqwest_message};
use crate::transport::{Lender, ReadFailure, read_within};
use crate::{Error, Result};

/// The A2A 1.0 version header. `.json()` sets `Content-Type` itself.
const VERSION_HEADER: &str = "A2A-Version";

/// The JSON-RPC interface a call goes to, chosen from the card. Its URL can
/// carry the operator's `a2a_url` credentials, so it never prints them.
#[derive(Clone)]
pub(crate) struct Endpoint {
    pub url: String,
    pub tenant: Option<String>,
}

impl std::fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Endpoint")
            .field("url", &diagnostic_url(&self.url))
            .field("tenant", &self.tenant)
            .finish()
    }
}

/// What one call came back as: its decoded result, or the agent's own error.
pub(crate) enum Reply<T> {
    Answer(T),
    /// The agent's own JSON-RPC error, passed on as the agent's.
    AgentError {
        code: i32,
        message: String,
    },
}

/// Cheap to clone: the HTTP client is a handle to one shared pool. A clone is
/// what a spawned `CancelTask` carries.
#[derive(Clone)]
pub(crate) struct A2aClient {
    http: reqwest::Client,
    origin: Url,
    card_url: String,
    headers: Vec<(String, String)>,
    /// Set on a lent-only per-user slot: every send carries only the loan its
    /// call selects from this lender, never a configured header.
    lender: Option<Arc<Lender>>,
}

impl A2aClient {
    /// `a2a_url` must parse; `card_path` must be a path, never a URL.
    pub(crate) fn new(
        a2a_url: &str,
        card_path: Option<&str>,
        headers: Vec<(String, String)>,
        http: reqwest::Client,
    ) -> Result<Self> {
        Self::build(a2a_url, card_path, headers, http, None)
    }

    /// A client for a lent-only per-user slot: no configured header and no
    /// `a2a_url` userinfo header, only what `lender` lends each call.
    pub(crate) fn new_lent_only(
        a2a_url: &str,
        card_path: Option<&str>,
        http: reqwest::Client,
        lender: Arc<Lender>,
    ) -> Result<Self> {
        Self::build(a2a_url, card_path, Vec::new(), http, Some(lender))
    }

    /// Whether every send must carry a dispatch's lent credential.
    pub(crate) fn is_lent_only(&self) -> bool {
        self.lender.is_some()
    }

    /// The headers the slot start's own sends carry: the starting dispatch's
    /// loan on a lent-only slot, none otherwise.
    pub(crate) fn start_call(&self) -> Vec<(String, String)> {
        self.lender
            .as_ref()
            .map(|lender| lender.start_call())
            .unwrap_or_default()
    }

    fn build(
        a2a_url: &str,
        card_path: Option<&str>,
        mut headers: Vec<(String, String)>,
        http: reqwest::Client,
        lender: Option<Arc<Lender>>,
    ) -> Result<Self> {
        let mut origin = Url::parse(a2a_url).map_err(|e| {
            Error::Config(format!(
                "a2a_url {} is not a URL: {e}",
                diagnostic_url(a2a_url)
            ))
        })?;
        let path = card_path.unwrap_or(DEFAULT_CARD_PATH);
        if !path.starts_with('/') || path.contains("://") {
            return Err(Error::Config(format!(
                "a2a_agent_card_path must be a path starting with '/', got {path:?}"
            )));
        }
        // Credentials written into `a2a_url`, as curl takes them, become one
        // configured `Authorization: Basic` header and leave every URL. As a
        // header they follow the precedence rule in `with_headers`: an
        // explicit configured `Authorization` wins over them, and a per-request
        // (propagated) one replaces them, so an agent never sees two.
        if !origin.username().is_empty() || origin.password().is_some() {
            let basic = url_basic_auth(&http, &origin);
            let _ = origin.set_username("");
            let _ = origin.set_password(None);
            let explicit = headers
                .iter()
                .any(|(name, _)| name.eq_ignore_ascii_case("authorization"));
            if let Some(basic) = basic.filter(|_| !explicit && lender.is_none()) {
                headers.push(("Authorization".to_owned(), basic));
            }
        }
        // The card lives at a path on the agent's origin, whatever path,
        // query or fragment `a2a_url` itself carries.
        let mut card_url = origin.clone();
        card_url.set_path(path);
        card_url.set_query(None);
        card_url.set_fragment(None);
        let card_url = card_url.to_string();
        Ok(Self {
            http,
            origin,
            card_url,
            headers,
            lender,
        })
    }

    /// The configured target, credentials removed, for diagnostics.
    pub(crate) fn target(&self) -> String {
        diagnostic_url(self.origin.as_str())
    }

    /// Fetch the Agent Card (also the liveness probe).
    pub(crate) async fn fetch_card(&self, extra_headers: &[(String, String)]) -> Result<AgentCard> {
        let request = self
            .with_headers(self.http.get(&self.card_url), extra_headers)
            .await?;
        let response = request.send().await.map_err(|e| {
            safe_request_error(
                &format!("A2A Agent Card fetch from {} failed", self.target()),
                &e,
            )
        })?;
        if !response.status().is_success() {
            return Err(Error::Protocol(format!(
                "A2A Agent Card at {} returned HTTP {}",
                diagnostic_url(&self.card_url),
                response.status()
            )));
        }
        parse_card(read_capped_json(response, "A2A Agent Card").await?)
    }

    /// The first JSON-RPC 1.x interface of `card`, held to the configured
    /// origin.
    pub(crate) fn endpoint(&self, card: &AgentCard) -> Result<Endpoint> {
        let Some(interface) = card.supported_interfaces.iter().find(|i| i.is_jsonrpc_v1()) else {
            // A 0.3 card names its version once, at the top, and its binding
            // defaults to JSON-RPC there.
            let legacy = card.protocol_version.as_ref().map(|version| {
                let binding = card.preferred_transport.as_deref().unwrap_or("JSONRPC");
                format!("{binding} {version}")
            });
            let offered: Vec<String> = card
                .supported_interfaces
                .iter()
                .map(|i| format!("{} {}", i.protocol_binding, i.protocol_version))
                .chain(legacy)
                .collect();
            return Err(Error::Protocol(format!(
                "A2A agent at {} offers no JSONRPC 1.x interface (offered: [{}]); \
                 this gateway speaks A2A {PROTOCOL_VERSION}",
                self.target(),
                offered.join(", ")
            )));
        };
        let same_origin =
            Url::parse(&interface.url).is_ok_and(|url| url.origin() == self.origin.origin());
        if !same_origin {
            return Err(Error::Protocol(format!(
                "A2A agent card advertises endpoint {} on another origin than the configured {}; \
                 refusing to send configured credentials there",
                diagnostic_url(&interface.url),
                self.target()
            )));
        }
        Ok(Endpoint {
            url: without_credentials(&interface.url),
            tenant: interface.tenant.clone(),
        })
    }

    /// One `SendMessage` that returns once the agent has created its task.
    pub(crate) async fn send_message(
        &self,
        endpoint: &Endpoint,
        message: Message,
        extra_headers: &[(String, String)],
    ) -> Result<Reply<Box<SendMessageResponse>>> {
        let params = json!({
            "message": message,
            // Return as soon as the task exists: the bridge must hold the task
            // id while it waits, or a cancel during the wait reaches nothing.
            "configuration": {
                "acceptedOutputModes": ["text/plain", "application/json"],
                "returnImmediately": true,
                // The bridge never reads a task's history: asking for none
                // keeps a long conversation from filling the reply cap.
                "historyLength": 0,
            },
        });
        let envelope = self
            .rpc(endpoint, "SendMessage", params, extra_headers)
            .await?;
        decode_reply(&envelope)
    }

    /// `GetTask`: the task's current state.
    pub(crate) async fn get_task(
        &self,
        endpoint: &Endpoint,
        task_id: &str,
        extra_headers: &[(String, String)],
    ) -> Result<Reply<Task>> {
        let envelope = self
            .rpc(
                endpoint,
                "GetTask",
                json!({"id": task_id, "historyLength": 0}),
                extra_headers,
            )
            .await?;
        decode_task(&envelope, "GetTask")
    }

    /// `CancelTask`: ask the agent to stop the task.
    pub(crate) async fn cancel_task(
        &self,
        endpoint: &Endpoint,
        task_id: &str,
        extra_headers: &[(String, String)],
    ) -> Result<Reply<Task>> {
        let envelope = self
            .rpc(
                endpoint,
                "CancelTask",
                json!({"id": task_id}),
                extra_headers,
            )
            .await?;
        decode_task(&envelope, "CancelTask")
    }

    /// One JSON-RPC request to `endpoint`; the raw envelope it answered with.
    async fn rpc(
        &self,
        endpoint: &Endpoint,
        method: &str,
        mut params: Value,
        extra_headers: &[(String, String)],
    ) -> Result<Value> {
        if let Some(tenant) = &endpoint.tenant {
            params["tenant"] = json!(tenant);
        }
        let body = json!({
            "jsonrpc": "2.0",
            "id": crate::ids::new_v4().to_string(),
            "method": method,
            "params": params,
        });
        let request = self
            .with_headers(self.http.post(&endpoint.url).json(&body), extra_headers)
            .await?;
        let response = request.send().await.map_err(|e| {
            safe_request_error(
                &format!("A2A {method} to {} failed", diagnostic_url(&endpoint.url)),
                &e,
            )
        })?;
        if !response.status().is_success() {
            return Err(Error::Protocol(format!(
                "A2A {method} to {} returned HTTP {}",
                diagnostic_url(&endpoint.url),
                response.status()
            )));
        }
        read_capped_json(response, &format!("A2A {method} reply")).await
    }

    /// The request's headers: on a lent-only slot the one loan the call's own
    /// headers select, checked first, and never a configured header;
    /// otherwise configured headers, then this request's own. Then the
    /// protocol version.
    ///
    /// # Errors
    ///
    /// On a lent-only slot, the lender's refusal.
    async fn with_headers(
        &self,
        request: reqwest::RequestBuilder,
        extra_headers: &[(String, String)],
    ) -> Result<reqwest::RequestBuilder> {
        let request = match &self.lender {
            Some(lender) => {
                let lent = lender.lent_for(extra_headers).await?;
                Self::merge(request, &[], &lent)
            }
            None => Self::merge(request, &self.headers, extra_headers),
        };
        Ok(request.header(VERSION_HEADER, PROTOCOL_VERSION))
    }

    /// `configured` headers, then `own`. A header in `own` replaces a
    /// configured one of the same name: a propagated identity must not travel
    /// beside the static credential. The protocol version is the bridge's to
    /// state: a configured or per-request `A2A-Version` would put a second,
    /// conflicting one on the wire.
    fn merge(
        mut request: reqwest::RequestBuilder,
        configured: &[(String, String)],
        own: &[(String, String)],
    ) -> reqwest::RequestBuilder {
        let overridden = |name: &str| own.iter().any(|(o, _)| o.eq_ignore_ascii_case(name));
        let version = |name: &str| name.eq_ignore_ascii_case(VERSION_HEADER);
        for (name, value) in configured
            .iter()
            .filter(|(name, _)| !overridden(name) && !version(name))
        {
            request = request.header(name.as_str(), value.as_str());
        }
        for (name, value) in own.iter().filter(|(name, _)| !version(name)) {
            request = request.header(name.as_str(), value.as_str());
        }
        request
    }
}

/// The `Authorization: Basic` value for the credentials in `url`, computed by
/// the HTTP client itself (it decodes the userinfo exactly as it would send
/// it) on a request that is built and never sent.
fn url_basic_auth(http: &reqwest::Client, url: &Url) -> Option<String> {
    let request = http.get(url.as_str()).build().ok()?;
    let value = request.headers().get(reqwest::header::AUTHORIZATION)?;
    value.to_str().ok().map(str::to_owned)
}

/// `endpoint` without userinfo: the client would turn it into a second
/// `Authorization` header beside the configured one. Credentials come only
/// from the configuration.
fn without_credentials(endpoint: &str) -> String {
    let Ok(mut url) = Url::parse(endpoint) else {
        return endpoint.to_owned();
    };
    let _ = url.set_username("");
    let _ = url.set_password(None);
    url.to_string()
}

/// The largest card or reply this bridge reads, the default stdio frame
/// limit: an agent cannot make the gateway buffer an unbounded body.
const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Read `response` as JSON, refusing a body over [`MAX_BODY_BYTES`] as soon
/// as it is exceeded, before it is buffered whole.
async fn read_capped_json(response: reqwest::Response, what: &str) -> Result<Value> {
    let broken = |e: reqwest::Error| {
        Error::Protocol(safe_reqwest_message(&format!("{what} read failed"), &e))
    };
    let unread = |failure: ReadFailure| match failure {
        ReadFailure::TooLarge(limit) => {
            Error::Protocol(format!("{what} exceeds {limit} bytes; refused"))
        }
        ReadFailure::Broken(e) => broken(e),
    };
    // Boxed: every future that sends to an agent would otherwise carry the
    // read inline (clippy::large_futures).
    let read = Box::pin(async {
        let whole = read_within(response, MAX_BODY_BYTES).await;
        whole.map_err(unread)?.bytes().await.map_err(broken)
    });
    let body = read.await?;
    serde_json::from_slice(&body).map_err(|e| malformed(what, &e))
}

/// The card the agent served.
fn parse_card(card: Value) -> Result<AgentCard> {
    serde_json::from_value(card).map_err(|e| malformed("A2A Agent Card", &e))
}

/// `what` did not decode. A serde error can quote a value the agent sent
/// (`invalid type: string "…"`), so only where it broke is named.
fn malformed(what: &str, e: &serde_json::Error) -> Error {
    Error::Protocol(format!(
        "{what} is malformed (line {}, column {})",
        e.line(),
        e.column()
    ))
}

/// A JSON-RPC envelope as the agent's error or its raw result.
fn decode_envelope(envelope: &Value) -> Result<Reply<Value>> {
    // `"error": null` beside a result is a success some agents send; only an
    // error object is the agent's error.
    if let Some(error) = envelope.get("error").filter(|error| !error.is_null()) {
        let code = error
            .get("code")
            .and_then(Value::as_i64)
            .and_then(|code| i32::try_from(code).ok())
            .unwrap_or(INTERNAL_ERROR);
        let message = error
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("the agent returned an error without a message")
            .to_owned();
        return Ok(Reply::AgentError { code, message });
    }
    envelope
        .get("result")
        .cloned()
        .map(Reply::Answer)
        .ok_or_else(|| Error::Protocol("A2A reply has neither result nor error".into()))
}

/// A `SendMessage` envelope: the agent's error, or exactly one of a task and
/// a message.
fn decode_reply(envelope: &Value) -> Result<Reply<Box<SendMessageResponse>>> {
    let result = match decode_envelope(envelope)? {
        Reply::Answer(result) => result,
        Reply::AgentError { code, message } => return Ok(Reply::AgentError { code, message }),
    };
    let reply: SendMessageResponse =
        serde_json::from_value(result).map_err(|e| malformed("A2A SendMessage result", &e))?;
    if reply.task.is_some() == reply.message.is_some() {
        return Err(Error::Protocol(
            "A2A SendMessage result must hold exactly one of task and message".into(),
        ));
    }
    Ok(Reply::Answer(Box::new(reply)))
}

/// A `GetTask` or `CancelTask` envelope: the agent's error, or a task.
fn decode_task(envelope: &Value, method: &str) -> Result<Reply<Task>> {
    match decode_envelope(envelope)? {
        Reply::Answer(result) => serde_json::from_value(result)
            .map(Reply::Answer)
            .map_err(|e| malformed(&format!("A2A {method} result"), &e)),
        Reply::AgentError { code, message } => Ok(Reply::AgentError { code, message }),
    }
}

#[cfg(tp2)]
#[cfg(test)]
#[path = "client_tests.rs"]
mod tests;
