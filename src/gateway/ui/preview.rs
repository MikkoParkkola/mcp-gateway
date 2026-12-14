// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `POST /ui/api/previews`: start a server once to list
//! its tools before it is added, with nothing secret and nothing persisted.
//!
//! A command server runs only inside the ADR-027 preview sandbox (see
//! `preview_command.rs`); a host that has none refuses with its reason, so
//! no command ever runs unsandboxed. A URL server is reached under the SSRF
//! guard with no credentials of any kind.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use axum::Json;
use axum::extract::{Extension, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::backend_ops::resolve_backend;
use super::backends::{AddBackendRequest, validate_backend_name};
use super::errors::flat_error;
use crate::gateway::router::AppState;
use crate::protocol::continuation::{ContinuationPurpose, Payload, clock_now};
use crate::security::ssrf::{DestinationPolicy, SSRF_BLOCKED};

use super::guard::Guard;
use crate::backend::PreviewListing;
use crate::config::{BackendConfig, TransportConfig};

/// What a preview withheld from the resolved backend. Names only, never a
/// value.
#[derive(Debug, Default, PartialEq, Eq, Serialize)]
pub(super) struct Withheld {
    pub(super) env: Vec<String>,
    pub(super) headers: Vec<String>,
    pub(super) oauth: bool,
    pub(super) secrets: usize,
    pub(super) identity_propagation: bool,
    pub(super) account: bool,
}

/// Strip every credential the resolved backend would carry, and say what was
/// stripped.
///
/// Applied to the *resolved* backend, not the request body: a catalogue entry
/// adds `${NAME}` env references and header templates that expand from the
/// gateway's own environment, and an OAuth stanza that would start a login.
pub(super) fn scrub(backend: &mut BackendConfig) -> Withheld {
    let mut env: Vec<String> = backend.env.drain().map(|(key, _)| key).collect();
    env.sort();
    let mut headers: Vec<String> = backend.headers.drain().map(|(key, _)| key).collect();
    headers.sort();
    let secrets = backend.secrets.len();
    backend.secrets.clear();
    Withheld {
        env,
        headers,
        oauth: backend.oauth.take().is_some(),
        secrets,
        identity_propagation: backend.identity_propagation.take().is_some(),
        account: backend.account.take().is_some(),
    }
}

/// Why a preview is refused before anything starts, with the operator-facing
/// reason. Each one still lets the server be added without a preview.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Refusal {
    /// A runtime profile launches differently; a local start would not match.
    Profiled,
    /// A WebSocket or A2A backend; the preview supports command and http(s)
    /// MCP servers.
    Unsupported,
    /// The URL carries userinfo or a query string.
    UrlCredentials,
}

impl Refusal {
    pub(super) const fn reason(self) -> &'static str {
        match self {
            Self::Profiled => {
                "Preview does not run servers with a runtime profile. You can still add this server."
            }
            Self::Unsupported => {
                "Preview supports command and http(s) MCP servers. You can still add this server."
            }
            Self::UrlCredentials => {
                "Remove the credentials and query from the URL to preview it. You can still add this server."
            }
        }
    }
}

/// The refusal that applies to `backend` before any start, if one does.
pub(super) fn refusal(backend: &BackendConfig) -> Option<Refusal> {
    if backend.runtime_profile.is_some() {
        return Some(Refusal::Profiled);
    }
    match &backend.transport {
        // A command server: the sandbox's own refusals come from `command`.
        TransportConfig::Stdio { .. } => None,
        TransportConfig::Http { http_url, .. } => {
            url_carries_credentials(http_url).then_some(Refusal::UrlCredentials)
        }
        TransportConfig::WebSocket { .. } => Some(Refusal::Unsupported),
        #[cfg(feature = "a2a")]
        TransportConfig::A2a { .. } => Some(Refusal::Unsupported),
    }
}

/// True when `raw` has userinfo or a query string, or does not parse. Such a
/// URL is refused rather than rewritten, so the previewed URL is always the
/// one Save would persist and no credential is ever sent.
fn url_carries_credentials(raw: &str) -> bool {
    url::Url::parse(raw).map_or(true, |url| {
        !url.username().is_empty() || url.password().is_some() || url.query().is_some()
    })
}

// ── The route ────────────────────────────────────────────────────────────────

/// The whole start and listing, then teardown.
const PREVIEW_CAP: Duration = Duration::from_secs(30);

/// Teardown after the start and listing, on every exit, the cap included.
const TEARDOWN_CAP: Duration = Duration::from_secs(5);

/// Each request's own timeout, past [`PREVIEW_CAP`], so a silent server is
/// always ended by the cap: one answer, 504, never a race with a 502.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(35);

/// The most one response may carry, counted before parsing.
const RESPONSE_BUDGET: usize = 4 * 1024 * 1024;

/// The most a whole preview may read.
const PREVIEW_BUDGET: usize = 8 * 1024 * 1024;

/// The add body, plus the token from the describe step.
/// Strict on its own: a flattened struct only claims the keys it knows, so the
/// add body's attribute never sees a key left over here.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PreviewRequest {
    #[serde(flatten)]
    add: AddBackendRequest,
    confirm: Option<String>,
}

/// The gateways (by `AppState` address) with a confirmed preview running: one
/// at a time per gateway. A guard releases its entry when dropped; once a
/// preview starts, its task holds the guard until teardown is done, so a
/// client that disconnects frees it only then.
static BUSY: Mutex<BTreeSet<usize>> = Mutex::new(BTreeSet::new());

struct Busy(usize);

impl Busy {
    fn acquire(state: &Arc<AppState>) -> Option<Self> {
        Self::for_key(Arc::as_ptr(state).addr())
    }

    /// The guard for one gateway's key, when no preview holds it.
    fn for_key(key: usize) -> Option<Self> {
        // The lock is released before any guard exists: a guard built under
        // it (as `then_some` would, even when the insert fails) is dropped
        // under it too, and its `Drop` takes the same lock and deadlocks.
        let inserted = BUSY
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key);
        inserted.then(|| Self(key))
    }
}

impl Drop for Busy {
    fn drop(&mut self) {
        BUSY.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.0);
    }
}

fn transport_label(backend: &crate::config::BackendConfig) -> (&'static str, Option<String>) {
    match &backend.transport {
        crate::config::TransportConfig::Http { http_url, .. } => ("http", Some(http_url.clone())),
        crate::config::TransportConfig::Stdio { .. } => ("stdio", None),
        crate::config::TransportConfig::WebSocket { .. } => ("websocket", None),
        #[cfg(feature = "a2a")]
        crate::config::TransportConfig::A2a { .. } => ("a2a", None),
    }
}

/// `POST /ui/api/previews`: describe (no `confirm`) or run (with it).
pub(super) async fn preview_backend(
    State(state): State<Arc<AppState>>,
    Extension(generation): Extension<Arc<crate::config_reload::Generation>>,
    guard: Guard,
    Json(request): Json<PreviewRequest>,
) -> Response {
    let client = guard.client.clone();
    if let Err(refused) = guard.admit() {
        return refused.into_response();
    }
    // The credential, not the display name: two admin keys may share a name,
    // and neither may spend the other's confirmation. A digest of it goes in
    // the sealed token, never the stored principal itself.
    let principal = client
        .as_ref()
        .and_then(|c| c.credential_principal())
        .map_or_else(String::new, |p| {
            crate::hashing::sha256_hex(p.storage_form().as_bytes())
        });
    let add = request.add;
    if let Err(message) = validate_backend_name(&add.name) {
        return flat_error(StatusCode::UNPROCESSABLE_ENTITY, message).into_response();
    }
    if let Some(answer) = super::backends::add_checks::request_answer(&add) {
        return answer;
    }
    let refused =
        super::backend_ops::credential_refusals(add.command.as_deref(), add.url.as_deref());
    if !refused.is_empty() {
        return super::secret_slots::refused_values(&refused);
    }
    let mut resolved = match resolve_backend(
        add.registry.as_deref().unwrap_or(&add.name),
        add.command.as_deref(),
        add.url.as_deref(),
        add.description.as_deref(),
        add.env,
    ) {
        Ok(resolved) => resolved,
        Err(message) => {
            return flat_error(StatusCode::UNPROCESSABLE_ENTITY, message).into_response();
        }
    };
    // The typed headers ride on the backend so the value rule and the scrub
    // below see them; the override is the add's alone (no credential is sent).
    super::backends::add_checks::put_headers(&mut resolved.backend, add.headers, None);
    // The add's own value rule, before anything is scrubbed for display: a
    // preview never accepts what the save would refuse.
    let refused = super::backend_ops::literal_refusals(&resolved.backend);
    if !refused.is_empty() {
        return super::secret_slots::refused_values(&refused);
    }
    let mut backend = resolved.backend;
    let withheld = scrub(&mut backend);
    if let Some(refusal) = refusal(&backend) {
        return flat_error(StatusCode::UNPROCESSABLE_ENTITY, refusal.reason()).into_response();
    }
    let command = match command::command_of(&backend).transpose() {
        Ok(command) => command,
        Err(refusal) => return command::refused(&refusal),
    };
    let (transport, url) = transport_label(&backend);
    let mut described = json!({
        "transport": transport,
        "url": url,
        "withheld": withheld,
        "publisher": {"verified": false, "source": null},
        // Known only once the server answers; the key keeps one shape.
        "package": null,
    });
    let digest = crate::hashing::sha256_hex(
        &serde_json::to_vec(&json!({"name": add.name, "backend": backend})).unwrap_or_default(),
    );
    let Ok(now) = clock_now() else {
        return flat_error(StatusCode::SERVICE_UNAVAILABLE, "clock unavailable").into_response();
    };

    let Some(token) = request.confirm else {
        // A command preview is offered only when its plan and the host allow one.
        if let Some((target, _)) = &command
            && let Err(refusal) = command::admit(target).await
        {
            return command::refused(&refusal);
        }
        // The describe answer alone carries the plan (the confirmed 200 keeps
        // its shape and says what was applied); a url has no sandbox, so null.
        described["sandbox_plan"] = if command.is_some() {
            // What the run will do for certain: "none" is the run network
            // `Isolation::linux` records.
            json!({"status": "planned", "network": {"run": "none"}})
        } else {
            Value::Null
        };
        let payload = Payload::mint_preview(principal, digest, now);
        return described_answer(&state, &payload, &described);
    };

    // Busy first, then redeem: a busy answer never spends the token.
    let Some(busy) = Busy::acquire(&state) else {
        return flat_error(StatusCode::CONFLICT, "a preview is already running").into_response();
    };
    if !redeem(&state, &token, &principal, &digest, now).await {
        return flat_error(
            StatusCode::CONFLICT,
            "the confirmation is invalid, expired or spent",
        )
        .into_response();
    }
    let name = add.name;
    if let Some(found) = command {
        return command::run_on(&state, busy, name, found, described).await;
    }
    // A task, not this request's future: a client that disconnects drops the
    // request, never the teardown, and the guard goes only once that is done.
    let task = tokio::spawn(async move {
        let response = run_confirmed(&generation, &name, &backend, described).await;
        drop(busy);
        response
    });
    task.await.unwrap_or_else(|_| {
        flat_error(StatusCode::INTERNAL_SERVER_ERROR, "the preview failed").into_response()
    })
}

/// The describe step's answer: what a run would do, and the confirmation
/// token that admits it.
fn described_answer(state: &AppState, payload: &Payload, described: &Value) -> Response {
    match state.continuation.keyring().mint(payload) {
        Ok(confirm) => (
            StatusCode::ACCEPTED,
            Json(json!({"confirm": confirm, "preview": described})),
        )
            .into_response(),
        Err(_) => flat_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "cannot issue a confirmation now",
        )
        .into_response(),
    }
}

/// Open, check and spend a preview confirmation in one step.
async fn redeem(state: &AppState, token: &str, principal: &str, digest: &str, now: u64) -> bool {
    match state.continuation.keyring().open(token, now) {
        Ok(payload)
            if payload
                .require_purpose(ContinuationPurpose::PreviewConfirm)
                .is_ok()
                && payload.redeemable_by(principal, digest).is_ok() =>
        {
            state
                .continuation
                .ledger()
                .consume(&payload.jti, payload.expires_at, now)
                .await
        }
        _ => false,
    }
}

/// Start the scrubbed backend once, list its tools, and close it, all inside
/// [`PREVIEW_CAP`].
async fn run_confirmed(
    generation: &crate::config_reload::Generation,
    name: &str,
    backend: &BackendConfig,
    described: Value,
) -> Response {
    let TransportConfig::Http {
        http_url,
        streamable_http,
        protocol_version,
    } = &backend.transport
    else {
        return flat_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            Refusal::Unsupported.reason(),
        )
        .into_response();
    };
    let policy = if generation.ssrf_protection() {
        DestinationPolicy::Public
    } else {
        DestinationPolicy::Configured
    };
    let started = std::time::Instant::now();
    let transport = match crate::transport::HttpTransport::with_destination(
        http_url,
        std::collections::HashMap::new(),
        REQUEST_TIMEOUT,
        *streamable_http,
        None,
        protocol_version.clone(),
        policy,
    ) {
        Ok(transport) => transport,
        Err(error) => return failed(&error),
    };
    transport.set_body_budget(RESPONSE_BUDGET, PREVIEW_BUDGET);
    let outcome = tokio::time::timeout(PREVIEW_CAP, async {
        let reported =
            crate::backend::start_detached_http(&transport, name, REQUEST_TIMEOUT).await?;
        let listing = crate::backend::list_tools_for_preview(name, transport.as_ref()).await?;
        Ok::<_, crate::Error>((reported, listing))
    })
    .await;
    // Teardown before any answer, the 504 and 502 included.
    let closing = std::time::Instant::now();
    let _ = tokio::time::timeout(
        TEARDOWN_CAP,
        crate::transport::Transport::close(transport.as_ref()),
    )
    .await;
    let teardown = closing.elapsed();
    match outcome {
        Err(_) => command::PreviewFailure::Deadline.answer(),
        Ok(Err(error)) => failed(&error),
        Ok(Ok((reported, listing))) => {
            let mut body = listed_body(&listing, described, started.elapsed());
            body["preview"]["package"] = super::preview_identity::package(reported.as_ref());
            body["preview"]["teardown"] = json!({"ms": millis(teardown)});
            Json(body).into_response()
        }
    }
}

/// A start or listing failure: 422 for an SSRF refusal, else 502.
fn failed(error: &crate::Error) -> Response {
    let message = error.to_string();
    let status = if message.contains(SSRF_BLOCKED) {
        StatusCode::UNPROCESSABLE_ENTITY
    } else {
        StatusCode::BAD_GATEWAY
    };
    flat_error(status, message).into_response()
}

fn millis(elapsed: Duration) -> u64 {
    u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
}

/// A normalised tool's `class` and `class_source`, as the preview and
/// `GET /ui/api/tools` both show them: `read` only on `readOnlyHint: true`,
/// and `declared` when the server set that hint itself.
pub(super) fn tool_class(
    tool: &crate::protocol::Tool,
    declared: bool,
) -> (&'static str, &'static str) {
    let read = tool.annotations.as_ref().and_then(|a| a.read_only_hint) == Some(true);
    (
        if read { "read" } else { "write" },
        if declared { "declared" } else { "inferred" },
    )
}

/// The 200 body: each tool with its class and where the class came from.
fn listed_body(listing: &PreviewListing, mut preview: Value, elapsed: Duration) -> Value {
    let tools: Vec<Value> = listing
        .tools
        .iter()
        .map(|tool| {
            let hints = tool.annotations.as_ref();
            let (class, class_source) =
                tool_class(tool, listing.hint_declared.contains(&tool.name));
            json!({
                "name": tool.name,
                "description": tool.description,
                "class": class,
                "class_source": class_source,
                "destructive": hints.and_then(|a| a.destructive_hint) == Some(true),
                // A name the gateway would never call cannot be ticked: copied
                // into `allowed_tools`, a trailing `*` would read as a pattern.
                "selectable": crate::security::validate_tool_name(&tool.name).is_ok(),
            })
        })
        .collect();
    preview["stopped"] = json!(true);
    preview["truncated"] = json!(listing.truncated);
    preview["elapsed_ms"] = json!(millis(elapsed));
    json!({
        "preview": preview,
        "tools": tools,
        "withheld_tools": listing
            .withheld
            .iter()
            .map(|(name, issues)| json!({"name": name, "issues": issues}))
            .collect::<Vec<_>>(),
    })
}

#[path = "preview_command.rs"]
mod command;

#[cfg(tp3)]
#[cfg(test)]
#[path = "preview_secret_tests.rs"]
mod secret_tests;
