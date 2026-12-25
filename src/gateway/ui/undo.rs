// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Undo (ADR-033): `GET /ui/api/undo` lists the writes that are still kept,
//! `POST /ui/api/undo` takes one call, one session, or everything one agent
//! did back.
//!
//! A caller sees and undoes its own writes; a gateway admin everyone's. Each
//! product call an undo makes is the `/mcp` `tools/call` of `gateway_invoke`
//! the asker could make itself, run in process with the asker's own headers
//! and extensions, so every check of the call path applies to it.
//!
//! The status says how it ended: 200 finished (or only checked; `complete` is
//! false when something came back only in part), 409 not finished
//! (`nothing_undone`, `stopping` when the gateway is shutting down, or
//! `undo_not_finished` when something was changed), 202
//! it still runs. The report says which write is where, always.

use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::body::{Body, Bytes};
use axum::extract::{FromRequest, MatchedPath, Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use gateway_undo::{
    Asker, Door, Later, Options, Outcome, Purpose, Record, Reply, Report, Selection, ToolCall,
};
use serde::Deserialize;
use serde_json::{Map, Value, json};

use super::admin_audit::AuditDetail;
use super::errors::{auth_required, structured_error};
use super::guard::Guard;
use super::{AppState, AuthenticatedClient};
use crate::gateway::undo::{PlannedCall, UndoKeeper, owner_key, session_name, with_full};
use crate::key_server::oidc::VerifiedIdentity;

/// How long the route waits before it answers that the undo still runs.
/// Under the command line's own 30 s.
const DEADLINE: Duration = Duration::from_secs(25);

/// The longest one product call of an undo may take.
const CALL_WITHIN: Duration = Duration::from_secs(60);

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[allow(clippy::struct_excessive_bools)] // a request body: independent switches
struct Ask {
    /// One write, by its id or the trace id of its call.
    call: Option<String>,
    /// Every write of one session.
    session: Option<String>,
    /// Every write of one caller or agent, by name.
    agent: Option<String>,
    /// Every write of the person asking.
    mine: bool,
    /// Check and report only.
    dry_run: bool,
    /// Also try a way back that was never tried.
    try_unproven: bool,
    /// Undo what can be undone and leave the rest.
    leave_rest: bool,
}

impl Ask {
    fn selection(&self) -> Option<Selection> {
        match (&self.call, &self.session, &self.agent, self.mine) {
            (Some(id), None, None, false) => Some(Selection::Call(id.clone())),
            (None, Some(session), None, false) => {
                let kept = session.starts_with("s-") && session.len() == 14;
                Some(Selection::Session(if kept {
                    session.clone()
                } else {
                    session_name(session)
                }))
            }
            (None, None, Some(name), false) => Some(Selection::Agent(name.clone())),
            (None, None, None, true) => Some(Selection::Mine),
            _ => None,
        }
    }
}

/// Who asks, or the answer that refuses them; and the undo state.
fn admit(
    state: &AppState,
    guard: &Guard,
    parts: &Parts,
) -> Result<(Asker, Arc<UndoKeeper>), Box<Response>> {
    guard
        .admit()
        .map_err(|refused| Box::new(refused.into_response()))?;
    let client = parts.extensions.get::<AuthenticatedClient>();
    let known = client.is_some_and(|client| client.authenticated);
    if !known && state.live_config.running().auth.enabled {
        return Err(Box::new(
            auth_required(StatusCode::UNAUTHORIZED).into_response(),
        ));
    }
    let Some(keeper) = state.meta_mcp.undo_keeper() else {
        return Err(Box::new(
            structured_error(
                StatusCode::NOT_FOUND,
                "undo_off",
                "undo is off on this gateway; set undo.enabled: true and restart it",
            )
            .into_response(),
        ));
    };
    let asker = Asker {
        principal: owner_key(
            client.map(|client| client.principal.storage_form()),
            parts.extensions.get::<VerifiedIdentity>(),
        ),
        admin: client.is_some_and(AuthenticatedClient::is_gateway_admin),
    };
    Ok((asker, Arc::clone(keeper)))
}

/// `GET /ui/api/undo`.
pub(super) async fn list(
    State(state): State<Arc<AppState>>,
    guard: Guard,
    request: Request,
) -> Response {
    let (parts, _) = request.into_parts();
    let (asker, keeper) = match admit(&state, &guard, &parts) {
        Ok(admitted) => admitted,
        Err(refused) => return *refused,
    };
    let now = crate::clock::unix_millis().unwrap_or_default();
    let (records, dropped) = keeper.journal.select(&Selection::All, &asker, now);
    let writes: Vec<Value> = records.iter().map(shown).collect();
    Json(json!({
        "writes": writes,
        "no_longer_kept": dropped,
        "kept_for_secs": keeper.keep_for().as_secs(),
        "last_undo": keeper.last(&asker.principal),
    }))
    .into_response()
}

/// A write as the list shows it: names and words, never contents.
fn shown(record: &Record) -> Value {
    json!({
        "id": record.id,
        "trace": record.trace,
        "sent_ms": record.sent_ms,
        "server": record.server,
        "tool": record.tool,
        "caller": record.owner.name,
        "agent": record.owner.agent,
        "session": record.owner.session,
        "ended": record.ended,
        "can": record.mark.promise,
        "words": record.mark.words,
        "standing": record.standing,
        "fields": record.fields(),
    })
}

/// `POST /ui/api/undo`.
pub(super) async fn run(
    State(state): State<Arc<AppState>>,
    guard: Guard,
    request: Request,
) -> Response {
    let (parts, body) = request.into_parts();
    let (asker, keeper) = match admit(&state, &guard, &parts) {
        Ok(admitted) => admitted,
        Err(refused) => return *refused,
    };
    // Under required signing every call carries the caller's own nonce, which
    // this route cannot make.
    if state.meta_mcp.requires_call_nonce() {
        return refusal(
            StatusCode::FORBIDDEN,
            "signing_required",
            "this gateway requires signed calls, so it cannot make an undo's calls for you",
        );
    }
    let ask = match parse(&parts, body).await {
        Ok(ask) => ask,
        Err(refused) => return *refused,
    };
    let Some(selection) = ask.selection() else {
        return refusal(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid",
            "name exactly one of call, session, agent, or mine: true",
        );
    };
    let options = Options {
        dry_run: ask.dry_run,
        try_unproven: ask.try_unproven,
        leave_rest: ask.leave_rest,
    };
    let Ok(drain) = Arc::clone(&state.inflight).try_acquire_owned() else {
        return refusal(
            StatusCode::CONFLICT,
            "stopping",
            "the gateway is stopping; nothing was undone",
        );
    };
    let door = AskerDoor {
        state: Arc::clone(&state),
        parts,
    };
    // On its own task, so an undo that has begun ends by itself even when
    // the person asking goes away: half an undo is the worst outcome.
    let running = tokio::spawn(async move {
        let _drain = drain;
        let report = gateway_undo::undo(&keeper.journal, &door, &selection, &asker, options).await;
        let shown = serde_json::to_value(&report).unwrap_or_default();
        keeper.set_last(&asker.principal, shown);
        report
    });
    let mut response = match tokio::time::timeout(DEADLINE, running).await {
        Ok(Ok(report)) => answer(&report, options),
        Ok(Err(_)) => refusal(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed",
            "the undo broke off; look at the items in the product",
        ),
        Err(_) => (
            StatusCode::ACCEPTED,
            Json(json!({
                "complete": false,
                "finished": false,
                "summary": "The undo is still running. GET /ui/api/undo shows its report as last_undo when it ends.",
            })),
        )
            .into_response(),
    };
    let mut detail = Map::new();
    let by = [
        ("call", &ask.call),
        ("session", &ask.session.as_deref().map(session_name)),
        ("agent", &ask.agent),
    ]
    .into_iter()
    .find_map(|(key, value)| value.as_ref().map(|value| format!("{key}:{value}")));
    detail.insert("undo".into(), by.unwrap_or_else(|| "mine".into()).into());
    detail.insert("dry_run".into(), ask.dry_run.into());
    response.extensions_mut().insert(AuditDetail(detail));
    response
}

fn answer(report: &Report, options: Options) -> Response {
    let mut body = serde_json::to_value(report).unwrap_or_default();
    let changed = report.changed
        || report
            .steps
            .iter()
            .any(|step| matches!(step.outcome, Outcome::Failed));
    let status = if report.finished || options.dry_run {
        StatusCode::OK
    } else {
        StatusCode::CONFLICT
    };
    if status != StatusCode::OK
        && let Some(map) = body.as_object_mut()
    {
        let code = if changed {
            "undo_not_finished"
        } else {
            "nothing_undone"
        };
        map.insert("error".into(), code.into());
        map.insert("message".into(), told(report).into());
    }
    (status, Json(body)).into_response()
}

/// The report as one message, for a reader that shows only that.
fn told(report: &Report) -> String {
    let steps = report
        .steps
        .iter()
        .filter(|step| !step.outcome.is_settled() && step.outcome != Outcome::Ready)
        .map(|step| format!(" [{} {}:{}] {}", step.id, step.server, step.tool, step.why))
        .take(20)
        .collect::<String>();
    // One line, short enough for the command line to print whole.
    format!("{}{steps}", report.summary)
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(1_000)
        .collect()
}

fn refusal(status: StatusCode, code: &'static str, message: &'static str) -> Response {
    structured_error(status, code, message).into_response()
}

async fn parse(parts: &Parts, body: Body) -> Result<Ask, Box<Response>> {
    // A JSON body only: a cross-site form post cannot send this type without
    // a preflight, so a session cookie alone cannot start an undo.
    let is_json = parts
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("application/json"));
    let invalid = |message| Box::new(refusal(StatusCode::BAD_REQUEST, "bad_request", message));
    if !is_json {
        return Err(invalid("the body must be application/json"));
    }
    let request = Request::from_parts(parts.clone(), body);
    let bytes = Bytes::from_request(request, &())
        .await
        .map_err(|_| invalid("the body could not be read"))?;
    serde_json::from_slice(&bytes).map_err(|_| {
        invalid(
            "the body takes call, session, agent or mine, and dry_run, try_unproven and leave_rest",
        )
    })
}

/// The planner's calls, made as the person who asked for the undo.
struct AskerDoor {
    state: Arc<AppState>,
    parts: Parts,
}

impl Door for AskerDoor {
    fn call(&self, call: ToolCall, _: Purpose) -> Later<'_, Reply> {
        Box::pin(async move {
            let planned = PlannedCall::new(&call);
            let request = self.request(call);
            let run = planned.scope(crate::gateway::router::meta_mcp_handler(
                State(Arc::clone(&self.state)),
                request,
            ));
            let Ok(response) = tokio::time::timeout(CALL_WITHIN, run).await else {
                return planned.reply(|| "no answer in time".to_owned());
            };
            let body = axum::body::to_bytes(response.into_response().into_body(), usize::MAX)
                .await
                .ok()
                .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok());
            planned.reply(|| refused_words(body.as_ref()))
        })
    }

    fn may(&self, _: &ToolCall) -> Result<(), String> {
        // Asked by the call itself: the reads before an undo go through the
        // same door, and a refused undo call is reported as not sent.
        Ok(())
    }

    fn wait(&self, time: Duration) -> Later<'_, ()> {
        Box::pin(tokio::time::sleep(time))
    }

    fn now_ms(&self) -> u64 {
        crate::clock::unix_millis().unwrap_or_default()
    }
}

/// Why the gateway did not send a call, from its own answer.
fn refused_words(body: Option<&Value>) -> String {
    let words = body.and_then(|body| {
        body.pointer("/error/message")
            .or_else(|| body.pointer("/result/content/0/text"))
            .and_then(Value::as_str)
    });
    words
        .unwrap_or("the gateway refused the call")
        .chars()
        .take(300)
        .collect()
}

impl AskerDoor {
    /// The `/mcp` request `call` stands for, with the asker's own headers and
    /// what the auth layers already decided about them.
    fn request(&self, call: ToolCall) -> Request {
        let revision = crate::protocol::meta::FIRST_STATELESS_VERSION;
        let body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "gateway_invoke",
                "arguments": {
                    "server": call.server,
                    "tool": call.tool,
                    "arguments": with_full(call.arguments),
                },
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": revision,
                    "io.modelcontextprotocol/clientCapabilities": {},
                    "io.mcp-gateway/idempotency-key": crate::ids::new_v4().to_string(),
                },
            },
        });
        let mut request = Request::new(Body::from(body.to_string()));
        *request.method_mut() = axum::http::Method::POST;
        *request.uri_mut() = axum::http::Uri::from_static(crate::gateway::routes::MCP);
        let headers = request.headers_mut();
        *headers = self.parts.headers.clone();
        headers.remove(header::CONTENT_LENGTH);
        headers.remove("mcp-session-id");
        let json_type = HeaderValue::from_static("application/json");
        headers.insert(header::CONTENT_TYPE, json_type.clone());
        headers.insert(header::ACCEPT, json_type);
        headers.insert("mcp-protocol-version", HeaderValue::from_static(revision));
        headers.insert("mcp-method", HeaderValue::from_static("tools/call"));
        headers.insert("mcp-name", HeaderValue::from_static("gateway_invoke"));
        *request.extensions_mut() = self.parts.extensions.clone();
        request.extensions_mut().remove::<MatchedPath>();
        request
    }
}
