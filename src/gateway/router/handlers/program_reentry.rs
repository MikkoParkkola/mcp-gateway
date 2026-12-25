// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The way a program's calls come back in over HTTP (ADR-031): each is a new
//! `/mcp` request carrying the outer request's own headers and what the auth
//! layers decided about it, through the same handler every client's calls
//! take. Nothing is skipped, and nothing about the caller is widened.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::body::Body;
use axum::extract::{MatchedPath, State};
use axum::http::{Extensions, HeaderMap, HeaderValue, Method, Request, Uri, header};
use axum::response::IntoResponse as _;
use futures::future::BoxFuture;
use serde_json::{Value, json};

use super::AppState;
use crate::gateway::auth::AuthenticatedClient;
use crate::gateway::programs::{InnerCall, Reenter};

/// Numbers inner calls, so two in flight on one session never share an id.
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

pub(super) struct HttpReentry {
    state: Arc<AppState>,
    uri: Uri,
    headers: HeaderMap,
    extensions: Extensions,
}

impl HttpReentry {
    /// The way back in for `request`'s caller; `None` with programs off, so
    /// an ordinary gateway copies nothing.
    pub(super) fn for_request(
        state: &Arc<AppState>,
        request: &Request<Body>,
    ) -> Option<Arc<dyn Reenter>> {
        state.meta_mcp.programs()?;
        let mut headers = request.headers().clone();
        headers.remove(header::CONTENT_LENGTH);
        headers.remove(header::TRANSFER_ENCODING);
        let json_type = HeaderValue::from_static("application/json");
        headers.insert(header::CONTENT_TYPE, json_type.clone());
        // One JSON answer: nobody reads a stream here.
        headers.insert(header::ACCEPT, json_type);
        let mut extensions = request.extensions().clone();
        extensions.remove::<MatchedPath>();
        Some(Arc::new(Self {
            state: Arc::clone(state),
            uri: request.uri().clone(),
            headers,
            extensions,
        }))
    }

    fn request(&self, call: &InnerCall) -> Request<Body> {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let body = json!({
            "jsonrpc": "2.0",
            "id": format!("program-call-{id}"),
            "method": "tools/call",
            "params": call.params,
        });
        let mut request = Request::new(Body::from(body.to_string()));
        *request.method_mut() = Method::POST;
        *request.uri_mut() = self.uri.clone();
        *request.headers_mut() = self.headers.clone();
        *request.extensions_mut() = self.extensions.clone();
        request
    }
}

fn refused(message: &str) -> Value {
    json!({ "error": { "message": message } })
}

impl Reenter for HttpReentry {
    fn call(&self, call: InnerCall) -> BoxFuture<'static, Value> {
        let request = self.request(&call);
        let state = Arc::clone(&self.state);
        Box::pin(async move {
            // The per-key rate limit is taken by the auth layer, which an
            // inner call does not pass again: it is taken here instead.
            if let Some(client) = request.extensions().get::<AuthenticatedClient>()
                && !state
                    .live_config
                    .generation()
                    .auth()
                    .check_authenticated_client_rate_limit(client)
            {
                return refused("rate limit reached for this key; nothing was sent");
            }
            // Once shutdown is draining, no new call starts.
            let Ok(permit) = Arc::clone(&state.inflight).try_acquire_owned() else {
                return refused("the gateway is busy or stopping; nothing was sent");
            };
            // On its own task: a call once sent finishes and is recorded,
            // whether or not the program still waits.
            let sent = tokio::spawn(async move {
                let _permit = permit;
                let reply = super::meta_mcp_handler(State(state), request)
                    .await
                    .into_response();
                // Reading the body commits its delivery record.
                axum::body::to_bytes(reply.into_body(), usize::MAX)
                    .await
                    .ok()
                    .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
            });
            match sent.await {
                Ok(Some(answer)) => answer,
                _ => refused("the call had no readable answer; it may have run"),
            }
        })
    }
}
