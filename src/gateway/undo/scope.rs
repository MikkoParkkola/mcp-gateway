// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A call the undo planner makes, in scope while the dispatch runs it.
//!
//! A task-local, so nothing on the wire can set it. The dispatch leaves the
//! tool's own answer here, before any shaping for a model, and whether the
//! call went out at all: the planner must know "never sent" from "no answer".

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use gateway_undo::{Reply, ToolCall};
use parking_lot::Mutex;
use serde_json::Value;

use crate::{Error, Result};

tokio::task_local! {
    static PLANNED: Arc<PlannedCall>;
}

/// One call of the planner's.
pub(crate) struct PlannedCall {
    server: String,
    tool: String,
    request: Option<String>,
    sent: AtomicBool,
    reply: Mutex<Option<Reply>>,
}

impl PlannedCall {
    pub(crate) fn new(call: &ToolCall) -> Arc<Self> {
        Arc::new(Self {
            server: call.server.clone(),
            tool: call.tool.clone(),
            request: call.request.clone(),
            sent: AtomicBool::new(false),
            reply: Mutex::new(None),
        })
    }

    /// Run `call` as this planned call.
    pub(crate) fn scope<F: Future>(
        self: &Arc<Self>,
        call: F,
    ) -> impl Future<Output = F::Output> + use<F> {
        PLANNED.scope(Arc::clone(self), call)
    }

    /// How the call ended. `why`: what to say when nothing was recorded.
    pub(crate) fn reply(&self, why: impl FnOnce() -> String) -> Reply {
        if let Some(reply) = self.reply.lock().take() {
            return reply;
        }
        if self.sent.load(Ordering::SeqCst) {
            Reply::Lost(why())
        } else {
            Reply::NotSent(why())
        }
    }

    fn is(&self, server: &str, tool: &str) -> bool {
        self.server == server && self.tool == tool
    }
}

/// Whether a planner's call is in scope. Such a call reaches the product: no
/// cache answers it.
pub(crate) fn in_scope() -> bool {
    PLANNED.try_with(|_| ()).is_ok()
}

/// The undo-only request of capability `tool` that the call in scope names.
/// Only this scope can name one, so no caller can reach one directly.
pub(crate) fn request_for(tool: &str) -> Option<String> {
    PLANNED
        .try_with(|call| call.request.clone().filter(|_| call.tool == tool))
        .ok()
        .flatten()
}

/// The call in scope is about to be sent.
pub(crate) fn note_sending(server: &str, tool: &str) {
    let _ = PLANNED.try_with(|call| {
        if call.is(server, tool) {
            call.sent.store(true, Ordering::SeqCst);
        }
    });
}

/// The answer of the call in scope, as the tool gave it.
pub(crate) fn note_reply(server: &str, tool: &str, result: &Result<Value>) {
    let _ = PLANNED.try_with(|call| {
        if call.is(server, tool) {
            *call.reply.lock() = Some(reply_of(result));
        }
    });
}

/// How a dispatch ended, as the planner tells endings apart.
pub(super) fn reply_of(result: &Result<Value>) -> Reply {
    match result {
        Ok(value) => Reply::Answer(value.clone()),
        Err(error) if error.is_pre_dispatch() => Reply::NotSent(error.to_string()),
        Err(error) if error.is_lost_round() => Reply::Lost(error.to_string()),
        Err(Error::Http(error)) => Reply::Error {
            message: error.to_string(),
            status: error.status().map(|status| status.as_u16()),
        },
        Err(error) => Reply::Error {
            message: error.to_string(),
            status: None,
        },
    }
}
