// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What an undo needs from its surroundings: a way to make a tool call as
//! the person who asked, and to wait. The crate itself does no I/O.

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use serde_json::Value;

/// A boxed future, so [`Door`] can be a trait object.
pub type Later<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// One call to a tool.
#[derive(Clone, PartialEq)]
pub struct ToolCall {
    /// The server the tool belongs to.
    pub server: String,
    /// The tool, or the tool whose definition declares `request`.
    pub tool: String,
    /// One of that definition's undo-only requests, instead of the tool.
    pub request: Option<String>,
    /// The arguments.
    pub arguments: Value,
}

// Arguments are call contents: never in a log line.
impl std::fmt::Debug for ToolCall {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ToolCall")
            .field("server", &self.server)
            .field("tool", &self.tool)
            .field("request", &self.request)
            .finish_non_exhaustive()
    }
}

/// Why the call is made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    /// Reading state: must reach the product, never a cache.
    Read,
    /// Taking a change back.
    Undo,
}

/// How a call ended.
#[derive(Clone, PartialEq)]
pub enum Reply {
    /// The tool answered, and did not say it failed.
    Answer(Value),
    /// The tool, or the product behind it, said it failed. It may still have
    /// acted.
    Error {
        /// What it said.
        message: String,
        /// The product's HTTP status, when known.
        status: Option<u16>,
    },
    /// The call never left the gateway.
    NotSent(String),
    /// No answer came back: it may have acted, or may yet.
    Lost(String),
}

impl std::fmt::Debug for Reply {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Answer(_) => "Answer",
            Self::Error { .. } => "Error",
            Self::NotSent(_) => "NotSent",
            Self::Lost(_) => "Lost",
        })
    }
}

/// The surroundings of an undo.
pub trait Door: Sync {
    /// Make `call` with the rights of whoever this door stands for.
    fn call(&self, call: ToolCall, purpose: Purpose) -> Later<'_, Reply>;

    /// Whether that person may make `call` now, without making it.
    ///
    /// # Errors
    /// Why not, in plain words.
    fn may(&self, call: &ToolCall) -> Result<(), String>;

    /// Wait.
    fn wait(&self, time: Duration) -> Later<'_, ()>;

    /// Milliseconds since 1970.
    fn now_ms(&self) -> u64;

    /// Whether `text` holds a secret that must not be kept.
    fn is_secret(&self, text: &str) -> bool {
        crate::keep::looks_secret(text)
    }
}
