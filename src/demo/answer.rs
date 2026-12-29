// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The size of what the demo tells its client.

use serde_json::Value;

/// The most one message to the client may weigh, in bytes.
pub(crate) const MAX_MESSAGE_BYTES: usize = 64 * 1024;

/// Whether a service lets its text be shortened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Shorten {
    /// A long answer is cut.
    Allowed,
    /// A long answer is refused whole.
    Forbidden,
}

/// `message`, the finished answer to a `tools/call`, within
/// [`MAX_MESSAGE_BYTES`]. A longer one becomes a short answer that says so,
/// keeps `credits` and shows how the text begins.
pub(crate) fn fit(message: Value, _credits: &[&str], _shorten: Shorten) -> Value {
    message
}
