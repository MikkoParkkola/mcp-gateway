// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! The trace context one HTTP send attempt carries onward.

use serde_json::Value;

/// The pair one attempt sends, identical in the headers and in `_meta`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Onward {
    pub(crate) traceparent: String,
    pub(crate) tracestate: Option<String>,
}

/// The params and trace pair for one HTTP send attempt.
#[must_use]
pub(crate) fn onward_for_attempt(params: Option<&Value>) -> (Option<Value>, Option<Onward>) {
    onward_with(params, || [0u8; 8])
}

/// [`onward_for_attempt`] with the span id source injected.
pub(crate) fn onward_with(
    _params: Option<&Value>,
    _span: impl FnMut() -> [u8; 8],
) -> (Option<Value>, Option<Onward>) {
    (None, None)
}

/// Whether `value` is a `tracestate` this gateway relays.
#[must_use]
pub(crate) fn valid_tracestate(_value: &str) -> bool {
    false
}

#[cfg(tp4)]
#[cfg(test)]
#[path = "trace_onward_tests.rs"]
mod tests;
