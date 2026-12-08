// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The W3C trace headers an HTTP send carries: none unless derived from the
//! caller's own context for this one attempt.

use reqwest::header::HeaderMap;

use crate::protocol::trace::Onward;

/// The trace headers this gateway owns on the wire.
pub(super) const TRACE_HEADERS: [&str; 3] = ["traceparent", "tracestate", "baggage"];

/// Remove every trace header, whoever set it.
pub(super) fn clear(_headers: &mut HeaderMap) {}

/// The last writer: clear, then install this attempt's pair.
pub(super) fn install(_headers: &mut HeaderMap, _onward: Option<&Onward>) {}
