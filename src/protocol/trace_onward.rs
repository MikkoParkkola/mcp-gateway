// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! The trace context one HTTP send attempt carries onward.
//!
//! Unlike [`super::TraceContext::to_meta`], which relays a context byte-for-byte
//! (stdio, audit), this is the HTTP hop's rewrite, and its rules live here only:
//!
//! - same trace id, a fresh span id per attempt (the gateway's client span is
//!   the backend's parent), never all-zero;
//! - flags keep the sampled bit only (W3C 3.2.2.5.2); version emitted as `00`
//!   (W3C 3.2.4); a version-`00` value with extra fields is malformed;
//! - `tracestate` relayed only when it is a valid list (W3C 3.3.1.3-3.3.1.4)
//!   of at most 512 bytes, else dropped whole, never truncated; outer OWS is
//!   trimmed so header and `_meta` carry one string;
//! - `baggage` never relayed;
//! - nothing minted: no valid parent, no pair.

use serde_json::Value;

/// The pair one attempt sends, identical in the headers and in `_meta`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Onward {
    pub(crate) traceparent: String,
    pub(crate) tracestate: Option<String>,
}

/// The keys the HTTP hop owns, lowercase so one list serves both `_meta` keys
/// and header names: stripped, then the pair rewritten.
pub(crate) const OWNED: [&str; 3] = ["traceparent", "tracestate", "baggage"];

/// Gateway policy, not a W3C ceiling: W3C 3.3.1.5 recommends (SHOULD) that a
/// vendor propagate AT LEAST 512 characters, so 512 is the size every
/// conforming peer is expected to carry. Relaying more widens the
/// caller-controlled bytes crossing the hop for no interoperability gain; a
/// valid list above it is dropped whole, because cutting at a member boundary
/// is a repair.
const MAX_TRACESTATE_LEN: usize = 512;

/// W3C 3.3.1.3: "a maximum of 32 list-members".
const MAX_TRACESTATE_MEMBERS: usize = 32;

/// The params and trace pair for one HTTP send attempt.
///
/// Pure: `params` is the caller's original, read again for every attempt, so
/// a resend derives from the caller's parent and never from an earlier
/// attempt's. `None` params means nothing changed (no owned key was present).
#[must_use]
pub(crate) fn onward_for_attempt(params: Option<&Value>) -> (Option<Value>, Option<Onward>) {
    onward_with(params, || {
        use rand::RngExt as _;
        #[allow(clippy::disallowed_methods, reason = "id: a W3C trace context span id")]
        let bytes: [u8; 8] = rand::rng().random();
        bytes
    })
}

/// [`onward_for_attempt`] with the span id source injected.
pub(crate) fn onward_with(
    params: Option<&Value>,
    mut span: impl FnMut() -> [u8; 8],
) -> (Option<Value>, Option<Onward>) {
    let Some(meta) = params
        .and_then(|p| p.get("_meta"))
        .and_then(Value::as_object)
    else {
        return (None, None);
    };
    if !OWNED.iter().any(|key| meta.contains_key(*key)) {
        return (None, None);
    }
    let field = |key: &str| meta.get(key).and_then(Value::as_str);
    let onward = field("traceparent")
        .and_then(parse_strict)
        .map(|(trace_id, flags)| {
            let span_id = loop {
                let bytes = span();
                if bytes != [0; 8] {
                    break hex(&bytes);
                }
            };
            Onward {
                traceparent: format!("00-{trace_id}-{span_id}-{:02x}", flags & 0x01),
                // Trimmed once, here: a header value loses its outer OWS on
                // the wire, so `_meta` carries the string the header does.
                tracestate: field("tracestate")
                    .filter(|state| valid_tracestate(state))
                    .map(|state| state.trim_matches([' ', '\t']).to_owned()),
            }
        });

    let mut sent = params.cloned().unwrap_or(Value::Null);
    if let Some(map) = sent.get_mut("_meta").and_then(Value::as_object_mut) {
        for key in OWNED {
            map.remove(key);
        }
        if let Some(pair) = &onward {
            map.insert(
                "traceparent".into(),
                Value::String(pair.traceparent.clone()),
            );
            if let Some(state) = &pair.tracestate {
                map.insert("tracestate".into(), Value::String(state.clone()));
            }
        }
    }
    if let Some(params) = sent.as_object_mut()
        && params
            .get("_meta")
            .and_then(Value::as_object)
            .is_some_and(serde_json::Map::is_empty)
    {
        params.remove("_meta");
    }
    (Some(sent), onward)
}

/// A strict `traceparent` read: the trace id and flags, or `None`.
///
/// Version `00` is exactly 55 bytes; a higher version (never `ff`) is read by
/// its 55-byte prefix, each later field behind a `-` (W3C 3.2.4). Length is
/// checked before any split; the field rules are [`super::read_fields`]'s.
fn parse_strict(raw: &str) -> Option<(&str, u8)> {
    let sized = if raw.get(..2)? == "00" {
        raw.len() == 55
    } else {
        raw.len() == 55 || raw.get(55..)?.starts_with('-')
    };
    if !sized {
        return None;
    }
    let (trace_id, flags) = super::read_fields(&raw[..55])?;
    Some((trace_id, u8::from_str_radix(flags, 16).ok()?))
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

/// Whether `value` is a `tracestate` this gateway relays: the W3C list grammar
/// (3.3.1.3), unique keys (3.3.1.4), at most 32 members and 512 bytes.
/// Every comma-separated member counts toward the 32, empty ones included.
#[must_use]
pub(crate) fn valid_tracestate(value: &str) -> bool {
    if value.is_empty() || value.len() > MAX_TRACESTATE_LEN {
        return false;
    }
    let last = value.split(',').count() - 1;
    if last >= MAX_TRACESTATE_MEMBERS {
        return false;
    }
    let mut keys = Vec::new();
    for (at, member) in value.split(',').enumerate() {
        // OWS only beside a comma: the list itself starts and ends on a member.
        let ows = [' ', '\t'];
        let member = if at > 0 {
            member.trim_start_matches(ows)
        } else {
            member
        };
        let member = if at < last {
            member.trim_end_matches(ows)
        } else {
            member
        };
        if member.is_empty() {
            continue;
        }
        let Some((key, val)) = member.split_once('=') else {
            return false;
        };
        if !valid_key(key) || !valid_value(val) || keys.contains(&key) {
            return false;
        }
        keys.push(key);
    }
    !keys.is_empty()
}

fn key_char(b: u8) -> bool {
    matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-' | b'*' | b'/')
}

/// `simple-key` or `tenant-id "@" system-id`.
fn valid_key(key: &str) -> bool {
    let rest_ok = |s: &str, max: usize| s.len() <= max && s.bytes().skip(1).all(key_char);
    match key.split_once('@') {
        None => key.as_bytes().first().is_some_and(u8::is_ascii_lowercase) && rest_ok(key, 256),
        Some((tenant, system)) => {
            tenant
                .as_bytes()
                .first()
                .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
                && rest_ok(tenant, 241)
                && system
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_lowercase)
                && rest_ok(system, 14)
        }
    }
}

/// `0*255(chr) nblk-chr`: printable ASCII but `,` and `=`, no trailing space.
fn valid_value(value: &str) -> bool {
    value.len() <= 256
        && !value.ends_with(' ')
        && !value.is_empty()
        && value
            .bytes()
            .all(|b| (0x20..=0x7e).contains(&b) && b != b',' && b != b'=')
}

#[cfg(tp4)]
#[cfg(test)]
#[path = "trace_onward_tests.rs"]
mod tests;
