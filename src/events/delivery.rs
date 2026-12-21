// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What the occurrence tap serves to readers (`events/poll`,
//! `events/stream`), and the one `maxAgeMs` rule both apply.

use serde_json::{Value, json};

use super::tap::TapPage;
use super::types::{EventDescriptor, RpcError, SourceKind, Visibility};

/// Why an event type offers no tap delivery, poll or push.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NoTap {
    /// Its occurrences belong to one owner: a shared ring's `truncated`
    /// bit would leak other owners' volume.
    OwnerScoped,
    /// It emits only while a subscription row exists, or is observed per
    /// subscriber and fenced, so the tap never holds it.
    DemandDriven,
}

impl NoTap {
    /// The `reason` an Unsupported refusal names.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::OwnerScoped => "ownerScoped",
            Self::DemandDriven => "demandDriven",
        }
    }
}

/// Whether readers may read `descriptor` from the tap. The one predicate
/// behind `events/list` delivery, `events/poll` and `events/stream`.
pub(crate) fn tap_delivery(descriptor: &EventDescriptor) -> Result<(), NoTap> {
    if descriptor.scope == Visibility::Owner {
        return Err(NoTap::OwnerScoped);
    }
    match descriptor.kind {
        SourceKind::Webhook => Ok(()),
        SourceKind::GatewayOperational if descriptor.scope == Visibility::Operator => Ok(()),
        // Operational types reach an operator or one owner, never a backend's
        // callers at large; task events belong to their owner.
        SourceKind::GatewayOperational | SourceKind::TaskSettled => Err(NoTap::OwnerScoped),
        SourceKind::BackendNotification | SourceKind::RestWatch | SourceKind::Schedule => {
            Err(NoTap::DemandDriven)
        }
    }
}

/// The `delivery` modes `events/list` advertises for `descriptor`. `push`
/// only while `events/stream` is served.
pub(crate) fn delivery_modes(descriptor: &EventDescriptor) -> Value {
    match (tap_delivery(descriptor).is_ok(), super::STREAM_SERVED) {
        (true, true) => json!(["webhook", "poll", "push"]),
        (true, false) => json!(["webhook", "poll"]),
        (false, _) => json!(["webhook"]),
    }
}

/// What `maxAgeMs` asks of a read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MaxAge {
    /// Absent, or sent with a null cursor (SEP-3415).
    Ignored,
    /// Sent with a cursor: no replay; the read restarts at the head.
    RestartAtHead,
}

/// `maxAgeMs` of `params`, type-checked before anything else: when sent, a
/// non-negative integer, else `-32602` (null included).
pub(crate) fn max_age(params: &Value) -> Result<MaxAge, RpcError> {
    match params.get("maxAgeMs") {
        None => return Ok(MaxAge::Ignored),
        Some(age) if age.as_u64().is_none() => return Err(RpcError::invalid("maxAgeMs")),
        Some(_) => {}
    }
    if params.get("cursor").is_none_or(Value::is_null) {
        return Ok(MaxAge::Ignored);
    }
    Ok(MaxAge::RestartAtHead)
}

/// The answer under [`MaxAge::RestartAtHead`], from the last page of the
/// restart's one-snapshot read of the given cursor: no occurrences, the
/// cursor at that snapshot's head. Truncated when
/// occurrences were lost (`page.truncated`) or when `owed`: the reader's own
/// verdict that one it may receive lay between the cursor and the head. The
/// tap's `more` alone is not that verdict: it also counts occurrences the
/// tenant verdict would withhold.
pub(super) fn restart_at_head(page: TapPage, owed: bool) -> TapPage {
    TapPage {
        occurrences: Vec::new(),
        cursor: page.head.clone(),
        start: page.head.clone(),
        truncated: page.truncated || owed,
        more: false,
        head: page.head,
    }
}

/// Test-only: an empty page with these flags.
#[cfg(test)]
pub(super) fn page(cursor: &str, head: &str, truncated: bool, more: bool) -> TapPage {
    TapPage {
        occurrences: Vec::new(),
        cursor: cursor.into(),
        start: cursor.into(),
        head: head.into(),
        truncated,
        more,
    }
}
