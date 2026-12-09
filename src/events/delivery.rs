// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What the occurrence tap serves to readers (`events/poll`,
//! `events/stream`), and the one `maxAgeMs` rule both apply.

use serde_json::{Value, json};

use super::EventsHub;
use super::rpc::Caller;
use super::tap::{TapPage, TapRead};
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

/// The `delivery` modes `events/list` advertises for `descriptor`.
pub(crate) fn delivery_modes(descriptor: &EventDescriptor) -> Value {
    if tap_delivery(descriptor).is_ok() {
        json!(["webhook", "poll"])
    } else {
        json!(["webhook"])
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

/// `maxAgeMs` of `params`, type-checked before anything else: a
/// non-negative integer, else `-32602`.
pub(crate) fn max_age(params: &Value) -> Result<MaxAge, RpcError> {
    match params.get("maxAgeMs") {
        None | Some(Value::Null) => return Ok(MaxAge::Ignored),
        Some(age) if age.as_u64().is_none() => return Err(RpcError::invalid("maxAgeMs")),
        Some(_) => {}
    }
    if params.get("cursor").is_none_or(Value::is_null) {
        return Ok(MaxAge::Ignored);
    }
    Ok(MaxAge::RestartAtHead)
}

/// The answer to a `max = 0` read under [`MaxAge::RestartAtHead`]: no
/// occurrences, the cursor at the head, truncated when the given cursor
/// was behind it. A refusal passes through.
pub(super) fn restart_at_head(read: TapRead) -> TapRead {
    let TapRead::Page(page) = read else {
        return read;
    };
    TapRead::Page(TapPage {
        occurrences: Vec::new(),
        cursor: page.head.clone(),
        start: page.head.clone(),
        truncated: page.more || page.truncated,
        more: false,
        head: page.head,
    })
}

impl EventsHub {
    /// A read under `maxAgeMs`: `None` when it is ignored, so the caller
    /// reads as usual; else the restarted answer.
    pub(super) async fn read_max_age(
        &self,
        caller: &Caller,
        name: &str,
        arguments: &Value,
        params: &Value,
    ) -> Result<Option<TapRead>, RpcError> {
        if max_age(params)? == MaxAge::Ignored {
            return Ok(None);
        }
        let cursor = params["cursor"].as_str();
        let read = self.read_after(caller, name, arguments, cursor, 0).await;
        Ok(Some(restart_at_head(read)))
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
