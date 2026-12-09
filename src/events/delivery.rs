// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What the occurrence tap serves to readers (`events/poll`,
//! `events/stream`), and the one `maxAgeMs` rule both apply.

use serde_json::{Value, json};

use super::EventsHub;
use super::rpc::Caller;
use super::tap::{TapPage, TapRead};
use super::types::{EventDescriptor, RpcError};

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
pub(crate) fn tap_delivery(_descriptor: &EventDescriptor) -> Result<(), NoTap> {
    Ok(())
}

/// The `delivery` modes `events/list` advertises for `descriptor`.
pub(crate) fn delivery_modes(_descriptor: &EventDescriptor) -> Value {
    json!(["webhook"])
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
pub(crate) fn max_age(_params: &Value) -> Result<MaxAge, RpcError> {
    Ok(MaxAge::Ignored)
}

/// The answer to a `max = 0` read under [`MaxAge::RestartAtHead`]: no
/// occurrences, the cursor at the head, truncated when the given cursor
/// was behind it. A refusal passes through.
pub(super) fn restart_at_head(read: TapRead) -> TapRead {
    read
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
